import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse
from werkzeug.security import check_password_hash, generate_password_hash

DB_PATH = Path(__file__).resolve().parent.parent / "scans.db"
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
PLAN_ORDER = {"basic": 1, "intermediate": 2, "pro": 3}


def init_portal_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'client',
                client_id TEXT NOT NULL DEFAULT 'default',
                is_active INTEGER NOT NULL DEFAULT 1,
                allowed_domains TEXT NOT NULL DEFAULT '',
                plan TEXT NOT NULL DEFAULT 'basic',
                daily_quota INTEGER NOT NULL DEFAULT 3,
                email TEXT NOT NULL DEFAULT '',
                created_at REAL NOT NULL
            )
        """)
        # Safe migrations for existing databases
        cols = {row[1] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "is_active" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1")
        if "allowed_domains" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN allowed_domains TEXT NOT NULL DEFAULT ''")
        if "plan" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN plan TEXT NOT NULL DEFAULT 'pro'")
        if "daily_quota" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN daily_quota INTEGER NOT NULL DEFAULT 0")
        if "email" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS shared_links (
                token TEXT PRIMARY KEY,
                scan_id INTEGER NOT NULL,
                pin_hash TEXT NOT NULL,
                expires_at REAL NOT NULL,
                created_at REAL NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT DEFAULT '',
                ip TEXT DEFAULT '',
                created_at REAL NOT NULL
            )
        """)

        now = time.time()
        # Preserve existing core accounts without deleting them
        conn.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, role, client_id, is_active, allowed_domains, plan, daily_quota, email, created_at) VALUES (?, ?, 'admin', 'all', 1, '', 'pro', 0, '', ?)",
            ("admin", generate_password_hash("thw@2026"), now),
        )
        conn.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, role, client_id, is_active, allowed_domains, plan, daily_quota, email, created_at) VALUES (?, ?, 'client', 'client-01', 1, '', 'pro', 0, '', ?)",
            ("client-01", generate_password_hash("client@123"), now),
        )
        conn.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, role, client_id, is_active, allowed_domains, plan, daily_quota, email, created_at) VALUES (?, ?, 'admin', 'all', 1, '', 'pro', 0, '', ?)",
            ("techhackworld", generate_password_hash("techhackworld@428"), now),
        )
        # Keep admins always active and unlimited pro
        conn.execute("UPDATE users SET is_active = 1, plan = 'pro', daily_quota = 0 WHERE role = 'admin'")


def log_activity(username: str, action: str, details: str = "", ip: str = "") -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO audit_logs (username, action, details, ip, created_at) VALUES (?, ?, ?, ?, ?)",
            ((username or "anonymous").strip(), action, details[:400], ip, time.time()),
        )


def list_activity_logs(limit: int = 60) -> List[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, username, action, details, ip, created_at FROM audit_logs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def username_exists(username: str) -> bool:
    clean = (username or "").strip()
    if not clean:
        return False
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT 1 FROM users WHERE LOWER(username) = LOWER(?)", (clean,)).fetchone()
        return row is not None


def get_user(username: str) -> Optional[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT username, role, client_id, is_active, allowed_domains, plan, daily_quota, email, created_at FROM users WHERE LOWER(username) = LOWER(?)",
            ((username or "").strip(),),
        ).fetchone()
        return dict(row) if row else None


def authenticate_user(username: str, password: str) -> Optional[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM users WHERE LOWER(username) = LOWER(?)",
            ((username or "").strip(),),
        ).fetchone()
        if row and check_password_hash(row["password_hash"], password):
            return {
                "username": row["username"],
                "role": row["role"],
                "client_id": row["client_id"],
                "is_active": row["is_active"],
                "allowed_domains": row["allowed_domains"],
                "plan": row["plan"],
                "daily_quota": row["daily_quota"],
                "email": row["email"],
            }
    return None


def create_user(
    username: str,
    password: str,
    role: str = "client",
    client_id: str = "",
    plan: str = "basic",
    daily_quota: int = 3,
    allowed_domains: str = "",
    email: str = "",
) -> Dict:
    clean_user = (username or "").strip()
    if not USERNAME_RE.match(clean_user):
        raise ValueError("Username must be 3-32 characters (letters, numbers, ., _, - only).")
    if not password or len(password) < 4:
        raise ValueError("Password must be at least 4 characters.")
    if username_exists(clean_user):
        raise ValueError(f"Username '{clean_user}' is already taken. Choose a different username.")

    clean_role = "admin" if role == "admin" else "client"
    clean_cid = (client_id or "").strip() or ("all" if clean_role == "admin" else clean_user.lower())
    clean_plan = "pro" if clean_role == "admin" else (plan if plan in PLAN_ORDER else "basic")
    clean_quota = 0 if clean_role == "admin" else max(0, int(daily_quota))
    clean_domains = ",".join(d.strip().lower() for d in (allowed_domains or "").split(",") if d.strip())
    clean_email = (email or "").strip()

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """INSERT INTO users (username, password_hash, role, client_id, is_active, allowed_domains, plan, daily_quota, email, created_at)
               VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?)""",
            (clean_user, generate_password_hash(password), clean_role, clean_cid, clean_domains, clean_plan, clean_quota, clean_email, time.time()),
        )
    return {
        "username": clean_user,
        "role": clean_role,
        "client_id": clean_cid,
        "is_active": 1,
        "allowed_domains": clean_domains,
        "plan": clean_plan,
        "daily_quota": clean_quota,
        "email": clean_email,
    }


def update_user_controls(
    username: str,
    allowed_domains: Optional[str] = None,
    is_active: Optional[int] = None,
    plan: Optional[str] = None,
    daily_quota: Optional[int] = None,
    email: Optional[str] = None,
    new_password: Optional[str] = None,
) -> Dict:
    target = get_user(username)
    if not target:
        raise ValueError("User not found.")

    fields, params = [], []
    if allowed_domains is not None:
        clean_d = ",".join(d.strip().lower() for d in allowed_domains.split(",") if d.strip())
        fields.append("allowed_domains = ?")
        params.append(clean_d)
    if is_active is not None:
        if target["username"].lower() in ("admin", "techhackworld") and int(is_active) == 0:
            raise ValueError("Core admin account cannot be suspended.")
        fields.append("is_active = ?")
        params.append(1 if int(is_active) else 0)
    if plan is not None and plan in PLAN_ORDER:
        fields.append("plan = ?")
        params.append(plan)
    if daily_quota is not None:
        fields.append("daily_quota = ?")
        params.append(max(0, int(daily_quota)))
    if email is not None:
        fields.append("email = ?")
        params.append(email.strip())
    if new_password is not None:
        if len(new_password) < 4:
            raise ValueError("New password must be at least 4 characters.")
        fields.append("password_hash = ?")
        params.append(generate_password_hash(new_password))

    if fields:
        params.append(target["username"])
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(f"UPDATE users SET {', '.join(fields)} WHERE username = ?", params)

    return get_user(target["username"])


def list_users() -> List[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT username, role, client_id, is_active, allowed_domains, plan, daily_quota, email, created_at FROM users ORDER BY created_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def check_domain_allowed(user: Dict, target_url: str) -> Tuple[bool, str]:
    if not user or user.get("role") == "admin":
        return True, ""
    raw_allowed = (user.get("allowed_domains") or "").strip()
    if not raw_allowed:
        return True, ""
    allowed = [d.strip().lower().lstrip(".") for d in raw_allowed.split(",") if d.strip()]
    host = (urlparse(target_url).hostname or "").lower()
    if not host:
        return False, "Invalid target hostname."
    for dom in allowed:
        if host == dom or host.endswith("." + dom):
            return True, ""
    return False, f"Domain '{host}' is outside your allowed scope ({', '.join(allowed)}). Contact Techhackworld Admin."


def count_scans_today(client_id: str) -> int:
    today_prefix = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM scans WHERE client_id = ? AND timestamp LIKE ?",
            (client_id, today_prefix + "%"),
        ).fetchone()
        return int(row[0]) if row else 0


def check_plan_and_quota(user: Dict, requested_mode: str) -> Tuple[bool, str]:
    if not user or user.get("role") == "admin":
        return True, ""
    user_plan = (user.get("plan") or "basic").lower()
    mode = (requested_mode or "basic").lower()
    mode_order = {"basic": 1, "intermediate": 2, "deep": 3, "pro": 3}
    if mode_order.get(mode, 3) > PLAN_ORDER.get(user_plan, 1):
        return False, f"Your '{user_plan.title()}' plan does not include '{mode.title()}' scan. Upgrade plan or contact Admin."
    quota = int(user.get("daily_quota") or 0)
    if quota > 0:
        used = count_scans_today(user.get("client_id") or user.get("username"))
        if used >= quota:
            return False, f"Daily scan quota reached ({used}/{quota} scans today). Try again tomorrow or ask Admin to increase quota."
    return True, ""


def create_share_link(scan_id: int, pin: str, hours: int = 72) -> Dict:
    token = secrets.token_urlsafe(12)
    expires_at = time.time() + max(1, min(hours, 720)) * 3600
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO shared_links (token, scan_id, pin_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
            (token, scan_id, generate_password_hash(pin), expires_at, time.time()),
        )
    return {"token": token, "expires_at": expires_at}


def verify_share_link(token: str, pin: str) -> Optional[int]:
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT scan_id, pin_hash, expires_at FROM shared_links WHERE token = ?", (token,)).fetchone()
        if not row:
            return None
        scan_id, pin_hash, expires_at = row
        if time.time() > expires_at:
            return None
        if check_password_hash(pin_hash, pin):
            return scan_id
    return None


def playwright_auto_login(login_url: str, username: str, password: str, user_sel: str = 'input[type="email"], input[name*="user"], input[name*="email"]', pass_sel: str = 'input[type="password"]', submit_sel: str = 'button[type="submit"], input[type="submit"]') -> Dict:
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(user_agent="DefensivePostureAuditor/1.0")
        page = context.new_page()
        page.goto(login_url, wait_until="domcontentloaded", timeout=12000)
        page.locator(user_sel).first.fill(username)
        page.locator(pass_sel).first.fill(password)
        page.locator(submit_sel).first.click()
        page.wait_for_timeout(2500)
        cookies = context.cookies()
        cookie_str = "; ".join(f"{c['name']}={c['value']}" for c in cookies)
        final_url = page.url
        browser.close()
    return {"cookie": cookie_str, "cookie_count": len(cookies), "final_url": final_url}

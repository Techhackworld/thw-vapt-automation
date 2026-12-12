import ipaddress
import socket
import sqlite3
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

DB_PATH = Path(__file__).resolve().parent.parent / "scans.db"

DEFAULT_BLOCKED_RULES = [
    # Government & Defense TLDs
    (".gov.in", "Government", "Indian Government domain — requires Admin authorization"),
    (".nic.in", "Government", "NIC Government infrastructure — requires Admin authorization"),
    (".gov", "Government", "Government TLD — requires Admin authorization"),
    (".mil", "Defense", "Military TLD — restricted by policy"),
    (".edu.in", "Education", "Educational institution TLD — requires Admin approval"),
    (".ac.in", "Education", "Academic institution TLD — requires Admin approval"),
    # Critical Indian Banking & Payment Infrastructure
    ("rbi.org.in", "Banking/Critical", "Reserve Bank of India"),
    ("npci.org.in", "Banking/Critical", "National Payments Corporation of India"),
    ("sbi.co.in", "Banking/Critical", "State Bank of India"),
    ("hdfcbank.com", "Banking/Critical", "HDFC Bank"),
    ("icicibank.com", "Banking/Critical", "ICICI Bank"),
    ("axisbank.com", "Banking/Critical", "Axis Bank"),
    ("uidai.gov.in", "Government", "UIDAI / Aadhaar portal"),
    ("incometax.gov.in", "Government", "Income Tax India portal"),
    ("irctc.co.in", "Government", "IRCTC critical infrastructure"),
    # Major Global Platforms
    ("google.com", "Major Platform", "Major tech platform — restricted by default"),
    ("youtube.com", "Major Platform", "Major tech platform — restricted by default"),
    ("facebook.com", "Major Platform", "Major tech platform — restricted by default"),
    ("instagram.com", "Major Platform", "Major tech platform — restricted by default"),
    ("amazon.in", "Major Platform", "Major e-commerce platform — restricted by default"),
    ("amazon.com", "Major Platform", "Major e-commerce platform — restricted by default"),
    ("flipkart.com", "Major Platform", "Major e-commerce platform — restricted by default"),
    ("microsoft.com", "Major Platform", "Major tech platform — restricted by default"),
    ("apple.com", "Major Platform", "Major tech platform — restricted by default"),
    ("cloudflare.com", "Major Platform", "Critical CDN infrastructure — restricted by default"),
]


def init_domain_guard_db() -> None:
    now = time.time()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS domain_blocklist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pattern TEXT NOT NULL UNIQUE,
                category TEXT NOT NULL DEFAULT 'Custom',
                reason TEXT DEFAULT '',
                is_blocked INTEGER NOT NULL DEFAULT 1,
                updated_by TEXT DEFAULT 'system',
                updated_at REAL NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS domain_overrides (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                domain TEXT NOT NULL,
                reason TEXT DEFAULT '',
                granted_by TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at REAL NOT NULL,
                UNIQUE(username, domain)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS guard_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)
        conn.execute(
            "INSERT OR IGNORE INTO guard_settings (key, value) VALUES ('strict_new_user_lock', '1')"
        )
        for pat, cat, reason in DEFAULT_BLOCKED_RULES:
            conn.execute(
                """INSERT OR IGNORE INTO domain_blocklist
                   (pattern, category, reason, is_blocked, updated_by, updated_at)
                   VALUES (?, ?, ?, 1, 'system', ?)""",
                (pat.lower(), cat, reason, now),
            )


def get_strict_new_user_lock() -> bool:
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute(
            "SELECT value FROM guard_settings WHERE key = 'strict_new_user_lock'"
        ).fetchone()
        return (row[0] == "1") if row else True


def set_strict_new_user_lock(enabled: bool) -> bool:
    val = "1" if enabled else "0"
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO guard_settings (key, value) VALUES ('strict_new_user_lock', ?)",
            (val,),
        )
    return enabled


def list_blocked_rules() -> List[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM domain_blocklist ORDER BY is_blocked DESC, category ASC, pattern ASC"
        ).fetchall()
        return [dict(r) for r in rows]


def add_blocked_rule(pattern: str, category: str = "Custom", reason: str = "", actor: str = "admin") -> Dict:
    clean = (pattern or "").strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    if not clean or len(clean) < 3:
        raise ValueError("Enter a valid domain or TLD pattern (e.g. .gov.in or example.com).")
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute(
            """INSERT INTO domain_blocklist (pattern, category, reason, is_blocked, updated_by, updated_at)
               VALUES (?, ?, ?, 1, ?, ?)
               ON CONFLICT(pattern) DO UPDATE SET
                 category = excluded.category,
                 reason = excluded.reason,
                 is_blocked = 1,
                 updated_by = excluded.updated_by,
                 updated_at = excluded.updated_at""",
            (clean, (category or "Custom").strip(), (reason or "Blocked by Admin").strip(), actor, time.time()),
        )
        row = conn.execute("SELECT * FROM domain_blocklist WHERE pattern = ?", (clean,)).fetchone()
        return dict(row)


def toggle_blocked_rule(rule_id: int, is_blocked: bool, actor: str = "admin") -> Dict:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(
            "UPDATE domain_blocklist SET is_blocked = ?, updated_by = ?, updated_at = ? WHERE id = ?",
            (1 if is_blocked else 0, actor, time.time(), int(rule_id)),
        )
        if cur.rowcount == 0:
            raise ValueError("Blocklist rule not found.")
        row = conn.execute("SELECT * FROM domain_blocklist WHERE id = ?", (int(rule_id),)).fetchone()
        return dict(row)


def list_overrides() -> List[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM domain_overrides WHERE is_active = 1 ORDER BY id DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def add_override(username: str, domain: str, reason: str = "", granted_by: str = "admin") -> Dict:
    clean_u = (username or "*").strip().lower() or "*"
    clean_d = (domain or "").strip().lower().replace("https://", "").replace("http://", "").split("/")[0].lstrip(".")
    if not clean_d or "." not in clean_d:
        raise ValueError("Enter a valid target domain to unblock (e.g. portal.example.gov.in).")
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute(
            """INSERT INTO domain_overrides (username, domain, reason, granted_by, is_active, created_at)
               VALUES (?, ?, ?, ?, 1, ?)
               ON CONFLICT(username, domain) DO UPDATE SET
                 reason = excluded.reason,
                 granted_by = excluded.granted_by,
                 is_active = 1,
                 created_at = excluded.created_at""",
            (clean_u, clean_d, (reason or "Authorized by Admin").strip(), granted_by, time.time()),
        )
        row = conn.execute(
            "SELECT * FROM domain_overrides WHERE username = ? AND domain = ?",
            (clean_u, clean_d),
        ).fetchone()
        return dict(row)


def revoke_override(override_id: int) -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM domain_overrides WHERE id = ?", (int(override_id),))


def _is_ssrf_or_internal(host: str) -> Tuple[bool, str]:
    h = host.lower().strip(".")
    if h in ("localhost", "ip6-localhost", "metadata.google.internal") or h.endswith((".local", ".internal", ".localhost")):
        return True, f"Internal/local hostname '{h}' is permanently blocked for server safety."

    # Check if host is directly an IP address
    try:
        ip_obj = ipaddress.ip_address(h)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
            return True, f"Private/internal IP '{h}' is permanently blocked for VPS SSRF protection."
        return False, ""
    except ValueError:
        pass

    # Check DNS resolution if reachable (blocks DNS rebinding to internal IPs)
    try:
        resolved = socket.gethostbyname(h)
        ip_obj = ipaddress.ip_address(resolved)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
            return True, f"Target '{h}' resolves to internal IP ({resolved}), blocked for VPS safety."
    except OSError:
        pass
    return False, ""


def _matches_pattern(host: str, pattern: str) -> bool:
    p = pattern.lower().strip()
    if p.startswith("."):
        return host.endswith(p) or host == p.lstrip(".")
    return host == p or host.endswith("." + p)


def evaluate_domain_access(user: Optional[Dict], target_url: str) -> Tuple[bool, str]:
    host = (urlparse(target_url).hostname or "").lower().strip(".")
    if not host:
        return False, "Invalid target hostname."

    uname = ((user or {}).get("username") or "").strip().lower()
    role = ((user or {}).get("role") or "client").lower()

    # 1. Admin has unrestricted full authority (nothing blocked for Admin)
    if role == "admin":
        return True, ""

    # 2. Permanent SSRF / VPS Internal IP Protection for all non-admin users
    is_internal, internal_err = _is_ssrf_or_internal(host)
    if is_internal:
        return False, internal_err

    # 3. Check Admin Per-User / Global Unblock Overrides
    has_override = False
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        ov_rows = conn.execute(
            "SELECT domain FROM domain_overrides WHERE is_active = 1 AND (username = '*' OR LOWER(username) = ?)",
            (uname,),
        ).fetchall()
        for r in ov_rows:
            if _matches_pattern(host, r["domain"]):
                has_override = True
                break

        # 4. Check Global Blocked Rules (Govt / Banking / Major Platforms)
        if not has_override:
            rules = conn.execute(
                "SELECT pattern, category, reason FROM domain_blocklist WHERE is_blocked = 1"
            ).fetchall()
            for r in rules:
                if _matches_pattern(host, r["pattern"]):
                    return (
                        False,
                        f"Blocked Domain Policy: '{host}' matches restricted rule '{r['pattern']}' ({r['category']}). "
                        f"Admin must unblock this rule or grant a specific override in Tab 12 (Admin Panel).",
                    )

    # 5. Enforce Per-User Specific Domain Lock for Client Accounts
    if role == "client":
        if has_override:
            return True, ""
        raw_allowed = ((user or {}).get("allowed_domains") or "").strip()
        allowed_list = [d.strip().lower().lstrip(".") for d in raw_allowed.split(",") if d.strip()]
        if allowed_list:
            if any(_matches_pattern(host, d) for d in allowed_list):
                return True, ""
            return (
                False,
                f"Account Scope Lock: You are only authorized to scan ({', '.join(allowed_list)}). "
                f"Contact Techhackworld Admin to add '{host}' to your account.",
            )
        if get_strict_new_user_lock():
            return (
                False,
                "Admin Approval Required: No allowed domains are assigned to your account yet. "
                "Contact Techhackworld Admin to assign the specific domain(s) you are permitted to scan.",
            )

    return True, ""

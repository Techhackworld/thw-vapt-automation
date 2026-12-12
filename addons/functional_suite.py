import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import struct
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import requests

DB_PATH = Path(__file__).resolve().parent.parent / "scans.db"
MAX_CONCURRENT_SCANS = int(os.environ.get("THW_MAX_CONCURRENT_SCANS", "2"))

_SCAN_SEM = threading.Semaphore(max(1, MAX_CONCURRENT_SCANS))
_ACTIVE_COUNT = 0
_STATE_LOCK = threading.Lock()


def init_functional_suite_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS persisted_jobs (
                job_id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                target_url TEXT NOT NULL,
                scan_mode TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                progress INTEGER NOT NULL DEFAULT 0,
                message TEXT DEFAULT 'Queued...',
                consent_id TEXT DEFAULT '',
                updated_at REAL NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS password_resets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                expires_at REAL NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS user_2fa (
                username TEXT PRIMARY KEY,
                totp_secret TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 0,
                updated_at REAL NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS billing_orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                order_id TEXT UNIQUE NOT NULL,
                username TEXT NOT NULL,
                plan_tier TEXT NOT NULL,
                amount_inr INTEGER NOT NULL,
                provider TEXT NOT NULL DEFAULT 'razorpay',
                status TEXT NOT NULL DEFAULT 'paid',
                created_at TEXT NOT NULL
            )
        """)


def acquire_scan_slot() -> None:
    global _ACTIVE_COUNT
    _SCAN_SEM.acquire()
    with _STATE_LOCK:
        _ACTIVE_COUNT += 1


def release_scan_slot() -> None:
    global _ACTIVE_COUNT
    with _STATE_LOCK:
        _ACTIVE_COUNT = max(0, _ACTIVE_COUNT - 1)
    _SCAN_SEM.release()


def get_queue_stats() -> Dict:
    with _STATE_LOCK:
        active = _ACTIVE_COUNT
    with sqlite3.connect(DB_PATH) as conn:
        queued = conn.execute("SELECT COUNT(*) FROM persisted_jobs WHERE status = 'queued'").fetchone()[0]
    return {
        "max_concurrent_scans": MAX_CONCURRENT_SCANS,
        "active_scans": active,
        "queued_scans": int(queued or 0),
    }


def upsert_persisted_job(
    job_id: str,
    client_id: str,
    target_url: str,
    scan_mode: str,
    status: str,
    progress: int,
    message: str,
    consent_id: str = "",
) -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """INSERT INTO persisted_jobs
               (job_id, client_id, target_url, scan_mode, status, progress, message, consent_id, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(job_id) DO UPDATE SET
                 status = excluded.status,
                 progress = excluded.progress,
                 message = excluded.message,
                 consent_id = CASE WHEN excluded.consent_id != '' THEN excluded.consent_id ELSE persisted_jobs.consent_id END,
                 updated_at = excluded.updated_at""",
            (job_id, client_id, target_url, scan_mode, status, int(progress), (message or "")[:240], consent_id, time.time()),
        )


def list_persisted_jobs(limit: int = 30) -> List[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute("SELECT * FROM persisted_jobs ORDER BY updated_at DESC LIMIT ?", (limit,)).fetchall()]


# ---------------------------------------------------------
# Self-Service Password Reset Token
# ---------------------------------------------------------
def create_password_reset_token(username: str) -> Optional[str]:
    clean_u = (username or "").strip()
    if not clean_u:
        return None
    raw_token = secrets.token_urlsafe(24)
    thash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    now = time.time()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO password_resets (username, token_hash, expires_at, used, created_at) VALUES (?, ?, ?, 0, ?)",
            (clean_u, thash, now + 1800, now),
        )
    return raw_token


def _update_user_password_in_db(username: str, new_password: str) -> bool:
    if len(new_password or "") < 6:
        raise ValueError("New password must be at least 6 characters.")
    from werkzeug.security import generate_password_hash
    pw_hash = generate_password_hash(new_password)
    with sqlite3.connect(DB_PATH) as conn:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        for tbl in tables:
            cols = [c[1] for c in conn.execute(f"PRAGMA table_info({tbl})").fetchall()]
            if "username" in cols:
                for col in ("password_hash", "password", "pw_hash"):
                    if col in cols:
                        cur = conn.execute(f"UPDATE {tbl} SET {col} = ? WHERE LOWER(username) = LOWER(?)", (pw_hash, username))
                        if cur.rowcount > 0:
                            return True
    return False


def consume_password_reset_token(token: str, new_password: str) -> bool:
    thash = hashlib.sha256((token or "").strip().encode("utf-8")).hexdigest()
    now = time.time()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM password_resets WHERE token_hash = ? AND used = 0 AND expires_at > ? ORDER BY id DESC LIMIT 1",
            (thash, now),
        ).fetchone()
        if not row:
            return False
        if not _update_user_password_in_db(row["username"], new_password):
            return False
        conn.execute("UPDATE password_resets SET used = 1 WHERE id = ?", (row["id"],))
    return True


# ---------------------------------------------------------
# RFC 6238 TOTP 2FA (Admin Security)
# ---------------------------------------------------------
def _totp_at(secret_b32: str, counter: int) -> str:
    pad = "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(secret_b32.upper() + pad, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{code_int % 1000000:06d}"


def enroll_totp_2fa(username: str) -> Dict:
    secret_b32 = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """INSERT INTO user_2fa (username, totp_secret, enabled, updated_at)
               VALUES (?, ?, 0, ?)
               ON CONFLICT(username) DO UPDATE SET totp_secret = excluded.totp_secret, enabled = 0, updated_at = excluded.updated_at""",
            (username, secret_b32, time.time()),
        )
    uri = f"otpauth://totp/TechhackworldVAPT:{username}?secret={secret_b32}&issuer=Techhackworld"
    return {"username": username, "secret": secret_b32, "otpauth_uri": uri}


def verify_totp_code(username: str, code: str, activate_if_pending: bool = False) -> bool:
    clean_code = "".join(c for c in (code or "") if c.isdigit())
    if len(clean_code) != 6:
        return False
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM user_2fa WHERE LOWER(username) = LOWER(?)", (username,)).fetchone()
        if not row:
            return False
        if not activate_if_pending and not row["enabled"]:
            return True
        step = int(time.time()) // 30
        matched = any(hmac.compare_digest(_totp_at(row["totp_secret"], step + delta), clean_code) for delta in (-1, 0, 1))
        if matched and activate_if_pending:
            conn.execute("UPDATE user_2fa SET enabled = 1, updated_at = ? WHERE username = ?", (time.time(), row["username"]))
        return matched


def is_2fa_enabled(username: str) -> bool:
    try:
        with sqlite3.connect(DB_PATH) as conn:
            row = conn.execute("SELECT enabled FROM user_2fa WHERE LOWER(username) = LOWER(?)", (username,)).fetchone()
            return bool(row and row[0] == 1)
    except Exception:
        return False


# ---------------------------------------------------------
# Razorpay / Payment Webhook Plan Upgrade
# ---------------------------------------------------------
def verify_and_apply_plan_upgrade(
    username: str,
    plan_tier: str,
    order_id: str,
    amount_inr: int = 0,
    raw_body: bytes = b"",
    signature: str = "",
) -> Dict:
    secret = os.environ.get("RAZORPAY_WEBHOOK_SECRET", "").strip()
    if secret and signature:
        expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature.strip()):
            raise ValueError("Invalid payment webhook signature.")

    tier = (plan_tier or "").strip().lower()
    if tier not in ("basic", "intermediate", "pro", "enterprise"):
        raise ValueError("Invalid plan_tier. Allowed: basic, intermediate, pro, enterprise.")

    oid = (order_id or f"ORD-{secrets.token_hex(4).upper()}").strip()
    quota_map = {"basic": 5, "intermediate": 20, "pro": 100, "enterprise": 500}
    daily_limit = quota_map[tier]

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """INSERT OR IGNORE INTO billing_orders (order_id, username, plan_tier, amount_inr, provider, status, created_at)
               VALUES (?, ?, ?, ?, 'razorpay', 'paid', ?)""",
            (oid, username, tier, int(amount_inr or 0), datetime.now(timezone.utc).isoformat()),
        )
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        for tbl in tables:
            cols = [c[1] for c in conn.execute(f"PRAGMA table_info({tbl})").fetchall()]
            if "username" in cols:
                updates = []
                params = []
                if "plan" in cols:
                    updates.append("plan = ?")
                    params.append(tier)
                if "daily_limit" in cols:
                    updates.append("daily_limit = ?")
                    params.append(daily_limit)
                if updates:
                    params.append(username)
                    conn.execute(f"UPDATE {tbl} SET {', '.join(updates)} WHERE LOWER(username) = LOWER(?)", params)

    return {"order_id": oid, "username": username, "plan": tier, "daily_limit": daily_limit, "status": "upgraded"}


def probe_auth_session(target_url: str, headers: Optional[Dict[str, str]] = None, cookies: str = "") -> Dict:
    hdrs = {"User-Agent": "DefensivePostureAuditor/1.0"}
    if isinstance(headers, dict):
        for k, v in headers.items():
            if k and v:
                hdrs[str(k)] = str(v)
    if cookies and "cookie" not in {k.lower() for k in hdrs}:
        hdrs["Cookie"] = cookies.strip()

    r = requests.get(target_url, headers=hdrs, timeout=7, allow_redirects=False)
    loc = r.headers.get("Location", "")
    looks_authenticated = (r.status_code == 200) and ("login" not in loc.lower())
    return {
        "target_url": target_url,
        "status_code": r.status_code,
        "redirect_location": loc,
        "looks_authenticated": looks_authenticated,
        "set_cookie_present": bool(r.headers.get("Set-Cookie")),
    }

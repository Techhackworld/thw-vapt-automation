import csv
import io
import json
import os
import re
import socket
import sqlite3
import ssl
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse
import requests

DB_PATH = Path(__file__).resolve().parent.parent / "scans.db"
UA = {"User-Agent": "Techhackworld-PostureMonitor/1.0"}

CORE_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]

_PUBLIC_RATE: Dict[str, List[float]] = {}
_RATE_LOCK = threading.Lock()
_SCHEDULER_STARTED = False


def init_saas_growth_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS domain_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                client_id TEXT NOT NULL,
                domain TEXT NOT NULL,
                company TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'Pending',
                reviewed_by TEXT DEFAULT '',
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scheduled_monitors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_id TEXT NOT NULL,
                target_url TEXT NOT NULL UNIQUE,
                interval_hours INTEGER NOT NULL DEFAULT 168,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_score INTEGER DEFAULT NULL,
                last_snapshot_json TEXT DEFAULT '',
                last_drift_summary TEXT DEFAULT '',
                last_run_at REAL DEFAULT 0,
                created_by TEXT DEFAULT 'admin',
                created_at REAL NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS agency_profiles (
                client_id TEXT PRIMARY KEY,
                agency_name TEXT NOT NULL,
                support_email TEXT DEFAULT '',
                website_url TEXT DEFAULT '',
                footer_note TEXT DEFAULT '',
                updated_at REAL NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS public_leads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL,
                company TEXT DEFAULT '',
                target_url TEXT NOT NULL,
                score INTEGER NOT NULL,
                grade TEXT NOT NULL,
                ip_address TEXT DEFAULT '',
                created_at TEXT NOT NULL
            )
        """)


def _clean_domain(raw: str) -> str:
    d = (raw or "").strip().lower()
    if "://" in d:
        d = urlparse(d).hostname or ""
    d = d.split("/")[0].split(":")[0].strip(".")
    return d


def _normalize_url(raw: str) -> str:
    u = (raw or "").strip()
    if not u:
        raise ValueError("Enter a valid website URL.")
    if not u.startswith(("http://", "https://")):
        u = "https://" + u
    p = urlparse(u)
    if not p.hostname or "." not in p.hostname:
        raise ValueError("Enter a valid domain URL (e.g. https://example.com).")
    return f"{p.scheme}://{p.netloc}{p.path or '/'}"


def _notify_ops(text: str) -> None:
    tg_token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    tg_chat = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if tg_token and tg_chat:
        try:
            requests.post(
                f"https://api.telegram.org/bot{tg_token}/sendMessage",
                json={"chat_id": tg_chat, "text": text, "parse_mode": "Markdown"},
                timeout=6,
            )
        except requests.RequestException:
            pass

    slack_url = os.environ.get("SLACK_WEBHOOK_URL", "").strip()
    if slack_url:
        try:
            requests.post(slack_url, json={"text": text}, timeout=6)
        except requests.RequestException:
            pass


# ---------------------------------------------------------
# A. Client Domain Approval Queue
# ---------------------------------------------------------
def _append_user_allowed_domain(username: str, domain: str) -> bool:
    """Finds the user table containing allowed_domains and appends the approved domain."""
    clean_d = _clean_domain(domain)
    if not username or not clean_d:
        return False
    with sqlite3.connect(DB_PATH) as conn:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        for tbl in tables:
            cols = [c[1] for c in conn.execute(f"PRAGMA table_info({tbl})").fetchall()]
            if "username" in cols and "allowed_domains" in cols:
                row = conn.execute(
                    f"SELECT allowed_domains FROM {tbl} WHERE LOWER(username) = LOWER(?)",
                    (username,),
                ).fetchone()
                if row is not None:
                    existing = [x.strip().lower() for x in (row[0] or "").split(",") if x.strip()]
                    if clean_d not in existing:
                        existing.append(clean_d)
                    conn.execute(
                        f"UPDATE {tbl} SET allowed_domains = ? WHERE LOWER(username) = LOWER(?)",
                        (", ".join(existing), username),
                    )
                    return True
    return False


def submit_domain_request(username: str, client_id: str, domain: str, company: str = "", notes: str = "") -> Dict:
    clean_d = _clean_domain(domain)
    if not clean_d or "." not in clean_d:
        raise ValueError("Enter a valid domain name (e.g. mycompany.com).")

    now = time.time()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(
            """INSERT INTO domain_requests
               (username, client_id, domain, company, notes, status, reviewed_by, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, 'Pending', '', ?, ?)""",
            (username, client_id or username, clean_d, (company or "")[:120], (notes or "")[:400], now, now),
        )
        row = conn.execute("SELECT * FROM domain_requests WHERE id = ?", (cur.lastrowid,)).fetchone()
        rec = dict(row)

    _notify_ops(
        f"*New Domain Approval Request*\nUser: `{username}`\nDomain: `{clean_d}`\nCompany: {company or '-'}\nApprove in Tab 12 Admin Panel."
    )
    return rec


def list_domain_requests(username: Optional[str] = None) -> List[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        if username:
            rows = conn.execute(
                "SELECT * FROM domain_requests WHERE LOWER(username) = LOWER(?) ORDER BY id DESC LIMIT 50",
                (username,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM domain_requests ORDER BY CASE status WHEN 'Pending' THEN 0 ELSE 1 END, id DESC LIMIT 100"
            ).fetchall()
        return [dict(r) for r in rows]


def review_domain_request(req_id: int, decision: str, admin_user: str) -> Dict:
    dec = (decision or "").strip().title()
    if dec not in ("Approved", "Rejected"):
        raise ValueError("Decision must be 'Approved' or 'Rejected'.")

    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM domain_requests WHERE id = ?", (int(req_id),)).fetchone()
        if not row:
            raise ValueError("Domain request not found.")
        conn.execute(
            "UPDATE domain_requests SET status = ?, reviewed_by = ?, updated_at = ? WHERE id = ?",
            (dec, admin_user, time.time(), int(req_id)),
        )
        updated = dict(conn.execute("SELECT * FROM domain_requests WHERE id = ?", (int(req_id),)).fetchone())

    if dec == "Approved":
        _append_user_allowed_domain(updated["username"], updated["domain"])
    return updated


# ---------------------------------------------------------
# B. Passive Posture Snapshot & Scheduled Drift Monitor
# ---------------------------------------------------------
def _ssl_days_left(host: str) -> Optional[int]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        na = cert.get("notAfter")
        if na:
            dt = datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            return (dt - datetime.now(timezone.utc)).days
    except Exception:
        return None
    return None


def run_passive_posture_snapshot(raw_url: str) -> Dict:
    url = _normalize_url(raw_url)
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    base = f"{parsed.scheme}://{parsed.netloc}/"

    resp = requests.get(url, headers=UA, timeout=7, allow_redirects=True)
    hdrs = {k.lower(): v for k, v in resp.headers.items()}
    html_low = resp.text[:180000].lower()

    present_headers = [h for h in CORE_HEADERS if h in hdrs]
    missing_headers = [h for h in CORE_HEADERS if h not in hdrs]
    ssl_days = _ssl_days_left(host) if parsed.scheme == "https" else None
    has_privacy_link = bool(re.search(r'href=["\'][^"\']*(?:privacy|dpdp|data-protection)', html_low))
    has_pre_ticked = bool(re.search(r"<input\b[^>]*type=[\"']?checkbox[\"']?[^>]*\bchecked\b", html_low))

    has_security_txt = False
    try:
        sr = requests.get(urljoin(base, ".well-known/security.txt"), headers=UA, timeout=4)
        has_security_txt = sr.status_code == 200 and "contact:" in sr.text.lower()
    except requests.RequestException:
        pass

    score = 100
    score -= len(missing_headers) * 9
    if parsed.scheme != "https":
        score -= 25
    elif ssl_days is not None and ssl_days < 0:
        score -= 25
    elif ssl_days is not None and ssl_days <= 21:
        score -= 10
    if not has_privacy_link:
        score -= 10
    if has_pre_ticked:
        score -= 10
    if not has_security_txt:
        score -= 5
    score = max(0, min(100, score))

    grade = "A+" if score >= 92 else ("A" if score >= 82 else ("B" if score >= 70 else ("C" if score >= 55 else ("D" if score >= 40 else "F"))))
    return {
        "target_url": url,
        "status_code": resp.status_code,
        "score": score,
        "grade": grade,
        "ssl_days_left": ssl_days,
        "present_headers": present_headers,
        "missing_headers": missing_headers,
        "has_privacy_link": has_privacy_link,
        "has_pre_ticked_checkbox": has_pre_ticked,
        "has_security_txt": has_security_txt,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def add_scheduled_monitor(client_id: str, target_url: str, interval_hours: int = 168, actor: str = "admin") -> Dict:
    url = _normalize_url(target_url)
    hrs = max(6, min(720, int(interval_hours or 168)))
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute(
            """INSERT INTO scheduled_monitors
               (client_id, target_url, interval_hours, enabled, created_by, created_at)
               VALUES (?, ?, ?, 1, ?, ?)
               ON CONFLICT(target_url) DO UPDATE SET
                 client_id = excluded.client_id,
                 interval_hours = excluded.interval_hours,
                 enabled = 1""",
            ((client_id or "default").strip(), url, hrs, actor, time.time()),
        )
        row = conn.execute("SELECT * FROM scheduled_monitors WHERE target_url = ?", (url,)).fetchone()
        return dict(row)


def list_scheduled_monitors() -> List[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute("SELECT * FROM scheduled_monitors ORDER BY id DESC").fetchall()]


def delete_scheduled_monitor(sched_id: int) -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM scheduled_monitors WHERE id = ?", (int(sched_id),))


def run_scheduled_monitor_now(sched_id: int) -> Dict:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM scheduled_monitors WHERE id = ?", (int(sched_id),)).fetchone()
        if not row:
            raise ValueError("Monitor schedule not found.")
        rec = dict(row)

    prev = json.loads(rec["last_snapshot_json"]) if rec.get("last_snapshot_json") else None
    curr = run_passive_posture_snapshot(rec["target_url"])

    drifts: List[str] = []
    if prev:
        removed_hdrs = sorted(set(prev.get("present_headers", [])) - set(curr.get("present_headers", [])))
        if removed_hdrs:
            drifts.append(f"Removed security header(s): {', '.join(removed_hdrs)}")
        if curr["score"] < prev.get("score", curr["score"]):
            drifts.append(f"Posture score dropped: {prev.get('score')} -> {curr['score']}")
        if prev.get("has_privacy_link") and not curr["has_privacy_link"]:
            drifts.append("Privacy Policy / DPDP link disappeared from landing page")
        if prev.get("has_security_txt") and not curr["has_security_txt"]:
            drifts.append("/.well-known/security.txt no longer reachable")
    if curr.get("ssl_days_left") is not None and curr["ssl_days_left"] <= 21:
        drifts.append(f"TLS certificate expires in {curr['ssl_days_left']} day(s)")

    summary = " | ".join(drifts) if drifts else "No negative security drift detected."
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """UPDATE scheduled_monitors
               SET last_score = ?, last_snapshot_json = ?, last_drift_summary = ?, last_run_at = ?
               WHERE id = ?""",
            (curr["score"], json.dumps(curr), summary, time.time(), int(sched_id)),
        )

    if drifts:
        _notify_ops(
            f"*Security Drift Alert — Techhackworld*\nTarget: {rec['target_url']}\nWorkspace: `{rec['client_id']}`\nScore: *{curr['grade']} ({curr['score']}/100)*\nDrift: {summary}"
        )

    return {"schedule_id": sched_id, "snapshot": curr, "drift_detected": bool(drifts), "drift_summary": summary}


def start_drift_scheduler_thread() -> None:
    global _SCHEDULER_STARTED
    if _SCHEDULER_STARTED:
        return
    _SCHEDULER_STARTED = True

    def _loop() -> None:
        while True:
            time.sleep(600)
            try:
                now = time.time()
                for m in list_scheduled_monitors():
                    if not m.get("enabled"):
                        continue
                    due_secs = max(6, int(m.get("interval_hours") or 168)) * 3600
                    if (now - float(m.get("last_run_at") or 0)) >= due_secs:
                        try:
                            run_scheduled_monitor_now(m["id"])
                        except Exception:
                            pass
            except Exception:
                pass

    threading.Thread(target=_loop, daemon=True, name="thw-drift-scheduler").start()


# ---------------------------------------------------------
# C. B2B Agency White-Label Profiles
# ---------------------------------------------------------
def save_agency_profile(client_id: str, agency_name: str, support_email: str = "", website_url: str = "", footer_note: str = "") -> Dict:
    cid = (client_id or "").strip()
    aname = (agency_name or "").strip()
    if not cid or not aname:
        raise ValueError("Both 'client_id' and 'agency_name' are required.")
    now = time.time()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute(
            """INSERT INTO agency_profiles (client_id, agency_name, support_email, website_url, footer_note, updated_at)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(client_id) DO UPDATE SET
                 agency_name = excluded.agency_name,
                 support_email = excluded.support_email,
                 website_url = excluded.website_url,
                 footer_note = excluded.footer_note,
                 updated_at = excluded.updated_at""",
            (cid, aname[:100], (support_email or "").strip()[:120], (website_url or "").strip()[:160], (footer_note or "").strip()[:240], now),
        )
        return dict(conn.execute("SELECT * FROM agency_profiles WHERE client_id = ?", (cid,)).fetchone())


def get_agency_profile(client_id: str) -> Optional[Dict]:
    if not client_id:
        return None
    try:
        with sqlite3.connect(DB_PATH) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM agency_profiles WHERE client_id = ?", (client_id.strip(),)).fetchone()
            return dict(row) if row else None
    except Exception:
        return None


def list_agency_profiles() -> List[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute("SELECT * FROM agency_profiles ORDER BY updated_at DESC").fetchall()]


# ---------------------------------------------------------
# D. Public Free Passive Lead-Magnet Mini-Scanner
# ---------------------------------------------------------
def check_public_rate_limit(ip: str, max_hits: int = 5, window_sec: int = 600) -> Tuple[bool, int]:
    now = time.time()
    key = ip or "unknown"
    with _RATE_LOCK:
        hits = [t for t in _PUBLIC_RATE.get(key, []) if (now - t) < window_sec]
        if len(hits) >= max_hits:
            _PUBLIC_RATE[key] = hits
            return False, max(1, int(window_sec - (now - hits[0])))
        hits.append(now)
        _PUBLIC_RATE[key] = hits
        return True, 0


def record_public_lead(email: str, company: str, target_url: str, score: int, grade: str, ip_address: str = "") -> None:
    clean_email = (email or "").strip().lower()
    if "@" not in clean_email or "." not in clean_email.split("@")[-1]:
        return
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """INSERT INTO public_leads (email, company, target_url, score, grade, ip_address, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (clean_email[:120], (company or "")[:120], target_url[:240], int(score), grade, ip_address[:64], datetime.now(timezone.utc).isoformat()),
        )


def export_public_leads_csv() -> str:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM public_leads ORDER BY id DESC LIMIT 1000").fetchall()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ID", "Email", "Company", "Target URL", "Passive Score", "Grade", "IP", "Created At (UTC)"])
    for r in rows:
        w.writerow([r["id"], r["email"], r["company"], r["target_url"], r["score"], r["grade"], r["ip_address"], r["created_at"]])
    return buf.getvalue()

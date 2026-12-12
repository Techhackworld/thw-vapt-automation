import hashlib
import sqlite3
import time
from pathlib import Path
from typing import Dict, List
import requests

DB_PATH = Path(__file__).resolve().parent.parent / "scans.db"


def init_monitor_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS monitors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                webhook TEXT DEFAULT '',
                baseline_hash TEXT DEFAULT '',
                last_status INTEGER DEFAULT 0,
                state TEXT DEFAULT 'pending',
                last_checked REAL DEFAULT 0
            )
        """)


def _fetch_hash(url: str):
    r = requests.get(url, headers={"User-Agent": "DefensivePostureAuditor/1.0"}, timeout=10)
    h = hashlib.sha256(r.text.encode("utf-8", errors="ignore")).hexdigest()[:16]
    return r.status_code, h


def add_monitor(url: str, webhook: str = "") -> int:
    status, h = 0, ""
    state = "up"
    try:
        status, h = _fetch_hash(url)
        if status >= 500:
            state = "down"
    except Exception:
        state = "down"

    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            "INSERT INTO monitors (url, webhook, baseline_hash, last_status, state, last_checked) VALUES (?, ?, ?, ?, ?, ?)",
            (url, webhook, h, status, state, time.time()),
        )
        return cur.lastrowid


def list_monitors() -> List[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM monitors ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]


def delete_monitor(mid: int) -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM monitors WHERE id = ?", (mid,))


def run_monitor_checks() -> None:
    """Check monitors every 5 minutes for downtime or homepage defacement."""
    now = time.time()
    for m in list_monitors():
        if now - (m.get("last_checked") or 0) < 300:
            continue
        alert_msg = ""
        new_status = 0
        new_state = "up"
        try:
            new_status, new_hash = _fetch_hash(m["url"])
            if new_status >= 500 or new_status == 0:
                new_state = "down"
                alert_msg = f"UPTIME ALERT: {m['url']} returned HTTP {new_status}"
            elif m["baseline_hash"] and new_hash != m["baseline_hash"]:
                new_state = "changed"
                alert_msg = f"DEFACEMENT / CONTENT CHANGE ALERT: {m['url']} homepage hash changed ({m['baseline_hash']} -> {new_hash})"
        except Exception as exc:
            new_state = "down"
            alert_msg = f"UPTIME ALERT: {m['url']} unreachable ({exc})"

        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "UPDATE monitors SET last_status = ?, state = ?, last_checked = ? WHERE id = ?",
                (new_status, new_state, now, m["id"]),
            )

        if alert_msg and m.get("webhook"):
            try:
                requests.post(m["webhook"], json={"content": alert_msg, "text": alert_msg}, timeout=6)
            except Exception:
                pass

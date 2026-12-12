import json
import sqlite3
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

DB_PATH = Path(__file__).resolve().parent.parent / "scans.db"


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_code TEXT DEFAULT '',
                client_id TEXT DEFAULT 'default',
                target TEXT NOT NULL,
                status_code INTEGER,
                score INTEGER,
                grade TEXT,
                timestamp TEXT NOT NULL,
                report_json TEXT NOT NULL
            )
        """)
        # Safe migration for existing databases
        cols = {row[1] for row in conn.execute("PRAGMA table_info(scans)").fetchall()}
        if "scan_code" not in cols:
            conn.execute("ALTER TABLE scans ADD COLUMN scan_code TEXT DEFAULT ''")
        if "client_id" not in cols:
            conn.execute("ALTER TABLE scans ADD COLUMN client_id TEXT DEFAULT 'default'")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS schedules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                interval_hours INTEGER NOT NULL,
                webhook TEXT DEFAULT '',
                gh_repo TEXT DEFAULT '',
                gh_token TEXT DEFAULT '',
                next_run REAL NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS bulk_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                scan_id INTEGER,
                pdf_path TEXT DEFAULT '',
                error TEXT DEFAULT '',
                created_at REAL NOT NULL
            )
        """)


def _ensure_owner_col(conn: sqlite3.Connection) -> None:
    cols = [r[1] for r in conn.execute("PRAGMA table_info(scans)").fetchall()]
    if cols and "owner_username" not in cols:
        conn.execute("ALTER TABLE scans ADD COLUMN owner_username TEXT DEFAULT ''")


def save_scan(report: Dict, score: int, grade: str, client_id: str = "default", owner_username: str = "") -> Tuple[int, str]:
    clean_client = (client_id or "default").strip() or "default"
    clean_owner = (owner_username or report.get("owner_username") or clean_client).strip()
    with sqlite3.connect(DB_PATH) as conn:
        _ensure_owner_col(conn)
        cur = conn.execute(
            "INSERT INTO scans (client_id, owner_username, target, status_code, score, grade, timestamp, report_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (clean_client, clean_owner, report["target"], report["status_code"], score, grade, report["timestamp"], json.dumps(report)),
        )
        row_id = cur.lastrowid
        scan_code = f"THW-{row_id:04d}"
        report["id"] = row_id
        report["scan_code"] = scan_code
        report["client_id"] = clean_client
        report["owner_username"] = clean_owner
        conn.execute(
            "UPDATE scans SET scan_code = ?, owner_username = ?, report_json = ? WHERE id = ?",
            (scan_code, clean_owner, json.dumps(report), row_id),
        )
        return row_id, scan_code


def list_scans(limit: int = 30, client_id: Optional[str] = None, owner_username: Optional[str] = None) -> List[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        _ensure_owner_col(conn)
        conn.row_factory = sqlite3.Row
        cid = (client_id or "").strip()
        own = (owner_username or "").strip()
        if own and cid and cid.lower() != "all":
            rows = conn.execute(
                """SELECT id, scan_code, client_id, owner_username, target, status_code, score, grade, timestamp
                   FROM scans
                   WHERE lower(coalesce(owner_username, '')) = lower(?)
                      OR (coalesce(owner_username, '') = '' AND lower(coalesce(client_id, '')) = lower(?))
                   ORDER BY id DESC LIMIT ?""",
                (own, cid, limit),
            ).fetchall()
        elif own:
            rows = conn.execute(
                """SELECT id, scan_code, client_id, owner_username, target, status_code, score, grade, timestamp
                   FROM scans
                   WHERE lower(coalesce(owner_username, '')) = lower(?)
                   ORDER BY id DESC LIMIT ?""",
                (own, limit),
            ).fetchall()
        elif cid and cid.lower() != "all":
            rows = conn.execute(
                """SELECT id, scan_code, client_id, owner_username, target, status_code, score, grade, timestamp
                   FROM scans
                   WHERE lower(coalesce(client_id, '')) = lower(?)
                      OR lower(coalesce(owner_username, '')) = lower(?)
                   ORDER BY id DESC LIMIT ?""",
                (cid, cid, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, scan_code, client_id, owner_username, target, status_code, score, grade, timestamp FROM scans ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            if not d.get("scan_code"):
                d["scan_code"] = f"THW-{d['id']:04d}"
            if not d.get("client_id"):
                d["client_id"] = "default"
            if not d.get("owner_username"):
                d["owner_username"] = d["client_id"]
            out.append(d)
        return out


def get_scan(scan_id: int) -> Optional[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT scan_code, client_id, report_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            return None
        rep = json.loads(row[2])
        rep["id"] = scan_id
        rep["scan_code"] = row[0] or f"THW-{scan_id:04d}"
        rep["client_id"] = row[1] or "default"
        return rep


def update_scan(scan_id: int, report: Dict, score: int, grade: str) -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "UPDATE scans SET score = ?, grade = ?, report_json = ? WHERE id = ?",
            (score, grade, json.dumps(report), scan_id),
        )


def get_latest_scan_for_target(target: str) -> Optional[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute(
            "SELECT report_json FROM scans WHERE target = ? ORDER BY id DESC LIMIT 1",
            (target,),
        ).fetchone()
        return json.loads(row[0]) if row else None


def add_schedule_db(url: str, interval_hours: int, webhook: str = "", gh_repo: str = "", gh_token: str = "") -> int:
    next_run = time.time() + interval_hours * 3600
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            "INSERT INTO schedules (url, interval_hours, webhook, gh_repo, gh_token, next_run) VALUES (?, ?, ?, ?, ?, ?)",
            (url, interval_hours, webhook, gh_repo, gh_token, next_run),
        )
        return cur.lastrowid


def list_schedules_db() -> List[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT id, url, interval_hours, webhook, gh_repo, next_run FROM schedules ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]


def get_due_schedules() -> List[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM schedules WHERE next_run <= ?", (time.time(),)).fetchall()
        return [dict(r) for r in rows]


def bump_schedule(schedule_id: int, interval_hours: int) -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("UPDATE schedules SET next_run = ? WHERE id = ?", (time.time() + interval_hours * 3600, schedule_id))


def delete_schedule_db(schedule_id: int) -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))


def enqueue_bulk_urls(urls: List[str]) -> int:
    now = time.time()
    with sqlite3.connect(DB_PATH) as conn:
        conn.executemany(
            "INSERT INTO bulk_jobs (url, status, created_at) VALUES (?, 'queued', ?)",
            [(u, now) for u in urls],
        )
    return len(urls)


def get_next_queued_job() -> Optional[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM bulk_jobs WHERE status = 'queued' ORDER BY id ASC LIMIT 1").fetchone()
        return dict(row) if row else None


def update_bulk_job(job_id: int, status: str, scan_id: Optional[int] = None, pdf_path: str = "", error: str = "") -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "UPDATE bulk_jobs SET status = ?, scan_id = ?, pdf_path = ?, error = ? WHERE id = ?",
            (status, scan_id, pdf_path, error, job_id),
        )


def list_bulk_jobs(limit: int = 50) -> List[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM bulk_jobs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

import sqlite3
import time
from pathlib import Path
from typing import Dict, List
from urllib.parse import urlparse

DB_PATH = Path(__file__).resolve().parent.parent / "scans.db"


def init_fp_memory() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS fp_memory (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_id TEXT NOT NULL,
                host TEXT NOT NULL,
                module TEXT NOT NULL,
                title TEXT NOT NULL,
                created_at REAL NOT NULL,
                UNIQUE(client_id, host, module, title)
            )
        """)


def record_false_positive(client_id: str, target_url: str, module: str, title: str) -> None:
    host = (urlparse(target_url).hostname or target_url).lower()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO fp_memory (client_id, host, module, title, created_at) VALUES (?, ?, ?, ?, ?)",
            ((client_id or "default").strip(), host, module.strip(), title.strip(), time.time()),
        )


def remove_false_positive(client_id: str, target_url: str, module: str, title: str) -> None:
    host = (urlparse(target_url).hostname or target_url).lower()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "DELETE FROM fp_memory WHERE client_id = ? AND host = ? AND module = ? AND title = ?",
            ((client_id or "default").strip(), host, module.strip(), title.strip()),
        )


def list_fp_rules(client_id: str = "") -> List[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        if client_id:
            rows = conn.execute("SELECT * FROM fp_memory WHERE client_id = ? ORDER BY id DESC", (client_id,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM fp_memory ORDER BY id DESC LIMIT 100").fetchall()
        return [dict(r) for r in rows]


def apply_fp_memory(client_id: str, target_url: str, findings: List[Dict]) -> int:
    """Auto-marks recurring false positives learned from previous analyst reviews."""
    host = (urlparse(target_url).hostname or target_url).lower()
    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute(
            "SELECT module, title FROM fp_memory WHERE client_id = ? AND host = ?",
            ((client_id or "default").strip(), host),
        ).fetchall()
    known = {(r[0], r[1]) for r in rows}
    if not known:
        return 0
    suppressed = 0
    for f in findings:
        if (f.get("module", ""), f.get("title", "")) in known:
            f["status"] = "False Positive"
            f["auto_suppressed"] = True
            suppressed += 1
    return suppressed

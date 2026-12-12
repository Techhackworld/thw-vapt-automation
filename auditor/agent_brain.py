"""
Techhackworld VAPT - Agent Learning Memory (SQLite) & Live CVE Knowledge Lookup
"""
import json
import sqlite3
import time
from pathlib import Path
import requests

DB_PATH = Path("agent_brain.db")


def _conn():
    c = sqlite3.connect(str(DB_PATH))
    c.row_factory = sqlite3.Row
    c.execute(
        """
        CREATE TABLE IF NOT EXISTS knowledge (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            topic TEXT NOT NULL,
            summary TEXT NOT NULL,
            source TEXT DEFAULT 'scan',
            created_at INTEGER NOT NULL
        )
        """
    )
    c.commit()
    return c


def save_lesson(category: str, topic: str, summary: str, source: str = "agent"):
    topic = (topic or "").strip().lower()[:120]
    summary = (summary or "").strip()[:1000]
    if not topic or not summary:
        return
    with _conn() as c:
        # Avoid exact duplicate lessons
        row = c.execute(
            "SELECT id FROM knowledge WHERE category=? AND topic=? AND summary=?",
            (category, topic, summary),
        ).fetchone()
        if not row:
            c.execute(
                "INSERT INTO knowledge (category, topic, summary, source, created_at) VALUES (?, ?, ?, ?, ?)",
                (category, topic, summary, source, int(time.time())),
            )
            c.commit()


def recall_lessons(query: str = "", limit: int = 15) -> list:
    q = f"%{(query or '').strip().lower()}%"
    with _conn() as c:
        if query.strip():
            rows = c.execute(
                "SELECT category, topic, summary, source, created_at FROM knowledge "
                "WHERE lower(topic) LIKE ? OR lower(summary) LIKE ? OR lower(category) LIKE ? "
                "ORDER BY created_at DESC LIMIT ?",
                (q, q, q, limit),
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT category, topic, summary, source, created_at FROM knowledge "
                "ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
    return [dict(r) for r in rows]


def lookup_live_cves(keyword: str, max_results: int = 5) -> dict:
    """Queries NVD CVE 2.0 API for a detected software/version and caches results in agent_brain.db."""
    kw = (keyword or "").strip()
    if not kw:
        return {"ok": False, "error": "Empty CVE keyword"}
    try:
        r = requests.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"keywordSearch": kw, "resultsPerPage": min(max_results, 8)},
            timeout=12,
            headers={"User-Agent": "THW-VAPT-Agent/1.0"},
        )
        r.raise_for_status()
        vulns = r.json().get("vulnerabilities") or []
        cves = []
        for v in vulns[:max_results]:
            cve = v.get("cve") or {}
            cid = cve.get("id", "")
            descs = cve.get("descriptions") or []
            desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
            metrics = cve.get("metrics") or {}
            score = ""
            for mk in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(mk):
                    cvss = metrics[mk][0].get("cvssData") or {}
                    score = f"{cvss.get('baseScore', '')} ({cvss.get('baseSeverity', '')})"
                    break
            entry = {"id": cid, "score": score, "description": desc[:260]}
            cves.append(entry)
            if cid:
                save_lesson("cve", kw, f"{cid} [{score}]: {desc[:220]}", source="nvd-api")
        return {"ok": True, "keyword": kw, "count": len(cves), "cves": cves}
    except Exception as exc:
        cached = recall_lessons(kw, limit=5)
        return {"ok": False, "keyword": kw, "error": str(exc), "cached_brain": cached}


def clear_brain() -> dict:
    with _conn() as c:
        c.execute("DELETE FROM knowledge")
        c.commit()
    return {"ok": True, "message": "Agent Brain Memory cleared."}


def list_lessons_with_ids(limit: int = 100) -> list:
    with _conn() as c:
        rows = c.execute(
            "SELECT rowid, category, topic, summary, source, created_at FROM knowledge ORDER BY rowid DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {"id": r[0], "category": r[1], "topic": r[2], "summary": r[3], "source": r[4], "created_at": r[5]}
        for r in rows
    ]


def delete_lesson(lesson_id: int) -> dict:
    with _conn() as c:
        cur = c.execute("DELETE FROM knowledge WHERE rowid = ?", (int(lesson_id),))
        c.commit()
    return {"ok": True, "deleted": cur.rowcount}


def prune_useless_lessons() -> dict:
    """Deletes only duplicate, empty/short noise, or failed/0-hit entries. Keeps useful CVEs & real findings."""
    with _conn() as c:
        # 1. Remove exact duplicates (keep newest rowid)
        c1 = c.execute("""
            DELETE FROM knowledge
            WHERE rowid NOT IN (
                SELECT MAX(rowid) FROM knowledge GROUP BY LOWER(category), LOWER(topic), LOWER(summary)
            )
        """).rowcount

        # 2. Remove obvious noise / useless entries (short, empty, fallback, 0 hits, timeout)
        c2 = c.execute("""
            DELETE FROM knowledge
            WHERE LENGTH(TRIM(COALESCE(summary, ''))) < 12
               OR LOWER(summary) LIKE '%fallback finish%'
               OR LOWER(summary) LIKE '%0 hits%'
               OR LOWER(summary) LIKE '%no findings%'
               OR LOWER(summary) LIKE '%unavailable%'
               OR LOWER(summary) LIKE '%timed out%'
        """).rowcount
        c.commit()
    total = (c1 or 0) + (c2 or 0)
    return {"ok": True, "removed_duplicates": c1 or 0, "removed_noise": c2 or 0, "total_removed": total}

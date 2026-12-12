import csv
import hashlib
import io
import json
import secrets
import sqlite3
import threading
import time
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "scans.db"

_BF_LOCK = threading.Lock()
_BF_ATTEMPTS: Dict[str, List[float]] = {}


def enable_wal_mode() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")


def init_enterprise_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS api_keys (
                key_hash TEXT PRIMARY KEY,
                key_prefix TEXT NOT NULL,
                label TEXT NOT NULL,
                client_id TEXT NOT NULL,
                plan TEXT NOT NULL DEFAULT 'pro',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at REAL NOT NULL
            )
        """)


def _hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def generate_api_key(label: str, client_id: str, plan: str = "pro") -> Dict:
    raw = "thw_live_" + secrets.token_hex(16)
    prefix = raw[:16] + "..."
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO api_keys (key_hash, key_prefix, label, client_id, plan, is_active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
            (_hash_key(raw), prefix, (label or "CI/CD Key").strip(), (client_id or "default").strip(), plan, time.time()),
        )
    return {"api_key": raw, "key_prefix": prefix, "label": label, "client_id": client_id, "plan": plan}


def verify_api_key(raw: str) -> Optional[Dict]:
    if not raw or not raw.startswith("thw_live_"):
        return None
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT key_prefix, label, client_id, plan, is_active FROM api_keys WHERE key_hash = ? AND is_active = 1",
            (_hash_key(raw.strip()),),
        ).fetchone()
        return dict(row) if row else None


def list_api_keys() -> List[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT key_prefix, label, client_id, plan, is_active, created_at FROM api_keys ORDER BY created_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def revoke_api_key(key_prefix: str) -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("UPDATE api_keys SET is_active = 0 WHERE key_prefix = ?", (key_prefix,))


# ---------- Brute-Force Rate Limiter ----------
def check_bruteforce_locked(ip: str, scope: str, max_attempts: int = 5, window_sec: int = 300) -> Tuple[bool, int]:
    key = f"{scope}:{ip}"
    now = time.time()
    with _BF_LOCK:
        recent = [t for t in _BF_ATTEMPTS.get(key, []) if now - t < window_sec]
        _BF_ATTEMPTS[key] = recent
        if len(recent) >= max_attempts:
            wait = int(window_sec - (now - recent[0]))
            return True, max(1, wait)
    return False, 0


def record_bruteforce_failure(ip: str, scope: str) -> None:
    key = f"{scope}:{ip}"
    with _BF_LOCK:
        _BF_ATTEMPTS.setdefault(key, []).append(time.time())


def clear_bruteforce(ip: str, scope: str) -> None:
    key = f"{scope}:{ip}"
    with _BF_LOCK:
        _BF_ATTEMPTS.pop(key, None)


# ---------- Public Trust Badge SVG & Verification ----------
def get_scan_by_code(scan_code: str) -> Optional[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT id, scan_code, client_id, target, score, grade, timestamp, report_json FROM scans WHERE UPPER(scan_code) = UPPER(?)",
            ((scan_code or "").strip(),),
        ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["report"] = json.loads(d.pop("report_json"))
        return d


def generate_badge_svg(scan_code: str, grade: str = "", score: int = 0, valid: bool = True) -> str:
    if not valid:
        color, right_text = "#64748b", "UNVERIFIED"
    elif grade in ("A+", "A", "A-"):
        color, right_text = "#10b981", f"VERIFIED • {grade} ({score}/100)"
    elif grade in ("B+", "B", "B-"):
        color, right_text = "#38bdf8", f"AUDITED • {grade} ({score}/100)"
    else:
        color, right_text = "#f59e0b", f"IN REMEDIATION • {grade}"

    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="310" height="32" role="img" aria-label="Techhackworld VAPT">
  <rect width="310" height="32" rx="6" fill="#0f172a"/>
  <rect x="148" width="162" height="32" rx="6" fill="{color}"/>
  <rect x="148" width="10" height="32" fill="{color}"/>
  <g fill="#f8fafc" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" font-weight="700">
    <text x="12" y="20">TECHHACKWORLD VAPT</text>
    <text x="158" y="20" fill="#0b1120">{right_text}</text>
  </g>
</svg>'''


# ---------- SARIF v2.1.0 + CSV + Compliance Audit Bundle ZIP ----------
def generate_sarif(report: Dict) -> Dict:
    sev_to_level = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}
    rules, results = [], []
    seen_rules = set()
    for idx, f in enumerate(report.get("findings", []), start=1):
        if f.get("status", "Confirmed") == "False Positive":
            continue
        rid = f"THW-{idx:03d}"
        if rid not in seen_rules:
            seen_rules.add(rid)
            rules.append({
                "id": rid,
                "name": f.get("title", "SecurityFinding")[:80],
                "shortDescription": {"text": f.get("title", "")},
                "fullDescription": {"text": f.get("description", "")},
                "help": {"text": f.get("remediation", "")},
                "properties": {"cwe": f.get("cwe", ""), "owasp": f.get("owasp", ""), "cvss": f.get("cvss_score", "")},
            })
        results.append({
            "ruleId": rid,
            "level": sev_to_level.get(f.get("severity", "Info"), "note"),
            "message": {"text": f"[{f.get('severity')}] {f.get('title')} — {f.get('evidence', '')}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": report.get("target", "target")}}}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Techhackworld VAPT", "version": "2.0", "rules": rules}},
            "results": results,
        }],
    }


def generate_csv(report: Dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Severity", "Status", "CVSS", "Module", "Title", "OWASP", "CWE", "Compliance", "Evidence", "Remediation"])
    for f in report.get("findings", []):
        w.writerow([
            f.get("severity", ""),
            f.get("status", "Confirmed"),
            f.get("cvss_score", ""),
            f.get("module", ""),
            f.get("title", ""),
            f.get("owasp", ""),
            f.get("cwe", ""),
            "; ".join(f.get("compliance", [])),
            f.get("evidence", ""),
            f.get("remediation", ""),
        ])
    return buf.getvalue()


def build_audit_bundle_zip(report: Dict, pdf_bytes: bytes, nginx_cfg: str, apache_cfg: str) -> bytes:
    code = report.get("scan_code") or f"THW-{report.get('id', 0)}"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"Techhackworld-VAPT-{code}.pdf", pdf_bytes)
        zf.writestr(f"Techhackworld-VAPT-{code}.sarif", json.dumps(generate_sarif(report), indent=2))
        zf.writestr(f"Techhackworld-VAPT-{code}.csv", generate_csv(report))
        zf.writestr("patches/nginx-security.conf", nginx_cfg)
        zf.writestr("patches/.htaccess", apache_cfg)
        zf.writestr("metadata.json", json.dumps({
            "scan_code": code,
            "target": report.get("target"),
            "grade": report.get("grade"),
            "score": report.get("score"),
            "timestamp": report.get("timestamp"),
        }, indent=2))
    return buf.getvalue()


def create_db_backup_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if DB_PATH.is_file():
            zf.write(DB_PATH, arcname="scans.db")
        uploads = BASE_DIR / "uploads"
        if uploads.is_dir():
            for fp in uploads.rglob("*"):
                if fp.is_file():
                    zf.write(fp, arcname=f"uploads/{fp.relative_to(uploads)}")
    return buf.getvalue()

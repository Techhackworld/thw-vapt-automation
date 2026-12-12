import csv
import hashlib
import io
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List
from urllib.parse import urlparse

DB_PATH = Path(__file__).resolve().parent.parent / "scans.db"
CONSENT_VERSION = "v1.0-THW-ROE"

CONSENT_CLAUSES = [
    "I confirm that I am the legal owner of the target website/domain or hold explicit written authorization from the owner to perform automated vulnerability testing.",
    "I accept sole legal, regulatory, and operational responsibility for all scans initiated from my account and agree to indemnify and hold Techhackworld harmless from any claims arising from unauthorized testing.",
    "I acknowledge that automated security scanning sends active/passive HTTP requests and I accept full responsibility for any WAF alerts, logs, or server-load impact on the target system.",
]


def init_consent_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_consents (
                consent_id TEXT PRIMARY KEY,
                scan_code TEXT DEFAULT '',
                username TEXT NOT NULL,
                client_id TEXT NOT NULL,
                target_url TEXT NOT NULL,
                domain TEXT NOT NULL,
                scan_mode TEXT NOT NULL,
                signer_name TEXT NOT NULL,
                consent_version TEXT NOT NULL,
                ip_address TEXT DEFAULT '',
                user_agent TEXT DEFAULT '',
                evidence_sha256 TEXT NOT NULL,
                accepted_at TEXT NOT NULL,
                created_at REAL NOT NULL
            )
        """)


def record_consent(
    consent_accepted: bool,
    signer_name: str,
    username: str,
    client_id: str,
    target_url: str,
    scan_mode: str,
    ip_address: str = "",
    user_agent: str = "",
    consent_version: str = CONSENT_VERSION,
) -> Dict:
    if consent_accepted is not True:
        raise ValueError("Authorization consent is required before scanning.")

    clean_signer = (signer_name or "").strip()
    if len(clean_signer) < 2 or len(clean_signer) > 120:
        raise ValueError("Enter your Full Name or Organization Name (min 2 chars) to sign consent.")

    now_iso = datetime.now(timezone.utc).isoformat()
    date_tag = datetime.now(timezone.utc).strftime("%Y%m%d")
    consent_id = f"ROE-{date_tag}-{secrets.token_hex(3).upper()}"
    domain = (urlparse(target_url).hostname or target_url).lower()
    clauses_blob = " || ".join(CONSENT_CLAUSES)

    proof_material = "|".join([
        consent_id, username, client_id, target_url, domain, scan_mode,
        clean_signer, consent_version, ip_address, now_iso, clauses_blob,
    ])
    evidence_sha256 = hashlib.sha256(proof_material.encode("utf-8")).hexdigest()

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """INSERT INTO scan_consents
               (consent_id, scan_code, username, client_id, target_url, domain, scan_mode,
                signer_name, consent_version, ip_address, user_agent, evidence_sha256, accepted_at, created_at)
               VALUES (?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                consent_id,
                username or "anonymous",
                client_id or "default",
                target_url,
                domain,
                scan_mode,
                clean_signer,
                consent_version or CONSENT_VERSION,
                ip_address[:64],
                user_agent[:240],
                evidence_sha256,
                now_iso,
                time.time(),
            ),
        )

    return {
        "consent_id": consent_id,
        "signer_name": clean_signer,
        "consent_version": consent_version or CONSENT_VERSION,
        "accepted_at": now_iso,
        "ip_address": ip_address,
        "evidence_sha256": evidence_sha256,
    }


def link_consent_to_scan(consent_id: str, scan_code: str) -> None:
    if not consent_id or not scan_code:
        return
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "UPDATE scan_consents SET scan_code = ? WHERE consent_id = ?",
            (scan_code, consent_id),
        )


def list_consents(limit: int = 100) -> List[Dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM scan_consents ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def export_consents_csv() -> str:
    rows = list_consents(1000)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([
        "Consent ID", "Scan Code", "Username", "Client Workspace", "Target URL",
        "Domain", "Scan Mode", "Signed By", "Version", "IP Address",
        "User-Agent", "Accepted At (UTC)", "Tamper-Evident SHA-256",
    ])
    for r in rows:
        w.writerow([
            r["consent_id"], r["scan_code"], r["username"], r["client_id"],
            r["target_url"], r["domain"], r["scan_mode"], r["signer_name"],
            r["consent_version"], r["ip_address"], r["user_agent"],
            r["accepted_at"], r["evidence_sha256"],
        ])
    return buf.getvalue()

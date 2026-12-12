import hashlib
import re
import sqlite3
import time
from pathlib import Path
from typing import Dict, List
from urllib.parse import urljoin, urlparse
import requests

DB_PATH = Path(__file__).resolve().parent.parent / "scans.db"


def init_supply_chain_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS script_hashes (
                script_url TEXT PRIMARY KEY,
                host TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                updated_at REAL NOT NULL
            )
        """)


def audit_supply_chain(page_url: str, html_body: str, limit: int = 12) -> List[Dict]:
    """Magecart / Third-party JS Supply Chain check (missing SRI + unexpected script hash changes)."""
    if not html_body:
        return []
    page_host = urlparse(page_url).hostname
    script_tags = re.findall(r"<script\b[^>]*>", html_body, re.I)

    findings: List[Dict] = []
    checked = 0

    for tag in script_tags:
        src_m = re.search(r'src=["\']([^"\']+)["\']', tag, re.I)
        if not src_m:
            continue
        full_src = urljoin(page_url, src_m.group(1).strip())
        parsed = urlparse(full_src)
        if parsed.scheme not in ("http", "https") or parsed.hostname == page_host:
            continue

        checked += 1
        if checked > limit:
            break

        has_sri = bool(re.search(r'\bintegrity=["\']sha(256|384|512)-', tag, re.I))
        if not has_sri:
            findings.append({
                "module": "Supply Chain JS",
                "title": "Third-Party Script Missing Subresource Integrity (SRI)",
                "severity": "Medium",
                "owasp": "A03:2025 - Software Supply Chain Failures",
                "cwe": "CWE-353",
                "evidence": f"[{page_url}] External script without integrity hash: {full_src}",
                "description": "External JavaScript loaded without SRI can be silently hijacked (Magecart/skimming attack) if the CDN or vendor is compromised.",
                "remediation": f'Add integrity="sha384-..." and crossorigin="anonymous" to <script src="{full_src}">.',
            })

        try:
            r = requests.get(full_src, headers={"User-Agent": "DefensivePostureAuditor/1.0"}, timeout=5)
            if r.status_code == 200:
                new_hash = hashlib.sha256(r.content).hexdigest()[:24]
                with sqlite3.connect(DB_PATH) as conn:
                    row = conn.execute("SELECT sha256 FROM script_hashes WHERE script_url = ?", (full_src,)).fetchone()
                    if row and row[0] != new_hash:
                        findings.append({
                            "module": "Supply Chain JS",
                            "title": "Third-Party JavaScript Content Changed (Magecart Alert)",
                            "severity": "High",
                            "owasp": "A03:2025 - Software Supply Chain Failures",
                            "cwe": "CWE-494",
                            "evidence": f"[{page_url}] {full_src} hash changed ({row[0]} -> {new_hash})",
                            "description": "An external script loaded by this page changed unexpectedly since the previous baseline scan.",
                            "remediation": "Verify the script update with the vendor immediately and pin the expected version with an SRI hash.",
                        })
                    conn.execute(
                        "INSERT OR REPLACE INTO script_hashes (script_url, host, sha256, updated_at) VALUES (?, ?, ?, ?)",
                        (full_src, page_host or "", new_hash, time.time()),
                    )
        except requests.RequestException:
            continue

    return findings

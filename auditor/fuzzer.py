import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urljoin
import requests

WORDLIST_PATH = Path(__file__).resolve().parent.parent / "wordlists" / "common.txt"
BASE_HEADERS = {"User-Agent": "DefensivePostureAuditor/1.0"}


def _load_words(limit: int = 250) -> List[str]:
    if not WORDLIST_PATH.is_file():
        return ["admin", "login", "dashboard", "api", "backup", "config", "uploads", "staging", "dev"]
    words = []
    with open(WORDLIST_PATH, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            w = line.strip().lstrip("/")
            if w and not w.startswith("#"):
                words.append(w)
            if len(words) >= limit:
                break
    return words


def fuzz_directories(
    base_url: str,
    max_words: int = 250,
    threads: int = 10,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Dict:
    headers = {**BASE_HEADERS, **(extra_headers or {})}
    base = base_url.rstrip("/") + "/"

    # Wildcard / soft-404 baseline check
    baseline_len = -1
    baseline_status = 404
    try:
        rand_resp = requests.get(urljoin(base, f"thw-nonexistent-{uuid.uuid4().hex[:8]}"), headers=headers, timeout=5, allow_redirects=False)
        baseline_status = rand_resp.status_code
        baseline_len = len(rand_resp.content)
    except requests.RequestException:
        pass

    words = _load_words(limit=max_words)
    discovered = []
    findings = []

    def check_word(word: str):
        target = urljoin(base, word)
        try:
            r = requests.get(target, headers=headers, timeout=5, allow_redirects=False)
            if r.status_code in (200, 204, 301, 302, 307, 401, 403):
                # Skip soft-404s matching baseline status & length
                if r.status_code == baseline_status and abs(len(r.content) - baseline_len) < 40:
                    return None
                return {
                    "url": target,
                    "path": "/" + word,
                    "status": r.status_code,
                    "length": len(r.content),
                    "location": r.headers.get("Location", ""),
                }
        except requests.RequestException:
            return None
        return None

    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = [ex.submit(check_word, w) for w in words]
        for fut in as_completed(futures):
            res = fut.result()
            if res:
                discovered.append(res)

    discovered.sort(key=lambda x: (x["status"], x["path"]))

    sensitive_keywords = ("admin", "backup", "config", "db", "debug", "env", "git", "internal", "phpinfo", "staging", "test", "upload")
    for item in discovered:
        if item["status"] in (200, 301, 302) and any(k in item["path"].lower() for k in sensitive_keywords):
            findings.append({
                "module": "Directory Fuzzing",
                "title": f"Accessible Sensitive Path Discovered ({item['path']})",
                "severity": "Medium" if item["status"] == 200 else "Low",
                "owasp": "A02:2025 - Security Misconfiguration",
                "cwe": "CWE-538",
                "evidence": f"HTTP {item['status']} ({item['length']} bytes) at {item['url']}",
                "description": f"Automated directory fuzzing discovered an accessible path at {item['path']}.",
                "remediation": "Restrict access with authentication/IP allowlists or remove unused routes from production.",
            })

    return {"discovered": discovered, "findings": findings, "tested_words": len(words)}

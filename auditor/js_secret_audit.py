import re
from typing import Dict, List
import requests

SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "Stripe Live Key": r"sk_live_[0-9a-zA-Z]{24}",
    "Generic Bearer Token": r"Bearer\s+[a-zA-Z0-9\-._~+/]+=*",
    "Hardcoded Secret/Password": r"(?i)(api_key|secret|password|token)['\"]?\s*[:=]\s*['\"]([a-zA-Z0-9_\-]{12,})['\"]",
}


def scan_js_content(js_url: str, content: str) -> List[Dict]:
    findings = []
    for name, pattern in SECRET_PATTERNS.items():
        matches = re.findall(pattern, content)
        if matches:
            findings.append({
                "module": "JS Secrets",
                "title": f"Potential {name} Exposed in JavaScript",
                "severity": "Critical" if name in ("AWS Access Key", "Stripe Live Key") else "High",
                "owasp": "A02:2025 - Security Misconfiguration",
                "cwe": "CWE-798",
                "evidence": f"[{js_url}] {len(matches)} match(es) detected",
                "description": f"Hardcoded {name} pattern was found in a publicly accessible JavaScript file.",
                "remediation": "Remove secrets from frontend JS bundles immediately, rotate exposed keys, and move sensitive calls to the backend.",
            })
    return findings


def scan_js_urls(js_urls: List[str]) -> List[Dict]:
    all_findings = []
    for url in js_urls:
        try:
            resp = requests.get(url, headers={"User-Agent": "DefensivePostureAuditor/1.0"}, timeout=5)
            if resp.status_code == 200:
                all_findings.extend(scan_js_content(url, resp.text))
        except requests.RequestException:
            continue
    return all_findings


def extract_js_urls(page_url: str, html_body: str, limit: int = 15) -> List[str]:
    from urllib.parse import urljoin
    if not html_body:
        return []
    srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html_body, re.I)
    urls = []
    for s in srcs:
        full = urljoin(page_url, s.strip())
        if full.startswith(("http://", "https://")) and full not in urls:
            urls.append(full)
        if len(urls) >= limit:
            break
    return urls

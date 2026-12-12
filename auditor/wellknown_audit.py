from typing import Dict, List
from urllib.parse import urljoin
import requests

SENSITIVE_HINTS = ("/admin", "/backup", "/config", "/.git", "/.env", "/staging", "/internal", "/debug")


def audit_wellknown(base_url: str, timeout: int = 8) -> List[Dict]:
    findings = []
    headers = {"User-Agent": "DefensivePostureAuditor/1.0"}

    # 1. Check RFC 9116 security.txt
    sec_url = urljoin(base_url, "/.well-known/security.txt")
    try:
        r = requests.get(sec_url, headers=headers, timeout=timeout)
        if r.status_code != 200 or "contact:" not in r.text.lower():
            findings.append({
                "module": "Well-Known",
                "title": "Missing /.well-known/security.txt",
                "severity": "Info",
                "owasp": "A05:2021 - Security Misconfiguration",
                "cwe": "CWE-200",
                "evidence": f"HTTP {r.status_code} at {sec_url}",
                "description": "No RFC 9116 security.txt file found to guide responsible vulnerability reporting.",
                "remediation": "Publish /.well-known/security.txt with Contact, Expires, and Policy fields.",
            })
    except requests.RequestException:
        pass

    # 2. Check robots.txt for sensitive disallowed paths
    robots_url = urljoin(base_url, "/robots.txt")
    try:
        r = requests.get(robots_url, headers=headers, timeout=timeout)
        if r.status_code == 200:
            flagged = []
            for line in r.text.splitlines():
                line_s = line.strip()
                if line_s.lower().startswith("disallow:"):
                    path = line_s.split(":", 1)[1].strip()
                    if any(hint in path.lower() for hint in SENSITIVE_HINTS):
                        flagged.append(path)
            if flagged:
                findings.append({
                    "module": "Well-Known",
                    "title": "Sensitive Paths Disclosed in robots.txt",
                    "severity": "Low",
                    "owasp": "A05:2021 - Security Misconfiguration",
                    "cwe": "CWE-200",
                    "evidence": ", ".join(flagged[:8]),
                    "description": "Listing sensitive routes in robots.txt exposes internal structure to reconnaissance.",
                    "remediation": "Protect sensitive endpoints with authentication/access controls rather than robots.txt.",
                })
    except requests.RequestException:
        pass

    return findings

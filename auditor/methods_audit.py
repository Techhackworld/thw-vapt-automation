from typing import Dict, List
import requests

RISKY_METHODS = {"TRACE", "TRACK", "PUT", "DELETE", "CONNECT"}


def audit_methods(url: str, timeout: int = 8) -> List[Dict]:
    findings = []
    try:
        resp = requests.options(
            url,
            headers={"User-Agent": "DefensivePostureAuditor/1.0"},
            timeout=timeout,
            allow_redirects=True,
        )
    except requests.RequestException:
        return findings

    allow_header = resp.headers.get("Allow", "") or resp.headers.get("Access-Control-Allow-Methods", "")
    if not allow_header:
        return findings

    methods = {m.strip().upper() for m in allow_header.split(",") if m.strip()}
    flagged = sorted(methods.intersection(RISKY_METHODS))

    if flagged:
        findings.append({
            "module": "HTTP Methods",
            "title": f"Potentially Risky HTTP Methods Advertised ({', '.join(flagged)})",
            "severity": "Medium" if "TRACE" in flagged or "PUT" in flagged or "DELETE" in flagged else "Low",
            "owasp": "A05:2021 - Security Misconfiguration",
            "cwe": "CWE-749",
            "evidence": f"Allow: {allow_header}",
            "description": "Unnecessary HTTP methods increase attack surface (e.g., TRACE can aid Cross-Site Tracing; PUT/DELETE may allow unintended modifications).",
            "remediation": "Disable unused HTTP methods in your web server or reverse proxy and allow only GET, POST, HEAD, and OPTIONS where needed.",
        })

    return findings

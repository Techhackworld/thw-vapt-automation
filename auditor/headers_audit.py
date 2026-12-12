from typing import Dict, List

REQUIRED_HEADERS = [
    {"header": "Strict-Transport-Security", "severity": "High", "owasp": "A05:2021 - Security Misconfiguration", "cwe": "CWE-319", "description": "HSTS is missing.", "remediation": "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"},
    {"header": "Content-Security-Policy", "severity": "High", "owasp": "A03:2021 - Injection", "cwe": "CWE-693", "description": "CSP is missing.", "remediation": "Content-Security-Policy: default-src 'self'; object-src 'none';"},
    {"header": "X-Content-Type-Options", "severity": "Medium", "owasp": "A05:2021 - Security Misconfiguration", "cwe": "CWE-693", "description": "Missing nosniff directive.", "remediation": "X-Content-Type-Options: nosniff"},
    {"header": "X-Frame-Options", "severity": "Medium", "owasp": "A05:2021 - Security Misconfiguration", "cwe": "CWE-1021", "description": "Missing clickjacking protection.", "remediation": "X-Frame-Options: DENY"},
    {"header": "Referrer-Policy", "severity": "Low", "owasp": "A05:2021 - Security Misconfiguration", "cwe": "CWE-200", "description": "No Referrer-Policy set.", "remediation": "Referrer-Policy: strict-origin-when-cross-origin"},
    {"header": "Permissions-Policy", "severity": "Low", "owasp": "A05:2021 - Security Misconfiguration", "cwe": "CWE-693", "description": "Permissions-Policy not configured.", "remediation": "Permissions-Policy: geolocation=(), microphone=(), camera=()"},
]

def audit_headers(headers: Dict[str, str]) -> List[Dict]:
    findings = []
    lower_headers = {k.lower(): v for k, v in headers.items()}
    for check in REQUIRED_HEADERS:
        if check["header"].lower() not in lower_headers:
            findings.append({
                "module": "HTTP Headers",
                "title": f"Missing {check['header']} Header",
                "severity": check["severity"],
                "owasp": check["owasp"],
                "cwe": check["cwe"],
                "evidence": "Header not present in HTTP response.",
                "description": check["description"],
                "remediation": check["remediation"],
            })
    for leak_header in ("Server", "X-Powered-By", "X-AspNet-Version"):
        val = lower_headers.get(leak_header.lower())
        if val:
            findings.append({
                "module": "HTTP Headers",
                "title": f"Technology Disclosure via {leak_header}",
                "severity": "Info",
                "owasp": "A05:2021 - Security Misconfiguration",
                "cwe": "CWE-200",
                "evidence": f"{leak_header}: {val}",
                "description": "Server or framework version disclosed.",
                "remediation": f"Suppress or sanitize the {leak_header} header.",
            })
    return findings

from typing import Dict, List


def audit_csp(headers: Dict[str, str]) -> List[Dict]:
    findings = []
    lower_headers = {k.lower(): v for k, v in headers.items()}
    csp = lower_headers.get("content-security-policy", "")
    if not csp:
        return findings

    csp_lower = csp.lower()
    if "'unsafe-inline'" in csp_lower:
        findings.append({
            "module": "CSP Quality",
            "title": "CSP Allows 'unsafe-inline'",
            "severity": "Medium",
            "owasp": "A03:2021 - Injection",
            "cwe": "CWE-693",
            "evidence": csp,
            "description": "'unsafe-inline' weakens XSS protection by permitting inline scripts or styles.",
            "remediation": "Remove 'unsafe-inline' and use cryptographic nonces or SHA-256 hashes instead.",
        })

    if "'unsafe-eval'" in csp_lower:
        findings.append({
            "module": "CSP Quality",
            "title": "CSP Allows 'unsafe-eval'",
            "severity": "Medium",
            "owasp": "A03:2021 - Injection",
            "cwe": "CWE-693",
            "evidence": csp,
            "description": "'unsafe-eval' allows dynamic code execution via eval() and similar functions.",
            "remediation": "Remove 'unsafe-eval' and refactor code to avoid dynamic evaluation.",
        })

    if "default-src *" in csp_lower or "script-src *" in csp_lower:
        findings.append({
            "module": "CSP Quality",
            "title": "Overly Broad Wildcard (*) in CSP",
            "severity": "High",
            "owasp": "A05:2021 - Security Misconfiguration",
            "cwe": "CWE-693",
            "evidence": csp,
            "description": "Wildcard source directives allow loading resources from arbitrary external origins.",
            "remediation": "Restrict default-src and script-src to 'self' and explicit trusted domains.",
        })

    return findings

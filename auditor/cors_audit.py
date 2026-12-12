from typing import Dict, List
import requests


def audit_cors(url: str, timeout: int = 8) -> List[Dict]:
    findings = []
    test_origin = "https://untrusted-audit-check.invalid"
    try:
        resp = requests.get(url, headers={"Origin": test_origin, "User-Agent": "DefensivePostureAuditor/1.0"}, timeout=timeout)
    except requests.RequestException:
        return findings

    acao = resp.headers.get("Access-Control-Allow-Origin", "")
    acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()

    if acao == test_origin and acac == "true":
        findings.append({
            "module": "CORS", "title": "Reflected Origin with Credentials Allowed", "severity": "High",
            "owasp": "A01:2021 - Broken Access Control", "cwe": "CWE-942",
            "evidence": f"ACAO: {acao}, ACAC: {acac}",
            "description": "Server reflects arbitrary Origin while allowing credentials.",
            "remediation": "Validate Origin against an explicit server-side allowlist.",
        })
    elif acao == "*":
        findings.append({
            "module": "CORS", "title": "Permissive Wildcard CORS Policy", "severity": "Info",
            "owasp": "A05:2021 - Security Misconfiguration", "cwe": "CWE-942",
            "evidence": "Access-Control-Allow-Origin: *",
            "description": "Any external origin can read responses from this endpoint.",
            "remediation": "Restrict Access-Control-Allow-Origin to trusted domains if data is sensitive.",
        })
    return findings

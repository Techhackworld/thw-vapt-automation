from typing import Dict, List
import requests


def audit_cookies(response: requests.Response) -> List[Dict]:
    findings = []
    raw_cookies = []
    if hasattr(response.raw, "headers") and hasattr(response.raw.headers, "getlist"):
        raw_cookies = response.raw.headers.getlist("Set-Cookie")
    elif "Set-Cookie" in response.headers:
        raw_cookies = [response.headers["Set-Cookie"]]

    for raw_cookie in raw_cookies:
        cookie_name = raw_cookie.split("=", 1)[0].strip()
        lower_cookie = raw_cookie.lower()
        missing = [flag for flag in ("Secure", "HttpOnly", "SameSite") if flag.lower() not in lower_cookie]
        if missing:
            findings.append({
                "module": "Cookies",
                "title": f"Insecure Cookie Flags on '{cookie_name}'",
                "severity": "Medium",
                "owasp": "A07:2021 - Identification and Authentication Failures",
                "cwe": "CWE-614",
                "evidence": f"Missing attributes: {', '.join(missing)}",
                "description": "Cookie is missing recommended security flags.",
                "remediation": f"Set {cookie_name} with Secure; HttpOnly; SameSite=Lax.",
            })
    return findings

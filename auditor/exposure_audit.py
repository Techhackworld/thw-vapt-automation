import json
from typing import Dict, List
from urllib.parse import urljoin
import requests

HEADERS = {"User-Agent": "DefensivePostureAuditor/1.0"}


def _is_html(text: str) -> bool:
    sample = text[:300].lower()
    return "<!doctype html" in sample or "<html" in sample


def audit_exposures(base_url: str, timeout: int = 6) -> List[Dict]:
    findings = []

    checks = [
        (
            "/.git/HEAD",
            "Exposed Git Repository Metadata (/.git/HEAD)",
            "Critical",
            "CWE-538",
            lambda r: r.status_code == 200 and "ref: refs/" in r.text and not _is_html(r.text),
            "Block public access to /.git in your web server or reverse proxy config.",
        ),
        (
            "/.env",
            "Exposed Environment File (/.env)",
            "Critical",
            "CWE-200",
            lambda r: r.status_code == 200 and not _is_html(r.text) and any(k in r.text for k in ("APP_KEY=", "DB_PASSWORD=", "SECRET_KEY=", "API_KEY=")),
            "Remove .env from the web root immediately and rotate all exposed secrets.",
        ),
        (
            "/.DS_Store",
            "Exposed macOS Directory Metadata (/.DS_Store)",
            "Low",
            "CWE-538",
            lambda r: r.status_code == 200 and r.content.startswith(b"\x00\x00\x00\x01Bud1"),
            "Delete .DS_Store files from deployment artifacts and block dotfile access.",
        ),
    ]

    for path, title, severity, cwe, validator, remediation in checks:
        target = urljoin(base_url, path)
        try:
            r = requests.get(target, headers=HEADERS, timeout=timeout, allow_redirects=False)
            if validator(r):
                findings.append({
                    "module": "Exposed Files",
                    "title": title,
                    "severity": severity,
                    "owasp": "A02:2025 - Security Misconfiguration",
                    "cwe": cwe,
                    "evidence": f"HTTP {r.status_code} verified at {target}",
                    "description": f"Sensitive file or metadata is publicly accessible at {path}.",
                    "remediation": remediation,
                })
        except requests.RequestException:
            continue

    # API Docs (Swagger / OpenAPI)
    for api_path in ("/swagger.json", "/openapi.json", "/v2/api-docs"):
        target = urljoin(base_url, api_path)
        try:
            r = requests.get(target, headers=HEADERS, timeout=timeout, allow_redirects=False)
            if r.status_code == 200 and not _is_html(r.text):
                data = json.loads(r.text)
                if isinstance(data, dict) and ("openapi" in data or "swagger" in data):
                    findings.append({
                        "module": "API Exposure",
                        "title": f"Publicly Accessible API Specification ({api_path})",
                        "severity": "Low",
                        "owasp": "A02:2025 - Security Misconfiguration",
                        "cwe": "CWE-200",
                        "evidence": f"Valid OpenAPI/Swagger JSON at {target}",
                        "description": "Public API schemas expose internal endpoints, parameters, and data models.",
                        "remediation": "Restrict API documentation endpoints to authenticated or internal networks in production.",
                    })
                    break
        except Exception:
            continue

    # GraphQL Introspection check
    gql_url = urljoin(base_url, "/graphql")
    try:
        r = requests.post(
            gql_url,
            json={"query": "{ __schema { queryType { name } } }"},
            headers={**HEADERS, "Content-Type": "application/json"},
            timeout=timeout,
        )
        if r.status_code == 200 and "__schema" in r.text:
            findings.append({
                "module": "API Exposure",
                "title": "GraphQL Introspection Enabled in Production",
                "severity": "Medium",
                "owasp": "A02:2025 - Security Misconfiguration",
                "cwe": "CWE-200",
                "evidence": f"Introspection query succeeded at {gql_url}",
                "description": "Enabled GraphQL introspection allows anyone to enumerate the entire API schema.",
                "remediation": "Disable GraphQL introspection in production environments.",
            })
    except requests.RequestException:
        pass

    return findings

import json
from typing import Dict, List, Optional
from urllib.parse import urljoin
import requests

from auditor.safety import validate_target_url


def _extract_endpoints(spec: Dict, base_override: str = "") -> List[Dict]:
    endpoints: List[Dict] = []

    # OpenAPI 3.x / Swagger 2.0
    if "paths" in spec and isinstance(spec["paths"], dict):
        base = base_override
        if not base and spec.get("servers"):
            base = spec["servers"][0].get("url", "")
        if not base and spec.get("host"):
            scheme = (spec.get("schemes") or ["https"])[0]
            base = f"{scheme}://{spec['host']}{spec.get('basePath', '')}"
        for path, methods in spec["paths"].items():
            if not isinstance(methods, dict):
                continue
            for m in methods.keys():
                if m.upper() in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
                    endpoints.append({"method": m.upper(), "url": urljoin(base.rstrip("/") + "/", path.lstrip("/")), "path": path})

    # Postman Collection v2.1
    elif "item" in spec and isinstance(spec["item"], list):
        def walk(items):
            for it in items:
                if "item" in it:
                    walk(it["item"])
                elif "request" in it:
                    req = it["request"]
                    method = (req.get("method") or "GET").upper()
                    url_obj = req.get("url", "")
                    raw_url = url_obj.get("raw", "") if isinstance(url_obj, dict) else str(url_obj)
                    if raw_url:
                        endpoints.append({"method": method, "url": raw_url, "path": it.get("name", raw_url)})
        walk(spec["item"])

    return endpoints[:40]


def test_api_spec(raw_json: str, base_url: str = "", extra_headers: Optional[Dict[str, str]] = None) -> Dict:
    spec = json.loads(raw_json)
    endpoints = _extract_endpoints(spec, base_override=base_url)
    if not endpoints:
        raise ValueError("No endpoints found. Provide valid OpenAPI/Swagger or Postman Collection JSON.")

    results = []
    findings = []
    sensitive_keys = ("password", "secret", "api_key", "private_key", "ssn", "credit_card", "token")

    for ep in endpoints:
        try:
            clean_url = validate_target_url(ep["url"])
        except ValueError:
            continue

        # 1. Test WITHOUT auth headers (check for unauthenticated exposure)
        unauth_status = 0
        leaked_keys = []
        try:
            r = requests.request(ep["method"], clean_url, headers={"User-Agent": "DefensivePostureAuditor/1.0"}, timeout=6)
            unauth_status = r.status_code
            body_low = r.text[:4000].lower()
            if unauth_status == 200:
                leaked_keys = [k for k in sensitive_keys if f'"{k}"' in body_low]
                if any(s in ep["path"].lower() for s in ("admin", "user", "account", "order", "invoice", "profile", "private")):
                    findings.append({
                        "module": "API Security",
                        "title": f"Potential Unauthenticated API Access ({ep['method']} {ep['path']})",
                        "severity": "High",
                        "owasp": "API2:2023 - Broken Authentication",
                        "cwe": "CWE-306",
                        "evidence": f"HTTP 200 returned without Authorization header at {clean_url}",
                        "description": "Sensitive API endpoint returned HTTP 200 without authentication credentials.",
                        "remediation": "Enforce authentication and object-level authorization (BOLA) middleware on this route.",
                    })
                if leaked_keys:
                    findings.append({
                        "module": "API Security",
                        "title": f"Sensitive Data Fields Exposed in API Response ({ep['path']})",
                        "severity": "High",
                        "owasp": "API3:2023 - Broken Object Property Level Authorization",
                        "cwe": "CWE-200",
                        "evidence": f"Keys found at {clean_url}: {', '.join(leaked_keys)}",
                        "description": "API response includes sensitive property names that should be stripped from public payloads.",
                        "remediation": "Use strict DTOs/serializers to whitelist only required response fields.",
                    })
        except requests.RequestException:
            pass

        # 2. Check TRACE verb tampering
        trace_enabled = False
        try:
            tr = requests.request("TRACE", clean_url, headers={"User-Agent": "DefensivePostureAuditor/1.0", **(extra_headers or {})}, timeout=4)
            if tr.status_code == 200:
                trace_enabled = True
                findings.append({
                    "module": "API Security",
                    "title": f"HTTP TRACE Verb Enabled on API ({ep['path']})",
                    "severity": "Low",
                    "owasp": "A02:2025 - Security Misconfiguration",
                    "cwe": "CWE-693",
                    "evidence": f"TRACE returned HTTP 200 at {clean_url}",
                    "description": "TRACE method is enabled on this API endpoint.",
                    "remediation": "Disable TRACE/TRACK HTTP methods at the API gateway or web server.",
                })
        except requests.RequestException:
            pass

        results.append({
            "method": ep["method"],
            "url": clean_url,
            "unauth_status": unauth_status,
            "leaked_keys": leaked_keys,
            "trace_enabled": trace_enabled,
        })

    return {"tested": len(results), "endpoints": results, "findings": findings}

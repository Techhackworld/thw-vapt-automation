from typing import Dict, List


def audit_cache_and_ratelimit(url: str, headers: Dict[str, str]) -> List[Dict]:
    findings = []
    lower = {k.lower(): v for k, v in headers.items()}

    cc = lower.get("cache-control", "").lower()
    if not cc or ("no-store" not in cc and "private" not in cc):
        findings.append({
            "module": "Cache & Rate Limit",
            "title": "Missing Restrictive Cache-Control Header",
            "severity": "Low",
            "owasp": "A02:2025 - Security Misconfiguration",
            "cwe": "CWE-525",
            "evidence": f"[{url}] Cache-Control: {cc or 'Not Set'}",
            "description": "Pages without 'no-store' or 'private' may be cached by shared proxies or browsers.",
            "remediation": "For sensitive or authenticated routes, set: Cache-Control: no-store, no-cache, must-revalidate",
        })

    rl_keys = ("x-ratelimit-limit", "ratelimit-limit", "retry-after", "x-rate-limit-limit")
    if not any(k in lower for k in rl_keys):
        findings.append({
            "module": "Cache & Rate Limit",
            "title": "No Rate-Limiting Headers Detected",
            "severity": "Info",
            "owasp": "A06:2025 - Insecure Design",
            "cwe": "CWE-770",
            "evidence": f"[{url}] No X-RateLimit-* or RateLimit-* headers present",
            "description": "No standard rate-limiting headers were observed (verify WAF or gateway throttling is active).",
            "remediation": "Enforce request rate limits on authentication and API endpoints via your gateway or WAF.",
        })

    return findings

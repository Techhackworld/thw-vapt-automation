import base64
import json
import re
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse
import requests

UA = {"User-Agent": "DefensivePostureAuditor/1.0"}
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b")
SENSITIVE_CLAIM_KEYS = {"email", "phone", "mobile", "address", "dob", "pan", "aadhaar", "ssn", "password", "secret"}


def _root_domain(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return host.lower()
    if parts[-1] in ("in", "uk", "au", "jp") and parts[-2] in ("co", "org", "gov", "ac", "net"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _b64url_json(segment: str) -> Optional[Dict]:
    try:
        pad = "=" * (-len(segment) % 4)
        raw = base64.urlsafe_b64decode(segment + pad)
        obj = json.loads(raw.decode("utf-8", errors="replace"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def analyze_jwt_hygiene(token: str, source_label: str = "Submitted Token") -> Dict:
    """Defensive JWT configuration linter (no cracking, signing, or forging)."""
    parts = (token or "").strip().split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT format. Expected header.payload.signature.")

    header = _b64url_json(parts[0])
    payload = _b64url_json(parts[1])
    if not header or not payload:
        raise ValueError("Unable to decode JWT header or payload JSON.")

    issues: List[Dict] = []
    alg = str(header.get("alg", "")).strip()
    if not alg or alg.lower() == "none":
        issues.append({
            "severity": "High",
            "title": "JWT Uses Unsecured 'none' Algorithm",
            "detail": f"[{source_label}] Header specifies alg='{alg or 'missing'}'.",
            "remediation": "Enforce an explicit allowlist of strong algorithms (e.g., RS256, ES256, or HS256 with strong server-side secrets) and reject 'none'.",
        })

    exp = payload.get("exp")
    iat = payload.get("iat")
    if exp is None:
        issues.append({
            "severity": "Medium",
            "title": "JWT Missing Expiration ('exp') Claim",
            "detail": f"[{source_label}] Token has no 'exp' timestamp and may remain valid indefinitely.",
            "remediation": "Set short-lived 'exp' claims (e.g., 15-60 minutes) and rotate refresh tokens securely.",
        })
    elif isinstance(exp, (int, float)):
        now = time.time()
        ref = iat if isinstance(iat, (int, float)) else now
        ttl_days = (exp - ref) / 86400.0
        if ttl_days > 30:
            issues.append({
                "severity": "Low",
                "title": f"Excessive JWT Lifetime ({int(ttl_days)} days)",
                "detail": f"[{source_label}] Token validity exceeds 30 days.",
                "remediation": "Reduce access token lifetime and use short-lived sessions with server-side revocation.",
            })

    pii_keys = sorted(k for k in payload.keys() if str(k).lower() in SENSITIVE_CLAIM_KEYS)
    if pii_keys:
        issues.append({
            "severity": "Medium",
            "title": f"Sensitive / PII Claim Key(s) Present in Unencrypted JWT Payload",
            "detail": f"[{source_label}] Payload contains claim keys: {', '.join(pii_keys)} (JWT payloads are Base64URL-encoded, not encrypted).",
            "remediation": "Store only opaque subject identifiers ('sub') inside JWT claims and fetch PII server-side, or use JWE encryption.",
        })

    return {
        "header": {"alg": header.get("alg"), "typ": header.get("typ"), "kid": header.get("kid")},
        "claim_keys": sorted(str(k) for k in payload.keys()),
        "issue_count": len(issues),
        "issues": issues,
    }


def _check_sourcemap_exposure(target_url: str, host: str) -> List[Dict]:
    """Checks only whether production JS assets expose .js.map via headers/HEAD (no content scraping)."""
    findings: List[Dict] = []
    try:
        r = requests.get(target_url, headers=UA, timeout=6)
        html = r.text[:250000]
    except requests.RequestException:
        return findings

    script_srcs = re.findall(r"<script\b[^>]*src=[\"']([^\"']+\.js(?:\?[^\"']*)?)[\"']", html, re.I)
    same_origin_scripts: List[str] = []
    for src in script_srcs:
        full = urljoin(target_url, src)
        p = urlparse(full)
        if (p.hostname or "").lower() == host and full not in same_origin_scripts:
            same_origin_scripts.append(full)

    exposed_maps: List[str] = []
    for js_url in same_origin_scripts[:8]:
        try:
            hr = requests.head(js_url, headers=UA, timeout=3.5, allow_redirects=True)
            sm_hdr = hr.headers.get("SourceMap") or hr.headers.get("X-SourceMap")
            if sm_hdr:
                exposed_maps.append(f"{js_url} (Header: {sm_hdr})")
                continue
            clean_base = js_url.split("?", 1)[0]
            map_url = clean_base + ".map"
            mr = requests.head(map_url, headers=UA, timeout=3.5, allow_redirects=False)
            ctype = (mr.headers.get("Content-Type") or "").lower()
            if mr.status_code == 200 and "text/html" not in ctype:
                exposed_maps.append(map_url)
        except requests.RequestException:
            continue

    if exposed_maps:
        findings.append({
            "module": "Build Hygiene Addon",
            "title": f"Public JavaScript Source Maps Exposed in Production ({len(exposed_maps)} file(s))",
            "severity": "Medium",
            "owasp": "A02:2025 - Security Misconfiguration",
            "cwe": "CWE-540",
            "compliance": ["OWASP Top 10:2025", "CERT-In CISG-2025-02"],
            "evidence": f"[{target_url}] Publicly reachable source map(s): {', '.join(exposed_maps[:4])}",
            "description": "JavaScript source maps (.js.map) are publicly served in production, exposing original unminified frontend source code structure.",
            "remediation": "Disable public source map generation in production builds (e.g., devtool: false / sourcemap: 'hidden') or restrict *.map access in your web server.",
        })
    return findings


def _check_ct_certificate_inventory(host: str) -> List[Dict]:
    """Passive Certificate Transparency log inventory via crt.sh (zero active probing)."""
    findings: List[Dict] = []
    dom = _root_domain(host)
    if not dom or dom in ("localhost", "127.0.0.1"):
        return findings

    try:
        r = requests.get(
            "https://crt.sh/",
            params={"q": f"%.{dom}", "output": "json"},
            headers=UA,
            timeout=6,
        )
        if r.status_code != 200:
            return findings
        rows = r.json()
        if not isinstance(rows, list):
            return findings
    except Exception:
        return findings

    names = set()
    for row in rows[:250]:
        raw = str(row.get("name_value") or "")
        for item in raw.splitlines():
            h = item.strip().lower().lstrip("*.")
            if h.endswith("." + dom) and h != host and h != f"www.{dom}":
                names.add(h)

    if not names:
        return findings

    sorted_names = sorted(names)
    non_prod = [n for n in sorted_names if any(k in n for k in ("dev", "stage", "staging", "test", "uat", "beta", "old", "admin", "internal"))]

    if non_prod:
        findings.append({
            "module": "CT Asset Inventory Addon",
            "title": f"Non-Production / Administrative Subdomains in Public CT Logs ({len(non_prod)} found)",
            "severity": "Low",
            "owasp": "A02:2025 - Security Misconfiguration",
            "cwe": "CWE-200",
            "compliance": ["ISO 27001 A.5.9", "CERT-In CISG-2025-03"],
            "evidence": f"[crt.sh {dom}] Passive CT log entries: {', '.join(non_prod[:8])}",
            "description": "Public Certificate Transparency logs list staging, dev, test, or admin subdomains associated with this domain. Forgotten non-production hosts increase attack surface.",
            "remediation": "Review all listed subdomains in your asset inventory, decommission unused hosts, and place internal/staging environments behind VPN or Zero-Trust authentication.",
        })
    else:
        findings.append({
            "module": "CT Asset Inventory Addon",
            "title": f"Passive Certificate Transparency Subdomain Inventory ({len(sorted_names)} host(s))",
            "severity": "Info",
            "owasp": "Asset Management",
            "cwe": "CWE-200",
            "compliance": ["ISO 27001 A.5.9"],
            "evidence": f"[crt.sh {dom}] Subdomains observed in public CT logs: {', '.join(sorted_names[:10])}",
            "description": "Informational inventory of subdomains recorded in public Certificate Transparency logs for periodic review.",
            "remediation": "Verify that every listed subdomain is authorized, actively patched, and covered by your security monitoring scope.",
        })
    return findings


def _check_response_jwt_hygiene(target_url: str, extra_headers: Optional[Dict[str, str]] = None) -> List[Dict]:
    findings: List[Dict] = []
    hdrs = {**UA, **(extra_headers or {})}
    try:
        r = requests.get(target_url, headers=hdrs, timeout=6)
    except requests.RequestException:
        return findings

    raw_cookies = r.headers.get("Set-Cookie") or ""
    candidates: List[Tuple[str, str]] = []
    for m in JWT_RE.finditer(raw_cookies):
        candidates.append(("Response Set-Cookie", m.group(0)))

    auth_hdr = (extra_headers or {}).get("Authorization") or (extra_headers or {}).get("authorization") or ""
    for m in JWT_RE.finditer(auth_hdr):
        candidates.append(("Configured Authorization Header", m.group(0)))

    seen = set()
    for src_label, tok in candidates[:3]:
        if tok in seen:
            continue
        seen.add(tok)
        try:
            res = analyze_jwt_hygiene(tok, source_label=src_label)
        except ValueError:
            continue
        for iss in res["issues"]:
            findings.append({
                "module": "JWT Hygiene Addon",
                "title": iss["title"],
                "severity": iss["severity"],
                "owasp": "A07:2025 - Authentication Failures",
                "cwe": "CWE-347",
                "compliance": ["OWASP Top 10:2025", "OWASP ASVS V3.5", "DPDP Act Sec 8(5)"],
                "evidence": iss["detail"],
                "description": "Automated JWT configuration inspection identified a token hardening weakness.",
                "remediation": iss["remediation"],
            })

    if raw_cookies and JWT_RE.search(raw_cookies):
        low_c = raw_cookies.lower()
        missing_flags = [fl for fl in ("httponly", "secure", "samesite") if fl not in low_c]
        if missing_flags:
            findings.append({
                "module": "JWT Hygiene Addon",
                "title": f"JWT Session Cookie Missing Hardening Flag(s): {', '.join(missing_flags)}",
                "severity": "Medium",
                "owasp": "A07:2025 - Authentication Failures",
                "cwe": "CWE-614",
                "compliance": ["OWASP Top 10:2025", "CERT-In CISG-2025-02"],
                "evidence": f"[{target_url}] Set-Cookie carrying JWT omits: {', '.join(missing_flags)}",
                "description": "JWT stored in a cookie without HttpOnly, Secure, and SameSite flags is more vulnerable to XSS theft or CSRF replay.",
                "remediation": "Set HttpOnly, Secure, and SameSite=Lax (or Strict) on all authentication cookies.",
            })

    return findings


def run_defensive_hygiene_addon(
    target_url: str,
    scan_mode: str = "intermediate",
    extra_headers: Optional[Dict[str, str]] = None,
) -> List[Dict]:
    parsed = urlparse(target_url)
    host = (parsed.hostname or "").lower()
    if not host:
        return []
    out: List[Dict] = []
    out.extend(_check_sourcemap_exposure(target_url, host))
    out.extend(_check_response_jwt_hygiene(target_url, extra_headers=extra_headers))
    if scan_mode in ("intermediate", "deep"):
        out.extend(_check_ct_certificate_inventory(host))
    return out

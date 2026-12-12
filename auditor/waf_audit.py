import socket
from typing import Dict, List
from urllib.parse import urlparse
import dns.resolver

WAF_SIGNATURES = {
    "Cloudflare": ("cf-ray", "cf-cache-status", "cloudflare"),
    "AWS CloudFront / WAF": ("x-amz-cf-id", "x-amz-cf-pop", "awselb"),
    "Akamai": ("akamai", "x-akamai-transformed"),
    "Sucuri": ("x-sucuri-id", "sucuri"),
    "Imperva / Incapsula": ("x-iinfo", "incap_ses", "visid_incap"),
    "Fastly": ("x-fastly-request-id", "fastly"),
}

ORIGIN_SUBS = ("direct", "origin", "cpanel", "ftp", "mail", "webmail", "dev", "staging")


def audit_waf_and_origin(url: str, headers: Dict[str, str]) -> List[Dict]:
    findings = []
    lower_hdrs = {k.lower(): str(v).lower() for k, v in headers.items()}
    blob = " ".join(f"{k}:{v}" for k, v in lower_hdrs.items())

    detected_waf = None
    for waf_name, sigs in WAF_SIGNATURES.items():
        if any(sig in blob for sig in sigs):
            detected_waf = waf_name
            break

    if not detected_waf:
        findings.append({
            "module": "WAF & Origin",
            "title": "No Web Application Firewall (WAF) Detected",
            "severity": "Info",
            "owasp": "A02:2025 - Security Misconfiguration",
            "cwe": "CWE-693",
            "evidence": f"[{url}] No standard WAF headers (Cloudflare, AWS WAF, Akamai, Sucuri) observed.",
            "description": "Without a WAF/CDN layer, the origin server is directly exposed to DDoS, automated bots, and common web exploits.",
            "remediation": "Place the application behind a WAF/CDN (e.g., Cloudflare, AWS WAF) and restrict direct origin IP access.",
        })
        return findings

    # If behind a WAF, check if common subdomains leak a different (origin) IP
    host = urlparse(url).hostname or ""
    root_domain = host[4:] if host.startswith("www.") else host
    try:
        main_ips = {info[4][0] for info in socket.getaddrinfo(host, None)}
    except Exception:
        main_ips = set()

    leaked = []
    for sub in ORIGIN_SUBS:
        candidate = f"{sub}.{root_domain}"
        try:
            ans = dns.resolver.resolve(candidate, "A", lifetime=3)
            ips = {str(r) for r in ans}
            if ips and main_ips and ips.isdisjoint(main_ips):
                leaked.append(f"{candidate} -> {', '.join(sorted(ips))}")
        except Exception:
            continue

    if leaked:
        findings.append({
            "module": "WAF & Origin",
            "title": f"Potential Origin IP Exposure Behind {detected_waf}",
            "severity": "Medium",
            "owasp": "A02:2025 - Security Misconfiguration",
            "cwe": "CWE-200",
            "evidence": "; ".join(leaked[:5]),
            "description": f"Site uses {detected_waf}, but related DNS records resolve to different IPs that may expose the origin server directly.",
            "remediation": "Configure origin firewall rules to accept HTTP/HTTPS traffic exclusively from your WAF/CDN IP ranges.",
        })

    return findings

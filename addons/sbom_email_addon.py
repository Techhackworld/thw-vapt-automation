import json
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse
import requests

UA = {"User-Agent": "DefensivePostureAuditor/1.0"}

LIB_PATTERNS = [
    ("jquery", r"jquery(?:[-.](\d+\.\d+(?:\.\d+)?))(?:\.min)?\.js"),
    ("bootstrap", r"bootstrap(?:[-./@](\d+\.\d+(?:\.\d+)?))(?:/|\.min\.js|\.bundle)"),
    ("lodash", r"lodash(?:[-./@](\d+\.\d+(?:\.\d+)?))"),
    ("moment", r"moment(?:[-./@](\d+\.\d+(?:\.\d+)?))"),
    ("axios", r"axios(?:[-./@](\d+\.\d+(?:\.\d+)?))"),
    ("vue", r"vue(?:[-./@](\d+\.\d+(?:\.\d+)?))(?:\.global|\.runtime|\.min)?\.js"),
    ("react", r"react(?:[-./@](\d+\.\d+(?:\.\d+)?))(?:\.production|\.min)?\.js"),
    ("angular", r"angular(?:[-./@](\d+\.\d+(?:\.\d+)?))(?:\.min)?\.js"),
    ("chart.js", r"chart\.js[@/-](\d+\.\d+(?:\.\d+)?)"),
]


def _query_osv_npm(pkg: str, version: str) -> List[str]:
    try:
        r = requests.post(
            "https://api.osv.dev/v1/query",
            json={"version": version, "package": {"name": pkg, "ecosystem": "npm"}},
            timeout=4,
        )
        if r.status_code == 200:
            vulns = r.json().get("vulns") or []
            return [v.get("id", "") for v in vulns if v.get("id")][:5]
    except requests.RequestException:
        pass
    return []


def _doh_txt(domain: str) -> List[str]:
    try:
        r = requests.get(
            "https://dns.google/resolve",
            params={"name": domain, "type": "TXT"},
            headers={"Accept": "application/dns-json"},
            timeout=4,
        )
        if r.status_code == 200:
            answers = r.json().get("Answer") or []
            return [str(a.get("data", "")).strip('"').replace('" "', "") for a in answers]
    except requests.RequestException:
        pass
    return []


def _root_domain(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return host.lower()
    if parts[-1] in ("in", "uk", "au", "jp") and parts[-2] in ("co", "org", "gov", "ac", "net"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _audit_frontend_sbom_and_sri(target_url: str, host: str) -> List[Dict]:
    findings: List[Dict] = []
    try:
        r = requests.get(target_url, headers=UA, timeout=6)
        html = r.text[:300000]
    except requests.RequestException:
        return findings

    script_tags = re.findall(r"<script\b[^>]*src=[\"']([^\"']+)[\"'][^>]*>", html, re.I)
    raw_scripts = re.findall(r"<script\b[^>]*src=[\"'][^\"']+[\"'][^>]*>", html, re.I)

    # 1. Missing Subresource Integrity (SRI) on external third-party CDN scripts
    missing_sri = []
    for tag in raw_scripts:
        m = re.search(r"src=[\"']([^\"']+)[\"']", tag, re.I)
        if not m:
            continue
        src = m.group(1)
        if src.startswith(("http://", "https://", "//")):
            src_host = (urlparse("https:" + src if src.startswith("//") else src).hostname or "").lower()
            if src_host and src_host != host and not src_host.endswith("." + _root_domain(host)):
                if "integrity=" not in tag.lower():
                    missing_sri.append(src[:90])

    if missing_sri:
        findings.append({
            "module": "SBOM & Supply-Chain Addon",
            "title": f"External Scripts Loaded Without Subresource Integrity ({len(missing_sri)} script(s))",
            "severity": "Low",
            "owasp": "A03:2025 - Software Supply Chain Failures",
            "cwe": "CWE-353",
            "compliance": ["OWASP Top 10:2025", "PCI-DSS 6.4.3", "CERT-In CISG-2025-02"],
            "evidence": f"[{target_url}] Missing integrity= on: {', '.join(missing_sri[:4])}",
            "description": "Third-party CDN JavaScript files load without cryptographic SRI hashes, risking Magecart/supply-chain tampering if the CDN is compromised.",
            "remediation": 'Add integrity="sha384-..." and crossorigin="anonymous" attributes to external CDN <script> tags, or self-host critical libraries.',
        })

    # 2. Frontend JS Library Version Detection -> OSV.dev Advisory Lookup
    detected: Dict[str, Tuple[str, str]] = {}
    for src in script_tags:
        low_src = src.lower()
        for pkg, pat in LIB_PATTERNS:
            m = re.search(pat, low_src)
            if m and pkg not in detected:
                detected[pkg] = (m.group(1), src)

    for pkg, (ver, src) in list(detected.items())[:6]:
        vuln_ids = _query_osv_npm(pkg, ver)
        if vuln_ids:
            findings.append({
                "module": "SBOM & Supply-Chain Addon",
                "title": f"Vulnerable Frontend Library: {pkg} v{ver} ({len(vuln_ids)} OSV Advisory)",
                "severity": "High" if len(vuln_ids) >= 2 else "Medium",
                "owasp": "A06:2025 - Vulnerable and Outdated Components",
                "cwe": "CWE-1104",
                "compliance": ["OWASP Top 10:2025", "PCI-DSS 6.3.1", "CERT-In CISG-2025-03"],
                "evidence": f"[{src}] {pkg}@{ver} matched OSV advisories: {', '.join(vuln_ids)}",
                "description": f"Client-side library {pkg} version {ver} has published security advisories in the OSV vulnerability database.",
                "remediation": f"Upgrade {pkg} to the latest maintained stable release and regenerate your frontend bundle.",
            })

    return findings


def _audit_email_trust(host: str) -> List[Dict]:
    findings: List[Dict] = []
    dom = _root_domain(host)
    if not dom or dom in ("localhost", "127.0.0.1"):
        return findings

    # 1. SPF Check
    txts = _doh_txt(dom)
    spf_recs = [t for t in txts if t.lower().startswith("v=spf1")]
    if not spf_recs:
        findings.append({
            "module": "Email Trust Addon",
            "title": f"Missing SPF Record on {dom} (Email Spoofing Risk)",
            "severity": "Medium",
            "owasp": "A02:2025 - Security Misconfiguration",
            "cwe": "CWE-290",
            "compliance": ["CERT-In CISG-2025-03", "ISO 27001 A.8.20"],
            "evidence": f"[DNS TXT {dom}] No v=spf1 record published",
            "description": "Without an SPF record, attackers can forge emails appearing to come from your domain.",
            "remediation": "Publish a restrictive TXT SPF record (ending with -all or ~all) listing only authorized mail senders.",
        })
    else:
        spf = spf_recs[0].lower()
        if "+all" in spf or "?all" in spf:
            findings.append({
                "module": "Email Trust Addon",
                "title": f"Permissive SPF Policy Detected on {dom}",
                "severity": "Medium",
                "owasp": "A02:2025 - Security Misconfiguration",
                "cwe": "CWE-290",
                "compliance": ["CERT-In CISG-2025-03", "ISO 27001 A.8.20"],
                "evidence": f"[DNS TXT {dom}] {spf_recs[0][:140]}",
                "description": "SPF ends with +all or ?all, allowing unauthorized servers to spoof domain emails.",
                "remediation": "Change the SPF mechanism qualifier to -all (hardfail) after verifying all legitimate senders.",
            })

    # 2. DMARC Enforcement Check
    dmarc_recs = [t for t in _doh_txt(f"_dmarc.{dom}") if t.lower().startswith("v=dmarc1")]
    if not dmarc_recs:
        findings.append({
            "module": "Email Trust Addon",
            "title": f"Missing DMARC Policy on {dom}",
            "severity": "Medium",
            "owasp": "A02:2025 - Security Misconfiguration",
            "cwe": "CWE-290",
            "compliance": ["CERT-In CISG-2025-03", "PCI-DSS 4.2"],
            "evidence": f"[DNS TXT _dmarc.{dom}] No v=DMARC1 record found",
            "description": "No DMARC record exists to instruct receiving mail servers to quarantine or reject spoofed emails.",
            "remediation": "Publish a _dmarc TXT record starting with p=quarantine or p=reject and a rua= aggregate report address.",
        })
    else:
        dmarc_low = dmarc_recs[0].lower()
        if re.search(r"\bp\s*=\s*none\b", dmarc_low):
            findings.append({
                "module": "Email Trust Addon",
                "title": f"DMARC Policy Not Enforced (p=none) on {dom}",
                "severity": "Low",
                "owasp": "A02:2025 - Security Misconfiguration",
                "cwe": "CWE-290",
                "compliance": ["CERT-In CISG-2025-03"],
                "evidence": f"[DNS TXT _dmarc.{dom}] {dmarc_recs[0][:140]}",
                "description": "DMARC is configured in monitor-only mode (p=none), so spoofed messages are still delivered to inboxes.",
                "remediation": "Review DMARC aggregate reports and transition policy from p=none to p=quarantine and then p=reject.",
            })

    # 3. MTA-STS Transport Security Check
    mta_recs = [t for t in _doh_txt(f"_mta-sts.{dom}") if "v=stsv1" in t.lower()]
    if not mta_recs:
        findings.append({
            "module": "Email Trust Addon",
            "title": f"MTA-STS Not Configured for Mail Encryption ({dom})",
            "severity": "Info",
            "owasp": "A04:2025 - Cryptographic Failures",
            "cwe": "CWE-319",
            "compliance": ["RFC 8461", "ISO 27001 A.8.24"],
            "evidence": f"[DNS TXT _mta-sts.{dom}] No v=STSv1 policy found",
            "description": "MTA-STS enforces TLS encryption for inbound SMTP traffic and protects against downgrade attacks.",
            "remediation": "Configure _mta-sts DNS TXT record and host /.well-known/mta-sts.txt on mta-sts." + dom + ".",
        })

    return findings


def run_sbom_email_addon(target_url: str, scan_mode: str = "intermediate") -> List[Dict]:
    parsed = urlparse(target_url)
    host = (parsed.hostname or "").lower()
    if not host:
        return []
    out: List[Dict] = []
    out.extend(_audit_frontend_sbom_and_sri(target_url, host))
    out.extend(_audit_email_trust(host))
    return out


def generate_modern_patches(report: Dict) -> Dict[str, str]:
    """Generates ready-to-deploy security header configs for Vercel, Netlify, and Cloudflare."""
    target = report.get("target") or "https://example.com"
    sec_headers = [
        ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
        ("X-Frame-Options", "DENY"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
        ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"),
        ("Cross-Origin-Opener-Policy", "same-origin"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; upgrade-insecure-requests"),
    ]

    vercel_json = json.dumps({
        "headers": [{
            "source": "/(.*)",
            "headers": [{"key": k, "value": v} for k, v in sec_headers],
        }]
    }, indent=2)

    netlify_headers = f"# Techhackworld VAPT Auto-Patch for {target}\n/*\n" + "\n".join(
        f"  {k}: {v}" for k, v in sec_headers
    ) + "\n"

    cf_lines = "\n".join(f'    headers.set("{k}", "{v}");' for k, v in sec_headers)
    cloudflare_worker = f"""// Techhackworld VAPT Cloudflare Worker Security Hardening ({target})
export default {{
  async fetch(request) {{
    const response = await fetch(request);
    const headers = new Headers(response.headers);
{cf_lines}
    headers.delete("X-Powered-By");
    headers.delete("Server");
    return new Response(response.body, {{ status: response.status, statusText: response.statusText, headers }});
  }}
}};
"""
    return {
        "vercel.json": vercel_json,
        "netlify_headers": netlify_headers,
        "cloudflare_worker.js": cloudflare_worker,
    }

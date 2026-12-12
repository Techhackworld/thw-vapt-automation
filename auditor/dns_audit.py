from typing import Dict, List
from urllib.parse import urlparse
import dns.resolver


def _query_txt(domain: str) -> List[str]:
    try:
        answers = dns.resolver.resolve(domain, "TXT", lifetime=5)
        return [b"".join(r.strings).decode("utf-8", errors="ignore") for r in answers]
    except Exception:
        return []


def audit_dns(url: str) -> List[Dict]:
    findings = []
    host = urlparse(url).hostname
    if not host:
        return findings

    # Normalize www. prefix to root domain for email/CAA checks
    domain = host[4:] if host.startswith("www.") else host

    # 1. SPF Check
    txt_records = _query_txt(domain)
    spf_records = [r for r in txt_records if r.lower().startswith("v=spf1")]
    if not spf_records:
        findings.append({
            "module": "DNS & Email",
            "title": "Missing SPF Record",
            "severity": "Medium",
            "owasp": "A02:2025 - Security Misconfiguration",
            "cwe": "CWE-290",
            "evidence": f"No v=spf1 TXT record found for {domain}",
            "description": "Without SPF, mail servers cannot verify which hosts are authorized to send email for this domain.",
            "remediation": f"Add a TXT record on {domain}, e.g.: v=spf1 include:_spf.yourmailprovider.com -all",
        })
    elif any("+all" in r.lower() for r in spf_records):
        findings.append({
            "module": "DNS & Email",
            "title": "Overly Permissive SPF Record (+all)",
            "severity": "High",
            "owasp": "A02:2025 - Security Misconfiguration",
            "cwe": "CWE-290",
            "evidence": spf_records[0],
            "description": "Using '+all' authorizes any server on the internet to send email as your domain.",
            "remediation": "Replace '+all' with '-all' (hard fail) or '~all' (soft fail).",
        })

    # 2. DMARC Check
    dmarc_records = [r for r in _query_txt(f"_dmarc.{domain}") if r.lower().startswith("v=dmarc1")]
    if not dmarc_records:
        findings.append({
            "module": "DNS & Email",
            "title": "Missing DMARC Record",
            "severity": "Medium",
            "owasp": "A02:2025 - Security Misconfiguration",
            "cwe": "CWE-290",
            "evidence": f"No v=DMARC1 TXT record found at _dmarc.{domain}",
            "description": "Missing DMARC leaves the domain exposed to spoofing and phishing abuse.",
            "remediation": f"Publish TXT at _dmarc.{domain}: v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}",
        })
    elif "p=none" in dmarc_records[0].lower():
        findings.append({
            "module": "DNS & Email",
            "title": "DMARC Policy Set to Monitor Only (p=none)",
            "severity": "Low",
            "owasp": "A02:2025 - Security Misconfiguration",
            "cwe": "CWE-290",
            "evidence": dmarc_records[0],
            "description": "p=none only reports spoofing attempts without blocking or quarantining them.",
            "remediation": "After reviewing DMARC reports, upgrade policy to p=quarantine or p=reject.",
        })

    # 3. CAA Check
    try:
        dns.resolver.resolve(domain, "CAA", lifetime=5)
    except Exception:
        findings.append({
            "module": "DNS & Email",
            "title": "Missing DNS CAA Record",
            "severity": "Low",
            "owasp": "A02:2025 - Security Misconfiguration",
            "cwe": "CWE-295",
            "evidence": f"No CAA record found for {domain}",
            "description": "Without CAA records, any public Certificate Authority can issue TLS certificates for your domain.",
            "remediation": f'Add a CAA record authorizing your CA, e.g.: 0 issue "letsencrypt.org"',
        })

    return findings

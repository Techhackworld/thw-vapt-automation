from typing import Dict, List

COMPLIANCE_MAP = {
    "TLS/SSL": ["PCI-DSS 4.2.1", "ISO 27001 A.8.24", "CERT-In 2022", "DPDP Act Sec 8(5)"],
    "HTTP Headers": ["PCI-DSS 6.4.1", "ISO 27001 A.8.9", "ASVS V14.4", "CERT-In 2022"],
    "CSP Quality": ["PCI-DSS 6.4.3", "ISO 27001 A.8.9", "ASVS V14.4.3"],
    "Cookies": ["PCI-DSS 6.2.4", "ISO 27001 A.8.5", "DPDP Act Sec 8(5)"],
    "CORS": ["PCI-DSS 6.2.4", "ISO 27001 A.8.20", "DPDP Act Sec 8(5)"],
    "HTTP Methods": ["PCI-DSS 2.2.4", "ISO 27001 A.8.9", "CERT-In 2022"],
    "HTML Security": ["PCI-DSS 6.2.4", "ISO 27001 A.8.28", "ASVS V5.3"],
    "Well-Known": ["ISO 27001 A.5.24", "CERT-In 2022"],
    "DNS & Email": ["ISO 27001 A.8.20", "CERT-In 2022"],
    "Tech Fingerprint": ["PCI-DSS 6.3.1", "ISO 27001 A.8.8", "CERT-In 2022"],
    "Exposed Files": ["PCI-DSS 2.2.4", "ISO 27001 A.8.9", "DPDP Act Sec 8(5)", "CERT-In 2022"],
    "API Exposure": ["PCI-DSS 6.2.4", "ISO 27001 A.8.9", "DPDP Act Sec 8(5)"],
    "Cache & Rate Limit": ["PCI-DSS 6.2.4", "ISO 27001 A.8.20", "ASVS V8.2"],
    "Manual VAPT": ["OWASP Top 10:2025", "CERT-In 2022", "DPDP Act Sec 8(5)"],
    "Nuclei Scanner": ["OWASP Top 10:2025", "PCI-DSS 6.3.1", "ISO 27001 A.8.8", "CERT-In 2022"],
    "OWASP ZAP": ["OWASP Top 10:2025", "ASVS V5", "CERT-In 2022", "DPDP Act Sec 8(5)"],
}

CVSS_DEFAULTS = {
    "Critical": ("9.4", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "High": ("7.5", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "Medium": ("5.3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "Low": ("3.1", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
    "Info": ("0.0", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N"),
}

BUSINESS_IMPACT_DEFAULTS = {
    "Critical": "High risk of full system compromise, sensitive customer data breach, financial loss, and regulatory penalties under DPDP Act / CERT-In.",
    "High": "Significant risk of unauthorized data exposure, account takeover, or reputational damage.",
    "Medium": "Moderate security weakness that attackers can chain with other flaws to target users or extract internal information.",
    "Low": "Minor security hygiene gap; low standalone risk but recommended for defense-in-depth.",
    "Info": "Informational observation to harden overall security posture and reduce reconnaissance surface.",
}


def enrich_compliance(findings: List[Dict]) -> List[Dict]:
    for f in findings:
        sev = f.get("severity", "Info")
        if not f.get("compliance"):
            f["compliance"] = COMPLIANCE_MAP.get(f.get("module", ""), ["ISO 27001 A.8.9", "CERT-In 2022"])
        if not f.get("cvss_score"):
            score, vec = CVSS_DEFAULTS.get(sev, ("0.0", ""))
            f["cvss_score"] = score
            f["cvss_vector"] = vec
        if not f.get("business_impact"):
            f["business_impact"] = BUSINESS_IMPACT_DEFAULTS.get(sev, BUSINESS_IMPACT_DEFAULTS["Info"])
        if not f.get("status"):
            f["status"] = "Confirmed"
    return findings

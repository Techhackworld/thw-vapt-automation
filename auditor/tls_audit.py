import socket
import ssl
from datetime import datetime, timezone
from typing import Dict, List
from urllib.parse import urlparse


def audit_tls(url: str, timeout: int = 8) -> List[Dict]:
    findings = []
    parsed = urlparse(url)
    if parsed.scheme != "https":
        findings.append({
            "module": "TLS/SSL", "title": "Unencrypted HTTP Target", "severity": "High",
            "owasp": "A02:2021 - Cryptographic Failures", "cwe": "CWE-319",
            "evidence": f"Scheme is {parsed.scheme}",
            "description": "Target assessed over plaintext HTTP.",
            "remediation": "Enforce HTTPS and redirect HTTP to HTTPS.",
        })
        return findings

    hostname = parsed.hostname
    port = parsed.port or 443
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                tls_version = ssock.version()
                cert = ssock.getpeercert()
                if tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):
                    findings.append({
                        "module": "TLS/SSL", "title": f"Deprecated Protocol ({tls_version})", "severity": "High",
                        "owasp": "A02:2021 - Cryptographic Failures", "cwe": "CWE-327",
                        "evidence": f"Negotiated: {tls_version}",
                        "description": "Outdated TLS/SSL version enabled.",
                        "remediation": "Enable TLS 1.2 and TLS 1.3 only.",
                    })
                not_after = cert.get("notAfter")
                if not_after:
                    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (expiry - datetime.now(timezone.utc)).days
                    if days_left < 0:
                        findings.append({
                            "module": "TLS/SSL", "title": "Expired TLS Certificate", "severity": "Critical",
                            "owasp": "A02:2021 - Cryptographic Failures", "cwe": "CWE-298",
                            "evidence": f"Expired on {not_after}",
                            "description": "TLS certificate has expired.",
                            "remediation": "Renew and deploy a valid certificate immediately.",
                        })
                    elif days_left <= 30:
                        findings.append({
                            "module": "TLS/SSL", "title": "TLS Certificate Expiring Soon", "severity": "Medium",
                            "owasp": "A02:2021 - Cryptographic Failures", "cwe": "CWE-298",
                            "evidence": f"Expires in {days_left} days ({not_after})",
                            "description": "Certificate expiration is imminent.",
                            "remediation": "Schedule automated certificate renewal.",
                        })
    except Exception as exc:
        findings.append({
            "module": "TLS/SSL", "title": "TLS Inspection Issue", "severity": "Info",
            "owasp": "A05:2021 - Security Misconfiguration", "cwe": "CWE-295",
            "evidence": str(exc), "description": "Could not complete TLS check.",
            "remediation": "Verify certificate chain and port 443 configuration.",
        })
    return findings

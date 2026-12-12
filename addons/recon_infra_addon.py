import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List
from urllib.parse import urljoin, urlparse
import requests

RISKY_PORTS = {
    21: ("FTP", "Medium"),
    22: ("SSH", "Info"),
    23: ("Telnet", "High"),
    3306: ("MySQL", "High"),
    5432: ("PostgreSQL", "High"),
    6379: ("Redis", "Critical"),
    9200: ("Elasticsearch", "High"),
    27017: ("MongoDB", "Critical"),
}


def _check_port(ip: str, port: int) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=0.9):
            return True
    except OSError:
        return False


def run_recon_infra_addon(target_url: str, scan_mode: str = "intermediate") -> List[Dict]:
    findings: List[Dict] = []
    parsed = urlparse(target_url)
    host = parsed.hostname or ""
    if not host:
        return findings

    # 1. Resolve target IP -> Passive Shodan InternetDB CVE lookup + risky port check
    ip = ""
    try:
        ip = socket.gethostbyname(host)
    except OSError:
        ip = ""

    if ip and not ip.startswith(("127.", "10.", "192.168.", "169.254.")):
        # Passive CVE & host intel via Shodan InternetDB (free, no API key)
        try:
            r = requests.get(f"https://internetdb.shodan.io/{ip}", timeout=4)
            if r.status_code == 200:
                data = r.json()
                vulns = data.get("vulns") or []
                if vulns:
                    findings.append({
                        "module": "Infra & CVE Addon",
                        "title": f"Known CVEs Associated with Server IP ({len(vulns)} CVE(s))",
                        "severity": "High" if len(vulns) >= 3 else "Medium",
                        "owasp": "A06:2025 - Vulnerable and Outdated Components",
                        "cwe": "CWE-1104",
                        "compliance": ["OWASP Top 10:2025", "CERT-In 2022", "PCI-DSS 6.3.1", "ISO 27001 A.8.8"],
                        "evidence": f"[{ip} / {host}] CVEs: {', '.join(vulns[:10])}",
                        "description": f"Passive infrastructure intelligence matched {len(vulns)} known CVE(s) against server IP {ip}.",
                        "remediation": "Patch underlying OS/web server packages, upgrade exposed services, and restrict public ports behind a firewall/WAF.",
                    })
                ports = data.get("ports") or []
                exposed_risky = [p for p in ports if p in RISKY_PORTS and RISKY_PORTS[p][1] != "Info"]
                if exposed_risky:
                    names = ", ".join(f"{p}/{RISKY_PORTS[p][0]}" for p in exposed_risky)
                    findings.append({
                        "module": "Infra & CVE Addon",
                        "title": f"Risky Infrastructure Port(s) Observed ({names})",
                        "severity": "High",
                        "owasp": "A02:2025 - Security Misconfiguration",
                        "cwe": "CWE-284",
                        "compliance": ["PCI-DSS 1.2.1", "ISO 27001 A.8.20", "CERT-In 2022"],
                        "evidence": f"[{ip}] Passive open ports: {names}",
                        "description": "Database or legacy administrative ports appear publicly reachable on the hosting IP.",
                        "remediation": "Block public access to database/admin ports using security groups or host firewall (UFW/iptables) and allow only VPN/private IPs.",
                    })
        except requests.RequestException:
            pass

        # Direct lightweight socket check for high-risk DB/legacy ports in intermediate/deep modes
        if scan_mode in ("intermediate", "deep"):
            open_ports = []
            with ThreadPoolExecutor(max_workers=8) as ex:
                futs = {ex.submit(_check_port, ip, p): p for p in RISKY_PORTS}
                for fut in as_completed(futs):
                    p = futs[fut]
                    if fut.result():
                        open_ports.append(p)
            for p in sorted(open_ports):
                svc, sev = RISKY_PORTS[p]
                if sev == "Info":
                    continue
                findings.append({
                    "module": "Infra & CVE Addon",
                    "title": f"Directly Exposed {svc} Port ({p}/tcp)",
                    "severity": sev,
                    "owasp": "A02:2025 - Security Misconfiguration",
                    "cwe": "CWE-284",
                    "compliance": ["PCI-DSS 1.2.1", "ISO 27001 A.8.20", "CERT-In 2022"],
                    "evidence": f"[{ip}:{p}] TCP handshake succeeded on {svc} port",
                    "description": f"Port {p} ({svc}) is directly reachable from the internet.",
                    "remediation": f"Bind {svc} to 127.0.0.1 or a private VPC interface and block port {p} at the firewall.",
                })

    # 2. CMS / WordPress Exposure Checks (passive & non-destructive)
    base = f"{parsed.scheme}://{parsed.netloc}/"
    hdrs = {"User-Agent": "DefensivePostureAuditor/1.0"}
    try:
        wp_users = requests.get(urljoin(base, "wp-json/wp/v2/users"), headers=hdrs, timeout=4)
        if wp_users.status_code == 200 and wp_users.text.strip().startswith("[") and '"slug"' in wp_users.text:
            findings.append({
                "module": "CMS Security Addon",
                "title": "WordPress REST API User Enumeration Exposed",
                "severity": "Medium",
                "owasp": "A01:2025 - Broken Access Control",
                "cwe": "CWE-200",
                "compliance": ["OWASP Top 10:2025", "DPDP Act Sec 8(5)", "CERT-In 2022"],
                "evidence": f"[{urljoin(base, 'wp-json/wp/v2/users')}] HTTP 200 returned user list JSON",
                "description": "Unauthenticated requests to /wp-json/wp/v2/users disclose valid WordPress usernames for credential stuffing.",
                "remediation": "Restrict the /wp-json/wp/v2/users REST endpoint to authenticated administrators only.",
            })
    except requests.RequestException:
        pass

    try:
        xmlrpc = requests.get(urljoin(base, "xmlrpc.php"), headers=hdrs, timeout=4)
        if xmlrpc.status_code in (200, 405) and "xml-rpc" in xmlrpc.text.lower():
            findings.append({
                "module": "CMS Security Addon",
                "title": "WordPress XML-RPC Interface Enabled",
                "severity": "Low",
                "owasp": "A02:2025 - Security Misconfiguration",
                "cwe": "CWE-307",
                "compliance": ["OWASP Top 10:2025", "CERT-In 2022"],
                "evidence": f"[{urljoin(base, 'xmlrpc.php')}] HTTP {xmlrpc.status_code} XML-RPC active",
                "description": "xmlrpc.php is enabled and can be abused for amplified brute-force login attempts or SSRF pingbacks.",
                "remediation": "Disable xmlrpc.php at Nginx/Apache level unless explicitly required by mobile/Jetpack clients.",
            })
    except requests.RequestException:
        pass

    return findings

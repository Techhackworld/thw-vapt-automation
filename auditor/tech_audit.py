import re
from typing import Dict, List, Tuple


def _parse_ver(v: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


LIB_RULES = [
    ("jQuery", re.compile(r"jquery[-.](\d+\.\d+(?:\.\d+)?)", re.I), (3, 5, 0), "Upgrade to jQuery 3.7+ to remediate known DOM XSS CVEs."),
    ("Bootstrap", re.compile(r"bootstrap[-./@](\d+\.\d+(?:\.\d+)?)", re.I), (5, 0, 0), "Upgrade to Bootstrap 5.x (3.x/4.x are EOL or have known XSS issues)."),
    ("AngularJS", re.compile(r"angular(?:\.min)?[-./@](1\.\d+(?:\.\d+)?)", re.I), (2, 0, 0), "AngularJS 1.x is End-of-Life; migrate to a supported Angular release."),
    ("Lodash", re.compile(r"lodash[-./@](\d+\.\d+(?:\.\d+)?)", re.I), (4, 17, 21), "Upgrade to Lodash 4.17.21+ to fix prototype pollution vulnerabilities."),
    ("Moment.js", re.compile(r"moment[-./@](\d+\.\d+(?:\.\d+)?)", re.I), (2, 29, 4), "Moment.js is in maintenance mode; upgrade to 2.29.4+ or migrate to Luxon/Day.js."),
]


def audit_tech(url: str, html_body: str, headers: Dict[str, str]) -> List[Dict]:
    findings = []
    seen = set()

    if html_body:
        for name, pattern, min_ver, remediation in LIB_RULES:
            for match in pattern.finditer(html_body):
                ver_str = match.group(1)
                if (name, ver_str) in seen:
                    continue
                if _parse_ver(ver_str) < min_ver:
                    seen.add((name, ver_str))
                    findings.append({
                        "module": "Tech Fingerprint",
                        "title": f"Outdated / EOL Frontend Library: {name} {ver_str}",
                        "severity": "Medium",
                        "owasp": "A03:2025 - Software Supply Chain Failures",
                        "cwe": "CWE-1104",
                        "evidence": f"[{url}] Detected {name} v{ver_str}",
                        "description": f"{name} {ver_str} is below the recommended baseline ({'.'.join(map(str, min_ver))}).",
                        "remediation": remediation,
                    })

        gen_match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', html_body, re.I)
        if gen_match:
            findings.append({
                "module": "Tech Fingerprint",
                "title": "CMS / Framework Generator Tag Exposed",
                "severity": "Info",
                "owasp": "A02:2025 - Security Misconfiguration",
                "cwe": "CWE-200",
                "evidence": f"[{url}] generator: {gen_match.group(1)}",
                "description": "HTML meta generator tag discloses CMS or framework version details.",
                "remediation": "Remove the <meta name='generator'> tag in your CMS or template settings.",
            })

    return findings

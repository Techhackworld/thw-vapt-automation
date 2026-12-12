from html.parser import HTMLParser
from typing import Dict, List
from urllib.parse import urlparse


CSRF_HINTS = ("csrf", "xsrf", "token", "_token", "authenticity_token", "__requestverificationtoken")


class _SecurityHTMLParser(HTMLParser):
    def __init__(self, page_host: str, is_https: bool):
        super().__init__()
        self.page_host = page_host
        self.is_https = is_https
        self.mixed_content = []
        self.missing_sri = []
        self.forms = []
        self._current_form = None

    def handle_starttag(self, tag, attrs):
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        tag = tag.lower()

        if tag in ("script", "img", "iframe", "link"):
            src = attr_map.get("src") or attr_map.get("href") or ""
            if self.is_https and src.lower().startswith("http://"):
                self.mixed_content.append(src)

        if tag == "script":
            src = attr_map.get("src", "")
            if src.lower().startswith(("http://", "https://", "//")):
                parsed = urlparse(src if not src.startswith("//") else "https:" + src)
                if parsed.hostname and parsed.hostname != self.page_host and not attr_map.get("integrity"):
                    self.missing_sri.append(src)

        if tag == "form":
            self._current_form = {
                "method": attr_map.get("method", "get").lower(),
                "action": attr_map.get("action", ""),
                "has_csrf": False,
                "has_password": False,
            }
            self.forms.append(self._current_form)

        if tag == "input" and self._current_form is not None:
            input_type = attr_map.get("type", "").lower()
            input_name = attr_map.get("name", "").lower()
            if input_type == "password":
                self._current_form["has_password"] = True
            if any(hint in input_name for hint in CSRF_HINTS):
                self._current_form["has_csrf"] = True

    def handle_endtag(self, tag):
        if tag.lower() == "form":
            self._current_form = None


def audit_html(url: str, html_body: str, content_type: str = "") -> List[Dict]:
    findings = []
    if "html" not in content_type.lower() or not html_body:
        return findings

    parsed = urlparse(url)
    is_https = parsed.scheme == "https"
    parser = _SecurityHTMLParser(parsed.hostname or "", is_https)
    parser.feed(html_body)

    if parser.mixed_content:
        findings.append({
            "module": "HTML Security",
            "title": "Mixed Content Resources Detected",
            "severity": "Medium",
            "owasp": "A02:2021 - Cryptographic Failures",
            "cwe": "CWE-319",
            "evidence": ", ".join(parser.mixed_content[:5]),
            "description": "HTTPS page references subresources over plaintext HTTP, allowing passive interception or tampering.",
            "remediation": "Update all asset URLs to HTTPS and enforce Content-Security-Policy: upgrade-insecure-requests;",
        })

    if parser.missing_sri:
        findings.append({
            "module": "HTML Security",
            "title": "External Scripts Missing Subresource Integrity (SRI)",
            "severity": "Low",
            "owasp": "A08:2021 - Software and Data Integrity Failures",
            "cwe": "CWE-353",
            "evidence": ", ".join(parser.missing_sri[:5]),
            "description": "Third-party scripts loaded without an integrity hash can execute modified code if the CDN is compromised.",
            "remediation": "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\" attributes to external <script> tags.",
        })

    post_without_csrf = [f for f in parser.forms if f["method"] == "post" and not f["has_csrf"]]
    if post_without_csrf:
        findings.append({
            "module": "HTML Security",
            "title": f"POST Form(s) Without Detected CSRF Token ({len(post_without_csrf)})",
            "severity": "Medium",
            "owasp": "A01:2021 - Broken Access Control",
            "cwe": "CWE-352",
            "evidence": f"Form action(s): {', '.join(f['action'] or '[current page]' for f in post_without_csrf[:4])}",
            "description": "State-changing POST forms without anti-CSRF tokens may be vulnerable to Cross-Site Request Forgery (verify if SameSite cookies or custom headers mitigate this).",
            "remediation": "Include a per-session or per-request unpredictable CSRF token in all state-changing POST forms.",
        })

    if not is_https and any(f["has_password"] for f in parser.forms):
        findings.append({
            "module": "HTML Security",
            "title": "Password Input Served Over Plaintext HTTP",
            "severity": "Critical",
            "owasp": "A02:2021 - Cryptographic Failures",
            "cwe": "CWE-319",
            "evidence": f"Password field detected on {url}",
            "description": "Credentials submitted on an HTTP page can be intercepted in transit.",
            "remediation": "Serve all authentication pages exclusively over HTTPS with HSTS enabled.",
        })

    return findings

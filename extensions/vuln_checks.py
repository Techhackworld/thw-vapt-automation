from typing import Any, Dict, Iterable, List
from urllib.parse import parse_qsl, urlsplit


REDIRECT_PARAM_NAMES = {
    "next", "url", "target", "redirect", "redirect_uri",
    "return", "return_url", "returnTo", "dest", "destination", "continue",
}

SENSITIVE_PATH_KEYWORDS = [
    ".git", ".env", "backup", "db.sql", "dump.sql", "phpinfo",
    "actuator", "swagger", "graphql", "server-status", "wp-config",
    "config.json", "debug", "admin", "console",
]

AUTH_KEYWORD_CLUES = [
    "bearer ", "authorization", "api_key", "apikey", "access_token", "x-api-key",
]


def run_automated_vuln_checks(
    target_url: str,
    urls: Iterable[str],
    inspected: List[Dict[str, Any]] | None = None,
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    seen_keys = set()

    def _add(category: str, severity: str, url: str, detail: str) -> None:
        key = (category, url, detail)
        if key in seen_keys:
            return
        seen_keys.add(key)
        findings.append({
            "category": category,
            "severity": severity,
            "url": url,
            "detail": detail,
            "target_root": target_url,
        })

    url_list: List[str] = []
    for u in (urls or []):
        s = str(u or "").strip()
        if s.startswith(("http://", "https://")) and s not in url_list:
            url_list.append(s)

    for u in url_list:
        sp = urlsplit(u)
        path_low = (sp.path or "/").lower()

        # 1. Sensitive / exposed path heuristic
        for kw in SENSITIVE_PATH_KEYWORDS:
            if kw in path_low:
                sev = "high" if kw in (".git", ".env", "db.sql", "dump.sql", "wp-config") else "medium"
                _add(
                    "Automated Exposure & Surface Check",
                    sev,
                    u,
                    f"Discovered sensitive path pattern '{kw}' in URL path",
                )
                break

        # 2. Open redirect / SSRF-style URL parameter check
        q_keys = [k for k, _ in parse_qsl(sp.query, keep_blank_values=True)]
        matched_redir = [k for k in q_keys if k.lower() in REDIRECT_PARAM_NAMES]
        if matched_redir:
            _add(
                "Open Redirect / URL Param Surface",
                "medium",
                u,
                f"URL parameter(s) {matched_redir} accept redirect/target-style input",
            )

    # 3. Inspected page response & token/header clue checks
    for item in (inspected or []):
        if not isinstance(item, dict):
            continue
        page_url = str(item.get("url") or target_url)
        html_or_body = str(item.get("html") or item.get("body") or "")
        headers = item.get("headers") or {}
        low_body = html_or_body.lower()

        # Check missing common defensive headers if headers dict is present
        if isinstance(headers, dict) and headers:
            lower_headers = {str(k).lower(): str(v) for k, v in headers.items()}
            missing = []
            for h_name in ("x-frame-options", "content-security-policy", "x-content-type-options"):
                if h_name not in lower_headers:
                    missing.append(h_name)
            if missing:
                _add(
                    "Defensive Header Posture",
                    "low",
                    page_url,
                    f"Missing response headers: {', '.join(missing)}",
                )

        # Check hardcoded auth / token clues in inspected source
        for clue in AUTH_KEYWORD_CLUES:
            if clue in low_body and len(low_body) < 1500000:
                _add(
                    "Client Auth & Token Clue",
                    "low",
                    page_url,
                    f"Reference to '{clue}' detected in inspected response",
                )
                break

    return findings


if __name__ == "__main__":
    sample_urls = [
        "https://example.com/.env",
        "https://example.com/login?next=https://example.com/home",
        "https://example.com/graphql",
    ]
    sample_inspected = [
        {
            "url": "https://example.com/login?next=https://example.com/home",
            "headers": {"X-Content-Type-Options": "nosniff"},
            "html": "<html><body>Login</body></html>",
        }
    ]
    out = run_automated_vuln_checks("https://example.com", sample_urls, sample_inspected)
    for item in out:
        print(item)


def run_vuln_checks(target_url, urls, inspected=None):
    return run_automated_vuln_checks(target_url, urls, inspected)

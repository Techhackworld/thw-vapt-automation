from typing import Dict, List
import requests


def create_github_tickets(repo: str, token: str, report: Dict) -> List[str]:
    """Create GitHub Issues for Critical/High findings (format repo='owner/repo')."""
    if not repo or not token:
        return []

    created_urls = []
    api_url = f"https://api.github.com/repos/{repo}/issues"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "DefensivePostureAuditor/1.0",
    }

    for f in report.get("findings", []):
        if f.get("severity") not in ("Critical", "High"):
            continue
        title = f"[VAPT {f['severity']}] {f['title']} ({report.get('target')})"
        body = (
            f"### Security Finding\n"
            f"- **Target:** {report.get('target')}\n"
            f"- **Severity:** {f.get('severity')}\n"
            f"- **Module:** {f.get('module')}\n"
            f"- **Standard:** {f.get('owasp')} | {f.get('cwe')}\n"
            f"- **Compliance:** {', '.join(f.get('compliance', []))}\n\n"
            f"**Description:** {f.get('description')}\n\n"
            f"**Evidence:** `{f.get('evidence')}`\n\n"
            f"**Remediation:**\n```\n{f.get('remediation')}\n```\n"
        )
        try:
            r = requests.post(api_url, headers=headers, json={"title": title, "body": body, "labels": ["security", "vapt"]}, timeout=8)
            if r.status_code == 201:
                created_urls.append(r.json().get("html_url", ""))
        except requests.RequestException:
            continue

    return created_urls

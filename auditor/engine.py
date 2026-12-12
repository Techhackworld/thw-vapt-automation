from datetime import datetime, timezone
from typing import Dict, List, Optional
from urllib.parse import urlparse
import requests

from auditor.alerts import send_webhook_alert
from auditor.cache_ratelimit_audit import audit_cache_and_ratelimit
from auditor.compliance import enrich_compliance
from auditor.cookie_audit import audit_cookies
from auditor.cors_audit import audit_cors
from auditor.crawler import discover_site_pages, fetch_page
from auditor.csp_audit import audit_csp
from auditor.dns_audit import audit_dns
from auditor.exposure_audit import audit_exposures
from auditor.headers_audit import audit_headers
from auditor.html_audit import audit_html
from auditor.methods_audit import audit_methods
from auditor.storage import get_latest_scan_for_target, save_scan
from auditor.tech_audit import audit_tech
from auditor.ticketing import create_github_tickets
from auditor.tls_audit import audit_tls
from auditor.wellknown_audit import audit_wellknown

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def compute_score(summary: dict):
    score = 100
    score -= summary.get("Critical", 0) * 30
    score -= summary.get("High", 0) * 18
    score -= summary.get("Medium", 0) * 10
    score -= summary.get("Low", 0) * 4
    score = max(0, score)
    grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 55 else "D" if score >= 40 else "F"
    return score, grade


def should_fire_smart_alert(prev_report: Optional[Dict], new_report: Dict) -> bool:
    """Alert only if grade dropped, new Critical/High appeared, or TLS cert is expiring."""
    if not prev_report:
        return (new_report["summary"].get("Critical", 0) + new_report["summary"].get("High", 0)) > 0

    if new_report["score"] < prev_report.get("score", 100):
        return True

    prev_keys = {(f["module"], f["title"]) for f in prev_report.get("findings", [])}
    for f in new_report.get("findings", []):
        if (f["module"], f["title"]) not in prev_keys and f.get("severity") in ("Critical", "High"):
            return True
        if f.get("module") == "TLS/SSL" and "Expir" in f.get("title", ""):
            return True
    return False


def run_automated_audit(
    target_url: str,
    max_pages: int = 10,
    extra_headers: Optional[Dict[str, str]] = None,
    webhook: str = "",
    gh_repo: str = "",
    gh_token: str = "",
) -> Dict:
    req_headers = {"User-Agent": "DefensivePostureAuditor/1.0", **(extra_headers or {})}
    response = requests.get(target_url, headers=req_headers, timeout=10)
    prev_report = get_latest_scan_for_target(response.url)
    allowed_host = urlparse(response.url).hostname

    findings: List[Dict] = []
    findings.extend(audit_tls(response.url))
    findings.extend(audit_headers(dict(response.headers)))
    findings.extend(audit_csp(dict(response.headers)))
    findings.extend(audit_cache_and_ratelimit(response.url, dict(response.headers)))
    findings.extend(audit_cookies(response))
    findings.extend(audit_cors(response.url))
    findings.extend(audit_methods(response.url))
    findings.extend(audit_wellknown(response.url))
    findings.extend(audit_exposures(response.url))
    findings.extend(audit_dns(response.url))

    disc = discover_site_pages(response.url, max_pages=max_pages, extra_headers=extra_headers)
    audited_urls, seen = [], set()
    for p_url in disc["urls"] or [response.url]:
        page = fetch_page(p_url, allowed_host, extra_headers=extra_headers)
        if not page:
            continue
        audited_urls.append(page["url"])
        for f in audit_html(page["url"], page["html"], page["content_type"]) + audit_tech(page["url"], page["html"], page["headers"]):
            key = (f["module"], f["title"], f["evidence"])
            if key not in seen:
                seen.add(key)
                if not f["evidence"].startswith("["):
                    f["evidence"] = f"[{page['url']}] {f['evidence']}"
                findings.append(f)

    enrich_compliance(findings)
    findings.sort(key=lambda item: SEVERITY_ORDER.get(item["severity"], 99))
    counts = {level: 0 for level in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    score, grade = compute_score(counts)
    report = {
        "target": response.url,
        "status_code": response.status_code,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "crawl_mode": disc["mode"],
        "total_pages": len(disc["urls"]),
        "audited_pages": audited_urls,
        "score": score,
        "grade": grade,
        "summary": counts,
        "findings": findings,
    }
    report["id"], report["scan_code"] = save_scan(report, score, grade)

    if webhook and should_fire_smart_alert(prev_report, report):
        send_webhook_alert(webhook, report)
    if gh_repo and gh_token:
        report["tickets_created"] = create_github_tickets(gh_repo, gh_token, report)

    return report

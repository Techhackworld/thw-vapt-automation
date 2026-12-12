import argparse
import json
import sys
from datetime import datetime, timezone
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
from auditor.safety import validate_target_url
from auditor.tech_audit import audit_tech
from auditor.tls_audit import audit_tls
from auditor.wellknown_audit import audit_wellknown

SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


def main():
    parser = argparse.ArgumentParser(description="CI/CD Web Security Posture Auditor CLI")
    parser.add_argument("url", help="Target URL (e.g. https://example.com)")
    parser.add_argument("--max-pages", type=int, default=10, help="Max in-scope pages to crawl")
    parser.add_argument("--fail-on", choices=["Critical", "High", "Medium", "Low"], help="Exit non-zero if finding >= severity")
    parser.add_argument("--json-out", help="Write full JSON report to file")
    parser.add_argument("--webhook", help="Slack/Discord webhook URL for alerts")
    args = parser.parse_args()

    target_url = validate_target_url(args.url)
    resp = requests.get(target_url, headers={"User-Agent": "DefensivePostureAuditor/1.0"}, timeout=10)
    host = urlparse(resp.url).hostname

    findings = []
    findings.extend(audit_tls(resp.url))
    findings.extend(audit_headers(dict(resp.headers)))
    findings.extend(audit_csp(dict(resp.headers)))
    findings.extend(audit_cookies(resp))
    findings.extend(audit_cors(resp.url))
    findings.extend(audit_methods(resp.url))
    findings.extend(audit_wellknown(resp.url))
    findings.extend(audit_dns(resp.url))
    findings.extend(audit_exposures(resp.url))
    findings.extend(audit_cache_and_ratelimit(resp.url, dict(resp.headers)))

    disc = discover_site_pages(resp.url, max_pages=args.max_pages)
    for p_url in disc["urls"]:
        page = fetch_page(p_url, host)
        if page:
            findings.extend(audit_html(page["url"], page["html"], page["content_type"]))
            findings.extend(audit_tech(page["url"], page["html"], page["headers"]))

    enrich_compliance(findings)
    summary = {k: 0 for k in SEV_RANK}
    for f in findings:
        summary[f["severity"]] = summary.get(f["severity"], 0) + 1

    score = max(0, 100 - summary["Critical"]*30 - summary["High"]*18 - summary["Medium"]*10 - summary["Low"]*4)
    grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 55 else "D" if score >= 40 else "F"

    report = {
        "target": resp.url,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "score": score,
        "grade": grade,
        "summary": summary,
        "findings": findings,
    }

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)

    if args.webhook:
        send_webhook_alert(args.webhook, report)

    print(f"Target: {resp.url} | Grade: {grade} ({score}/100) | Findings: {len(findings)}")
    print(f"Summary: {summary}")

    if args.fail_on:
        threshold = SEV_RANK[args.fail_on]
        if any(SEV_RANK.get(f["severity"], 0) >= threshold for f in findings):
            print(f"FAILED: Found issue(s) >= {args.fail_on}")
            sys.exit(1)


if __name__ == "__main__":
    main()

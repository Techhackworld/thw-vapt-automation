from addons.functional_suite import (
    acquire_scan_slot, consume_password_reset_token, create_password_reset_token,
    enroll_totp_2fa, get_queue_stats, init_functional_suite_db, is_2fa_enabled,
    list_persisted_jobs, probe_auth_session, release_scan_slot, upsert_persisted_job,
    verify_and_apply_plan_upgrade, verify_totp_code,
)
from addons.defensive_hygiene_addon import analyze_jwt_hygiene
from addons.saas_growth_addon import (
    add_scheduled_monitor, check_public_rate_limit, delete_scheduled_monitor,
    export_public_leads_csv, init_saas_growth_db, list_agency_profiles,
    list_domain_requests, list_scheduled_monitors, record_public_lead,
    review_domain_request, run_passive_posture_snapshot, run_scheduled_monitor_now,
    save_agency_profile, start_drift_scheduler_thread, submit_domain_request,
)
from addons.domain_guard import (
    add_blocked_rule, add_override, evaluate_domain_access, get_strict_new_user_lock,
    init_domain_guard_db, list_blocked_rules, list_overrides, revoke_override,
    set_strict_new_user_lock, toggle_blocked_rule,
)
from addons.sbom_email_addon import generate_modern_patches
from addons.ops_retention_addon import compute_mttr_analytics, retest_single_finding, send_slack_teams_alert
from addons.consent_manager import CONSENT_CLAUSES, CONSENT_VERSION, export_consents_csv, init_consent_db, link_consent_to_scan, list_consents, record_consent
from addons.runner import get_addons_status, run_all_addons
from addons.fp_memory import apply_fp_memory, init_fp_memory, list_fp_rules, record_false_positive, remove_false_positive
from addons.enterprise_ops import (
    build_audit_bundle_zip, check_bruteforce_locked, clear_bruteforce, create_db_backup_zip,
    enable_wal_mode, generate_api_key, generate_badge_svg, get_scan_by_code, init_enterprise_db,
    list_api_keys, record_bruteforce_failure, revoke_api_key, verify_api_key,
)
from addons.runner import get_addons_status, run_all_addons
import math
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from flask import has_request_context, Flask, Response, jsonify, redirect, render_template, request, session, stream_with_context, url_for
import requests

from auditor.alerts import send_webhook_alert
from auditor.cache_ratelimit_audit import audit_cache_and_ratelimit
from auditor.compliance import enrich_compliance
from auditor.cookie_audit import audit_cookies
from auditor.cors_audit import audit_cors
from auditor.crawler import discover_site_pages, fetch_page
from auditor.csp_audit import audit_csp
from auditor.dns_audit import audit_dns
from auditor.engine import SEVERITY_ORDER, compute_score, run_automated_audit
from auditor.exposure_audit import audit_exposures
from auditor.fuzzer import fuzz_directories
from auditor.js_secret_audit import extract_js_urls, scan_js_urls
from auditor.headers_audit import audit_headers
from auditor.html_audit import audit_html
from auditor.methods_audit import audit_methods
from auditor.pdf_report import generate_pdf_bytes
from auditor.safety import validate_target_url
from auditor.storage import (
    add_schedule_db,
    bump_schedule,
    delete_schedule_db,
    enqueue_bulk_urls,
    get_due_schedules,
    get_next_queued_job,
    get_scan,
    init_db,
    list_bulk_jobs,
    list_scans,
    list_schedules_db,
    save_scan,
    update_scan,
    update_bulk_job,
)
from auditor.subdomain_audit import discover_subdomains
from auditor.tech_audit import audit_tech
from auditor.tls_audit import audit_tls
from auditor.hardening_gen import generate_hardening_config
from auditor.takeover_audit import check_subdomain_takeover
from auditor.uptime_monitor import add_monitor, delete_monitor, init_monitor_db, list_monitors, run_monitor_checks
from auditor.waf_audit import audit_waf_and_origin
from auditor.nuclei_audit import audit_nuclei
from auditor.zap_audit import audit_zap
from auditor.ai_analyzer import analyze_attack_chains, generate_framework_patch
from auditor.api_tester import test_api_spec
from auditor.auth_portal import (
    authenticate_user, check_domain_allowed, check_plan_and_quota, create_share_link,
    create_user, get_user, init_portal_db, list_activity_logs, list_users, log_activity,
    playwright_auto_login, update_user_controls, verify_share_link,
)
from auditor.email_delivery import send_report_email
from auditor.supply_chain import audit_supply_chain, init_supply_chain_db


from auditor.wellknown_audit import audit_wellknown

app = Flask(__name__)
app.secret_key = os.environ.get("VAPT_SECRET_KEY", "thw-vapt-secret-2026")
init_db()
init_monitor_db()
init_portal_db()
init_supply_chain_db()
enable_wal_mode()
init_enterprise_db()
init_fp_memory()
init_consent_db()
init_domain_guard_db()
init_saas_growth_db()
init_functional_suite_db()
start_drift_scheduler_thread()

API_KEY = os.environ.get("VAPT_API_KEY", "thw-auto-key")
REPORTS_DIR = Path(__file__).resolve().parent / "reports"
REPORTS_DIR.mkdir(exist_ok=True)


def extract_auth_headers(payload: dict) -> dict:
    extra = {}
    if (payload.get("auth_header") or "").strip():
        extra["Authorization"] = payload["auth_header"].strip()
    if (payload.get("cookie") or "").strip():
        extra["Cookie"] = payload["cookie"].strip()
    return extra


def _automation_worker():
    """Single background worker handling persistent schedules + bulk target queue."""
    while True:
        # 1. Persistent schedules
        for job in get_due_schedules():
            bump_schedule(job["id"], job["interval_hours"])
            try:
                run_automated_audit(
                    job["url"],
                    max_pages=15,
                    webhook=job.get("webhook", ""),
                    gh_repo=job.get("gh_repo", ""),
                    gh_token=job.get("gh_token", ""),
                )
            except Exception:
                pass

        # 2. Bulk target queue (rate-limited: 1 target per cycle)
        bulk = get_next_queued_job()
        if bulk:
            update_bulk_job(bulk["id"], "running")
            try:
                report = run_automated_audit(bulk["url"], max_pages=10)
                pdf_file = REPORTS_DIR / f"bulk-{bulk['id']}-scan-{report['id']}.pdf"
                pdf_file.write_bytes(generate_pdf_bytes(report))
                update_bulk_job(bulk["id"], "done", scan_id=report["id"], pdf_path=str(pdf_file))
            except Exception as exc:
                update_bulk_job(bulk["id"], "failed", error=str(exc))

        run_monitor_checks()
        time.sleep(5)


threading.Thread(target=_automation_worker, daemon=True).start()


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        uname = request.form.get("username", "")
        user = authenticate_user(uname, request.form.get("password", ""))
        if user:
            if not user.get("is_active", 1):
                log_activity(user["username"], "login_blocked", "Account suspended", request.remote_addr or "")
                return render_template("login.html", error="Your account is suspended. Contact Techhackworld Admin.")
            session["user"] = user
            log_activity(user["username"], "login", f"Role: {user['role']}", request.remote_addr or "")
            return redirect(url_for("index"))
        return render_template("login.html", error="Invalid username or password.")
    return render_template("login.html", error=None)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
def index():
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template("dashboard.html", current_user=session["user"], active_view=session.get("impersonating"))


@app.route("/api/history", methods=["GET"])
def history():
    u = session.get("user") or {}
    imp = session.get("impersonating") or {}
    req_cid = (request.args.get("client_id") or "").strip()
    if u.get("role") == "client":
        cid = (u.get("client_id") or u.get("username") or "").strip()
        own = (u.get("username") or cid).strip()
        return jsonify({"scans": list_scans(30, client_id=cid, owner_username=own)})
    if imp and u.get("role") == "admin":
        target_u = (imp.get("username") or "").strip()
        target_cid = (imp.get("client_id") or target_u).strip()
        return jsonify({"scans": list_scans(30, client_id=target_cid, owner_username=target_u)})
    if req_cid:
        return jsonify({"scans": list_scans(30, client_id=req_cid, owner_username=req_cid)})
    return jsonify({"scans": list_scans(30)})


@app.route("/api/history/<int:scan_id>", methods=["GET"])
def history_item(scan_id: int):
    u = session.get("user") or {}
    report = get_scan(scan_id)
    if not report:
        return jsonify({"error": "Scan not found"}), 404
    if u.get("role") == "client":
        my_cid = (u.get("client_id") or u.get("username") or "").strip().lower()
        my_user = (u.get("username") or "").strip().lower()
        rep_cid = str(report.get("client_id") or "").strip().lower()
        rep_own = str(report.get("owner_username") or "").strip().lower()
        if (rep_own and rep_own != my_user) and (rep_cid and rep_cid != my_cid):
            return jsonify({"error": "Access denied"}), 403
    return jsonify(report)


@app.route("/api/report/<int:scan_id>/pdf", methods=["GET"])
def export_pdf(scan_id: int):
    report = get_scan(scan_id)
    if not report:
        return jsonify({"error": "Scan not found"}), 404
    client = request.args.get("client", "").strip()
    auditor = request.args.get("auditor", "Web Security Posture Auditor").strip() or "Web Security Posture Auditor"
    return Response(
        generate_pdf_bytes(report, client_name=client, auditor_name=auditor),
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=vapt-report-{scan_id}.pdf"},
    )



def _thw_multi_discover_subdomains(raw_domain: str):
    import re, socket, urllib.parse
    from concurrent.futures import ThreadPoolExecutor
    import requests

    d = (raw_domain or "").strip().lower()
    if "://" in d:
        d = urllib.parse.urlparse(d).hostname or d
    d = d.split("/")[0].split(":")[0].strip(".")
    if d.startswith("www.") and d.count(".") >= 2:
        d = d[4:]
    if not d or "." not in d:
        return []

    found = set()
    headers = {"User-Agent": "Techhackworld-VAPT/2.0"}

    def _add(host):
        h = str(host or "").strip().lower().lstrip("*.")
        if h and (h == d or h.endswith("." + d)) and re.match(r"^[a-z0-9.-]+$", h):
            found.add(h)

    # 1. Existing crt.sh helper
    try:
        for s in (discover_subdomains(d) or []):
            _add(s)
    except Exception:
        pass

    # 2. HackerTarget passive hostsearch
    try:
        r = requests.get(f"https://api.hackertarget.com/hostsearch/?q={d}", headers=headers, timeout=8)
        if r.ok and "error" not in r.text.lower():
            for line in r.text.splitlines():
                if "," in line:
                    _add(line.split(",")[0])
    except Exception:
        pass

    # 3. AlienVault OTX passive DNS
    try:
        r = requests.get(f"https://otx.alienvault.com/api/v1/indicators/domain/{d}/passive_dns", headers=headers, timeout=8)
        if r.ok:
            for rec in (r.json().get("passive_dns") or []):
                _add(rec.get("hostname"))
    except Exception:
        pass

    # 4. Wildcard-safe fast DNS check for common subdomains
    is_wildcard = False
    try:
        socket.gethostbyname(f"thw-no-such-host-9f3a.{d}")
        is_wildcard = True
    except Exception:
        is_wildcard = False

    if not is_wildcard:
        common = [
            "www", "mail", "webmail", "cpanel", "whm", "ftp", "api", "app",
            "dev", "staging", "test", "admin", "portal", "blog", "courses",
            "lms", "shop", "store", "cdn", "docs", "status", "vpn", "mx",
            "ns1", "ns2", "autodiscover", "panel", "dashboard", "auth",
            "login", "beta", "lab", "labs", "ctf", "support", "help"
        ]
        def _probe(sub):
            fqdn = f"{sub}.{d}"
            try:
                socket.gethostbyname(fqdn)
                return fqdn
            except Exception:
                return None

        with ThreadPoolExecutor(max_workers=16) as ex:
            for res in ex.map(_probe, common):
                if res:
                    _add(res)

    return sorted(found)



def _thw_get_soft404_baseline(base_url: str, req_headers: dict):
    """Captures baseline response for a guaranteed non-existent path to filter Soft-404 / SPA catch-all false positives."""
    import requests
    probe_url = base_url.rstrip("/") + "/thw-nonexistent-baseline-8f2a9c"
    try:
        r = requests.get(probe_url, headers=req_headers, timeout=5, verify=False, allow_redirects=False)
        body = (r.text or "")[:2000]
        return {
            "status": r.status_code,
            "length": len(r.content or b""),
            "sample": body[:300].strip().lower(),
        }
    except Exception:
        return {"status": 404, "length": 0, "sample": ""}


def _thw_is_false_positive_hit(status_code: int, resp_len: int, resp_text: str, baseline: dict) -> bool:
    """Returns True if a hit matches the Soft-404 baseline or is generic 404/catch-all noise."""
    if status_code in (403, 404, 410, 429, 502, 503):
        return True
    b_status = baseline.get("status", 404)
    b_len = baseline.get("length", 0)
    txt_low = (resp_text or "")[:1500].lower()

    # Soft-404: server returns 200/301/302 for random nonexistent paths with similar length
    if b_status == status_code and b_len > 0 and resp_len > 0:
        diff_ratio = abs(resp_len - b_len) / max(b_len, 1)
        if diff_ratio <= 0.08:
            return True

    # Common Soft-404 page markers on HTTP 200
    if status_code == 200 and any(m in txt_low for m in ("page not found", "404 not found", "cannot get /", "doesn't exist")):
        return True

    return False


def _thw_run_auth_csrf_graphql_checks(target_url: str, response=None, extra_headers=None, secondary_headers=None):
    """Step 2: Checks CSRF form/cookie protections, GraphQL introspection, and optional 2-session IDOR/BOLA."""
    import hashlib, re
    import requests

    out = []
    if not target_url:
        return out
    base = target_url.rstrip("/")
    hdr_a = {"User-Agent": "Techhackworld-VAPT/2.0"}
    if isinstance(extra_headers, dict):
        hdr_a.update(extra_headers)

    def _mk(module, title, severity, owasp, cwe, cvss, url, desc, evidence, remediation):
        return {
            "module": module,
            "title": title,
            "severity": severity,
            "owasp": owasp,
            "cwe": cwe,
            "cvss_score": cvss,
            "status": "Confirmed",
            "url": url,
            "description": desc,
            "evidence": f"[{url}] {evidence}",
            "remediation": remediation,
            "business_impact": "Attackers may forge state-changing requests, enumerate GraphQL schemas, or access another user's private records.",
            "compliance": ["OWASP Top 10:2025", "CERT-In 2022"],
        }

    # 1. CSRF Protection Check (POST forms + Set-Cookie SameSite)
    try:
        r_main = response
        if r_main is None:
            r_main = requests.get(target_url, headers=hdr_a, timeout=6, verify=False, allow_redirects=True)
        html = (getattr(r_main, "text", "") or "")[:60000]
        post_forms = re.findall(r"""<form\b[^>]*method=["']?post["']?[^>]*>.*?</form>""", html, flags=re.I | re.S)
        unprotected = 0
        for frm in post_forms:
            if not re.search(r"(csrf|xsrf|_token|authenticity_token|__requestverificationtoken|nonce)", frm, flags=re.I):
                unprotected += 1
        if unprotected > 0:
            out.append(_mk(
                "Auto CSRF Check",
                f"POST Form(s) Missing Anti-CSRF Token ({unprotected} detected)",
                "Medium", "A01:2021 - Broken Access Control", "CWE-352", 6.1,
                target_url,
                "One or more HTML POST forms do not include a recognizable anti-CSRF hidden token field.",
                f"{unprotected}/{len(post_forms)} POST form(s) lacked CSRF token inputs.",
                "Implement per-session or double-submit CSRF tokens on all state-changing POST/PUT/DELETE forms and validate Origin/Referer headers."
            ))
        set_cookie = str(getattr(r_main, "headers", {}).get("Set-Cookie") or "")
        if set_cookie and ("session" in set_cookie.lower() or "token" in set_cookie.lower() or "auth" in set_cookie.lower()):
            if "samesite" not in set_cookie.lower():
                out.append(_mk(
                    "Auto CSRF Check",
                    "Session Cookie Missing SameSite Attribute",
                    "Low", "A01:2021 - Broken Access Control", "CWE-352", 3.5,
                    target_url,
                    "Authentication/session cookie is set without a SameSite attribute, increasing CSRF exposure.",
                    f"Set-Cookie: {set_cookie[:140]}",
                    "Set SameSite=Lax or SameSite=Strict along with HttpOnly and Secure flags on all session cookies."
                ))
    except Exception:
        pass

    # 2. GraphQL Introspection Check
    gql_payload = {"query": "{ __schema { types { name } } }"}
    for gpath in ("/graphql", "/api/graphql", "/v1/graphql"):
        gurl = base + gpath
        try:
            rg = requests.post(gurl, json=gql_payload, headers=hdr_a, timeout=5, verify=False, allow_redirects=False)
            gtxt = (rg.text or "")[:1500]
            if rg.status_code == 200 and "__schema" in gtxt and "types" in gtxt:
                out.append(_mk(
                    "Auto GraphQL Audit",
                    f"GraphQL Introspection Enabled in Production ({gpath})",
                    "Medium", "A05:2021 - Security Misconfiguration", "CWE-200", 5.3,
                    gurl,
                    "The GraphQL endpoint responds to introspection queries, exposing the complete API schema, types, and mutations.",
                    f"HTTP 200 — Schema snippet: {gtxt[:180]}",
                    "Disable GraphQL introspection in production environments and enforce query depth/complexity limits."
                ))
                break
        except Exception:
            pass

    # 3. 2-Session Access Control (IDOR / BOLA) Comparison
    if isinstance(secondary_headers, dict) and secondary_headers:
        try:
            hdr_b = {"User-Agent": "Techhackworld-VAPT/2.0"}
            hdr_b.update(secondary_headers)
            ra = requests.get(target_url, headers=hdr_a, timeout=6, verify=False, allow_redirects=False)
            rb = requests.get(target_url, headers=hdr_b, timeout=6, verify=False, allow_redirects=False)
            ba = (ra.text or "").strip()
            bb = (rb.text or "").strip()
            if ra.status_code == 200 and rb.status_code == 200 and len(ba) > 40:
                ha = hashlib.sha256(ba.encode("utf-8", "ignore")).hexdigest()
                hb = hashlib.sha256(bb.encode("utf-8", "ignore")).hexdigest()
                len_diff = abs(len(ba) - len(bb)) / max(len(ba), 1)
                if ha == hb or len_diff <= 0.05:
                    out.append(_mk(
                        "2-Session IDOR Audit",
                        "Potential Broken Access Control / IDOR Between Session A & Session B",
                        "High", "A01:2021 - Broken Access Control", "CWE-639", 8.2,
                        target_url,
                        "Session B received an identical HTTP 200 response when requesting Session A's target resource.",
                        f"Session A: HTTP {ra.status_code} ({len(ba)} bytes) vs Session B: HTTP {rb.status_code} ({len(bb)} bytes)",
                        "Enforce strict server-side object ownership checks (user_id == resource.owner_id) on every authenticated endpoint."
                    ))
        except Exception:
            pass

    return out


@app.route("/api/auth-audit", methods=["POST"])
def api_auth_audit():
    payload = request.get_json(silent=True) or {}
    target = (payload.get("url") or "").strip()
    if not target:
        return jsonify({"error": "Provide target url."}), 400
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    headers_a = payload.get("headers_a") if isinstance(payload.get("headers_a"), dict) else {}
    headers_b = payload.get("headers_b") if isinstance(payload.get("headers_b"), dict) else {}
    findings = _thw_run_auth_csrf_graphql_checks(target, response=None, extra_headers=headers_a, secondary_headers=headers_b)
    return jsonify({"url": target, "count": len(findings), "findings": findings})

def _thw_run_integrated_vapt_modules(target_url: str, response=None, extra_headers=None):
    """Auto-runs Subdomains, Dir Fuzzer, Repeater Probes, JWT Inspector, and API/Swagger Discovery during every VAPT scan."""
    import base64, json, re, urllib.parse
    from concurrent.futures import ThreadPoolExecutor
    import requests

    out = []
    if not target_url:
        return out
    base = target_url.rstrip("/")
    parsed = urllib.parse.urlparse(target_url)
    host = (parsed.hostname or "").lower()
    req_headers = {"User-Agent": "Techhackworld-VAPT/2.0"}
    if isinstance(extra_headers, dict):
        req_headers.update(extra_headers)
    _soft404_base = _thw_get_soft404_baseline(base, req_headers)

    def _mk(module, title, severity, owasp, cwe, cvss, url, desc, evidence, remediation):
        return {
            "module": module,
            "title": title,
            "severity": severity,
            "owasp": owasp,
            "cwe": cwe,
            "cvss_score": cvss,
            "status": "Confirmed",
            "url": url,
            "description": desc,
            "evidence": f"[{url}] {evidence}",
            "remediation": remediation,
            "business_impact": "Expands attack surface and may allow unauthorized reconnaissance, API abuse, or exploitation.",
            "compliance": ["OWASP Top 10:2025", "CERT-In 2022"],
        }

    # 1. Auto Subdomain Discovery
    def _mod_subdomains():
        res = []
        if not host or "." not in host:
            return res
        try:
            subs = _thw_multi_discover_subdomains(host) if "_thw_multi_discover_subdomains" in globals() else []
            if subs:
                risky = [s for s in subs if any(k in s for k in ("dev.", "staging.", "test.", "admin.", "cpanel.", "vpn.", "beta.", "lab."))]
                sev = "Medium" if risky else "Info"
                cvss = 5.0 if risky else 0.0
                sample = ", ".join(subs[:12]) + (f" (+{len(subs)-12} more)" if len(subs) > 12 else "")
                res.append(_mk(
                    "Auto Subdomains",
                    f"Discovered {len(subs)} Subdomain(s) on {host}" + (f" ({len(risky)} Sensitive)" if risky else ""),
                    sev, "A05:2021 - Security Misconfiguration", "CWE-200", cvss,
                    target_url,
                    "Passive & DNS reconnaissance enumerated active subdomains expanding the external attack surface.",
                    f"Subdomains: {sample}",
                    "Restrict internal/dev/admin subdomains via VPN or IP allowlisting and remove unused DNS records."
                ))
        except Exception:
            pass
        return res

    # 2. Auto Dir Fuzzer (Fast High-Value Paths)
    def _mod_fuzzer():
        res = []
        try:
            if "fuzz_directories" in globals():
                fres = fuzz_directories(target_url, max_words=40, extra_headers=extra_headers) or {}
                hits = fres.get("discovered") or fres.get("hits") or []
                for h in hits[:15]:
                    code = int(h.get("status") or h.get("status_code") or 0)
                    h_len = int(h.get("length") or h.get("size") or 0)
                    if _thw_is_false_positive_hit(code, h_len, "", _soft404_base):
                        continue
                    h_url = h.get("url") or (base + "/" + str(h.get("path") or "").lstrip("/"))
                    path = str(h.get("path") or "")
                    if code == 200 and any(k in path.lower() for k in (".env", ".git", "backup", "config", "phpinfo", "admin", "db", "sql", "secret")):
                        res.append(_mk(
                            "Auto Dir Fuzzer",
                            f"Sensitive Path Accessible ({code}): {path}",
                            "High", "A05:2021 - Security Misconfiguration", "CWE-538", 7.5,
                            h_url,
                            "Automated directory fuzzing found an accessible sensitive file or administrative path.",
                            f"HTTP {code} (Size: {h.get('length', h.get('size', 'N/A'))})",
                            "Block public access to sensitive files/directories via web server rules (.htaccess/Nginx) and remove exposed backups."
                        ))
                    elif code in (200, 301, 302) and path:
                        res.append(_mk(
                            "Auto Dir Fuzzer",
                            f"Discovered Endpoint ({code}): {path}",
                            "Info", "A05:2021 - Security Misconfiguration", "CWE-200", 0.0,
                            h_url,
                            "Automated directory fuzzing identified a live endpoint on the target.",
                            f"HTTP {code} (Size: {h.get('length', h.get('size', 'N/A'))})",
                            "Review exposed endpoints and ensure only intended public routes are accessible."
                        ))
        except Exception:
            pass
        return res

    # 3. Auto Repeater (HTTP Methods & Host Header Probe)
    def _mod_repeater():
        res = []
        try:
            r_opt = requests.request("OPTIONS", target_url, headers=req_headers, timeout=5, verify=False, allow_redirects=False)
            allow = r_opt.headers.get("Allow") or r_opt.headers.get("Public") or ""
            dangerous = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT") if m in allow.upper()]
            if dangerous:
                res.append(_mk(
                    "Auto Repeater",
                    f"Potentially Dangerous HTTP Methods Allowed ({', '.join(dangerous)})",
                    "Medium", "A05:2021 - Security Misconfiguration", "CWE-749", 5.3,
                    target_url,
                    "Automated HTTP Repeater OPTIONS probe detected potentially unsafe HTTP methods advertised by the server.",
                    f"Allow: {allow}",
                    "Disable unnecessary HTTP methods (TRACE, PUT, DELETE) at the web server or reverse proxy layer."
                ))
        except Exception:
            pass
        try:
            r_tr = requests.request("TRACE", target_url, headers=req_headers, timeout=5, verify=False, allow_redirects=False)
            if r_tr.status_code == 200 and "TRACE" in (r_tr.text or "").upper():
                res.append(_mk(
                    "Auto Repeater",
                    "HTTP TRACE Method Enabled (Cross-Site Tracing Risk)",
                    "Medium", "A05:2021 - Security Misconfiguration", "CWE-693", 5.3,
                    target_url,
                    "The server echoed back the HTTP TRACE request, which can aid Cross-Site Tracing (XST) attacks.",
                    f"HTTP {r_tr.status_code} echoed TRACE request",
                    "Disable HTTP TRACE/TRACK methods in Apache (TraceEnable Off) or Nginx."
                ))
        except Exception:
            pass
        try:
            probe_h = dict(req_headers)
            probe_h["X-Forwarded-Host"] = "thw-evil-probe.invalid"
            r_hh = requests.get(target_url, headers=probe_h, timeout=5, verify=False, allow_redirects=False)
            loc = r_hh.headers.get("Location") or ""
            if "thw-evil-probe.invalid" in loc or "thw-evil-probe.invalid" in (r_hh.text or "")[:3000]:
                res.append(_mk(
                    "Auto Repeater",
                    "X-Forwarded-Host Header Reflection Detected",
                    "High", "A05:2021 - Security Misconfiguration", "CWE-644", 7.2,
                    target_url,
                    "Injected X-Forwarded-Host value was reflected in response headers or body (potential Host Header Injection / Cache Poisoning).",
                    f"Reflected 'thw-evil-probe.invalid' (Location: {loc or 'in body'})",
                    "Ignore untrusted X-Forwarded-Host headers and enforce a strict server-side Host allowlist."
                ))
        except Exception:
            pass
        return res

    # 4. Auto JWT Inspector
    def _mod_jwt():
        res = []
        try:
            blobs = [json.dumps(req_headers)]
            if response is not None:
                blobs.append(str(getattr(response, "headers", "")))
                blobs.append(str(getattr(response, "text", "")[:8000]))
            tokens = set(re.findall(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*", " ".join(blobs)))
            for tok in list(tokens)[:5]:
                parts = tok.split(".")
                def _b64(s):
                    return json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "ignore"))
                hdr = _b64(parts[0])
                pay = _b64(parts[1])
                alg = str(hdr.get("alg") or "")
                issues = []
                if alg.lower() == "none" or not parts[2]:
                    issues.append("Unsigned / alg=none token")
                if "exp" not in pay:
                    issues.append("Missing expiration (exp) claim")
                if issues:
                    res.append(_mk(
                        "Auto JWT Analyzer",
                        "JWT Security Weakness Detected (" + ", ".join(issues) + ")",
                        "High" if "none" in alg.lower() else "Medium",
                        "A07:2021 - Identification and Authentication Failures", "CWE-347",
                        8.1 if "none" in alg.lower() else 5.3,
                        target_url,
                        "Automated JWT inspection found weak token configuration in traffic/response.",
                        f"alg={alg}, claims={list(pay.keys())[:8]}",
                        "Enforce strong asymmetric signing (RS256/ES256), reject alg=none, and set short exp lifetimes."
                    ))
        except Exception:
            pass
        return res

    # 5. Auto API / Swagger / GraphQL Discovery
    def _mod_api():
        res = []
        api_paths = ["/swagger.json", "/openapi.json", "/v2/api-docs", "/api-docs", "/graphql", "/api/graphql", "/wp-json/wp/v2/users"]
        for ap in api_paths:
            u = base + ap
            try:
                r = requests.get(u, headers=req_headers, timeout=4, verify=False, allow_redirects=False)
                ct = (r.headers.get("Content-Type") or "").lower()
                body = (r.text or "")[:400]
                if r.status_code == 200 and not _thw_is_false_positive_hit(r.status_code, len(r.content or b""), body, _soft404_base) and ("json" in ct or "openapi" in body.lower() or "swagger" in body.lower() or "graphql" in body.lower()):
                    sev = "Medium" if ("users" in ap or "swagger" in ap or "openapi" in ap or "api-docs" in ap) else "Info"
                    res.append(_mk(
                        "Auto API / Swagger",
                        f"Exposed API / Spec Endpoint: {ap}",
                        sev, "A01:2021 - Broken Access Control", "CWE-200", 5.3 if sev == "Medium" else 0.0,
                        u,
                        "Automated API discovery found a publicly accessible API schema, GraphQL endpoint, or user listing.",
                        f"HTTP 200 ({ct or 'unknown'}) — {body[:120]}",
                        "Restrict API documentation and sensitive REST/GraphQL endpoints to authenticated users or internal networks."
                    ))
            except Exception:
                pass
        return res

    def _mod_auth_csrf_gql():
        return _thw_run_auth_csrf_graphql_checks(target_url, response=response, extra_headers=extra_headers)

    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = [ex.submit(fn) for fn in (_mod_subdomains, _mod_fuzzer, _mod_repeater, _mod_jwt, _mod_api, _mod_auth_csrf_gql)]
        for f in futs:
            try:
                out.extend(f.result(timeout=20) or [])
            except Exception:
                pass
    return out

@app.route("/api/subdomains", methods=["POST"])
def api_subdomains():
    payload = request.get_json(silent=True) or {}
    domain = (payload.get("domain") or "").strip()
    if not domain:
        return jsonify({"error": "Provide a root domain."}), 400
    subs = _thw_multi_discover_subdomains(domain)
    return jsonify({"domain": domain, "count": len(subs), "subdomains": subs})


@app.route("/api/schedules", methods=["GET", "POST"])
def api_schedules():
    if request.method == "GET":
        return jsonify({"schedules": list_schedules_db()})
    payload = request.get_json(silent=True) or {}
    try:
        target_url = validate_target_url(payload.get("url", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    hours = max(1, min(int(payload.get("interval_hours", 24)), 168))
    sid = add_schedule_db(
        target_url,
        hours,
        webhook=(payload.get("webhook") or "").strip(),
        gh_repo=(payload.get("gh_repo") or "").strip(),
        gh_token=(payload.get("gh_token") or "").strip(),
    )
    return jsonify({"id": sid, "url": target_url, "interval_hours": hours})


@app.route("/api/schedules/<int:schedule_id>", methods=["DELETE"])
def api_delete_schedule(schedule_id: int):
    delete_schedule_db(schedule_id)
    return jsonify({"deleted": schedule_id})


@app.route("/api/bulk", methods=["GET", "POST"])
def api_bulk():
    if request.method == "GET":
        return jsonify({"jobs": list_bulk_jobs()})
    payload = request.get_json(silent=True) or {}
    raw_urls = payload.get("urls", [])
    valid = []
    for u in raw_urls:
        try:
            valid.append(validate_target_url(str(u)))
        except ValueError:
            continue
    if not valid:
        return jsonify({"error": "No valid public URLs provided."}), 400
    count = enqueue_bulk_urls(valid)
    return jsonify({"queued": count})


@app.route("/api/webhook/trigger", methods=["POST"])
def api_webhook_trigger():
    if request.headers.get("X-API-Key") != API_KEY:
        return jsonify({"error": "Unauthorized. Provide valid X-API-Key header."}), 401
    payload = request.get_json(silent=True) or {}
    try:
        target_url = validate_target_url(payload.get("url", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    enqueue_bulk_urls([target_url])
    return jsonify({"status": "triggered", "url": target_url})


@app.route("/api/diff", methods=["GET"])
def diff_scans():
    base_id = request.args.get("base", type=int)
    compare_id = request.args.get("compare", type=int)
    if not base_id or not compare_id:
        return jsonify({"error": "Provide base and compare scan IDs."}), 400
    base_r, comp_r = get_scan(base_id), get_scan(compare_id)
    if not base_r or not comp_r:
        return jsonify({"error": "One or both scans not found."}), 404
    base_map = {(f["module"], f["title"]): f for f in base_r.get("findings", [])}
    comp_map = {(f["module"], f["title"]): f for f in comp_r.get("findings", [])}
    return jsonify({
        "base": {"id": base_id, "target": base_r["target"], "score": base_r["score"], "grade": base_r["grade"]},
        "compare": {"id": compare_id, "target": comp_r["target"], "score": comp_r["score"], "grade": comp_r["grade"]},
        "score_delta": comp_r["score"] - base_r["score"],
        "fixed": [f for k, f in base_map.items() if k not in comp_map],
        "new": [f for k, f in comp_map.items() if k not in base_map],
    })


@app.route("/api/discover", methods=["POST"])
def discover():
    payload = request.get_json(silent=True) or {}
    try:
        target_url = validate_target_url(payload.get("url", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    result = discover_site_pages(target_url, max_pages=payload.get("max_pages", 200), extra_headers=extract_auth_headers(payload))
    return jsonify({"target": target_url, **result})


@app.route("/api/audit/stream", methods=["POST"])
def run_audit_stream():
    payload = request.get_json(silent=True) or {}
    selected_urls = payload.get("selected_urls")
    extra_headers = extract_auth_headers(payload)
    webhook = (payload.get("webhook") or "").strip()

    try:
        target_url = validate_target_url(payload.get("url", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    def emit(obj: dict) -> str:
        return json.dumps(obj) + "\n"

    def generate():
        yield emit({"type": "progress", "pct": 5, "msg": "Connecting to target..."})
        try:
            response = requests.get(target_url, headers={"User-Agent": "DefensivePostureAuditor/1.0", **extra_headers}, timeout=10)
        except requests.RequestException as exc:
            yield emit({"type": "error", "error": f"Failed to reach target: {exc}"})
            return

        allowed_host = urlparse(response.url).hostname
        findings = []
        site_steps = [
            (15, "Checking TLS/SSL posture...", lambda: audit_tls(response.url)),
            (25, "Auditing HTTP headers, CSP, Cache & Rate Limits...", lambda: audit_headers(dict(response.headers)) + audit_csp(dict(response.headers)) + audit_cache_and_ratelimit(response.url, dict(response.headers))),
            (35, "Auditing cookies & CORS...", lambda: audit_cookies(response) + audit_cors(response.url)),
            (45, "Checking HTTP methods, well-known & exposed files/APIs...", lambda: audit_methods(response.url) + audit_wellknown(response.url) + audit_exposures(response.url)),
            (50, "Checking DNS & Email posture (SPF/DMARC/CAA)...", lambda: audit_dns(response.url) + audit_waf_and_origin(response.url, dict(response.headers))),
            (55, "Running automated directory fuzzing (Kali wordlist)...", lambda: fuzz_directories(response.url, max_words=200, extra_headers=extra_headers)["findings"]),
        ]
        for pct, msg, fn in site_steps:
            yield emit({"type": "progress", "pct": pct, "msg": msg})
            findings.extend(fn())

        if isinstance(selected_urls, list) and len(selected_urls) > 0:
            target_pages, crawl_mode = selected_urls, "client_arranged"
        else:
            yield emit({"type": "progress", "pct": 60, "msg": "Discovering in-scope pages..."})
            disc = discover_site_pages(response.url, max_pages=payload.get("max_pages", 30), extra_headers=extra_headers)
            target_pages, crawl_mode = disc["urls"] or [response.url], disc["mode"]

        audited_urls, seen = [], set()
        total_p = max(1, len(target_pages))
        for idx, page_url in enumerate(target_pages, start=1):
            yield emit({"type": "progress", "pct": 60 + int((idx / total_p) * 35), "msg": f"Auditing page {idx}/{total_p}: {page_url}"})
            page = fetch_page(page_url, allowed_host, extra_headers=extra_headers)
            if not page:
                continue
            audited_urls.append(page["url"])
            js_urls = extract_js_urls(page["url"], page["html"])
            js_findings = scan_js_urls(js_urls) if js_urls else []
            sc_findings = audit_supply_chain(page["url"], page["html"])
            for f in audit_html(page["url"], page["html"], page["content_type"]) + audit_tech(page["url"], page["html"], page["headers"]) + js_findings + sc_findings:
                key = (f["module"], f["title"], f["evidence"])
                if key not in seen:
                    seen.add(key)
                    if not f["evidence"].startswith("["):
                        f["evidence"] = f"[{page['url']}] {f['evidence']}"
                    findings.append(f)

        enrich_compliance(findings)
        # [THW-AUTO-HOOK]
        try:
            import threading as _thw_th
            _thw_url = response.url if 'response' in locals() and getattr(response, 'url', None) else locals().get('target_url', '')
            if _thw_url:
                _thw_th.Thread(
                    target=run_thw_extensions_automation,
                    args=(_thw_url, [_thw_url], list(findings)),
                    daemon=True,
                ).start()
        except Exception as _thw_hook_err:
            print(f'[THW-AUTO-HOOK] Warning: {_thw_hook_err}', flush=True)
        # [THW-INTEGRATED-VAPT]
        try:
            _iv_url = response.url if "response" in locals() and getattr(response, "url", None) else locals().get("target_url", "")
            _iv_hdrs = locals().get("extra_headers") if isinstance(locals().get("extra_headers"), dict) else None
            _iv_resp = locals().get("response")
            _iv_extra = _thw_run_integrated_vapt_modules(_iv_url, response=_iv_resp, extra_headers=_iv_hdrs)
            _seen_iv = {(str(x.get("module")), str(x.get("title")), str(x.get("url"))) for x in findings if isinstance(x, dict)}
            for _ivf in _iv_extra:
                _k = (str(_ivf.get("module")), str(_ivf.get("title")), str(_ivf.get("url")))
                if _k not in _seen_iv:
                    findings.append(_ivf)
                    _seen_iv.add(_k)
        except Exception as _iv_err:
            print(f"[THW-INTEGRATED-VAPT] Warning: {_iv_err}", flush=True)
        # [THW-AUTO-RUN-ACTIVE-PLUGINS]
        try:
            from auditor.plugin_sandbox import run_active_plugins as _run_act_plugs
            _p_res = _run_act_plugs(url)
            for _pf in (_p_res.get('findings') or []):
                if isinstance(_pf, dict):
                    _pf.setdefault('severity', 'Info')
                    _pf.setdefault('url', url)
                    findings.append(_pf)
        except Exception as _pe:
            print(f'[THW-PLUGINS] Skipped: {_pe}', flush=True)
        # [THW-FP-DEDUP-V2]
        _clean_findings = []
        _seen_fp = set()
        for _f in findings:
            if not isinstance(_f, dict):
                continue
            _t = str(_f.get("title") or "").strip().lower()
            _u = str(_f.get("url") or "").strip().rstrip("/").lower()
            _ev = str(_f.get("evidence") or "").lower()
            # Drop noisy generic 403 hits from fuzzer/endpoint discovery
            if ("(403)" in _t or "http 403" in _ev) and _f.get("severity") in ("Info", "Low"):
                continue
            _dk = (_t, _u)
            if _dk in _seen_fp:
                continue
            _seen_fp.add(_dk)
            _clean_findings.append(_f)
        findings[:] = _clean_findings
        findings.sort(key=lambda item: SEVERITY_ORDER.get(item["severity"], 99))
        # [THW-ENSURE-URL]
        try:
            from auditor.ai_analyzer import get_request_ai_config as _get_ai_cfg
            _active_ai_cfg = _get_ai_cfg()
            if not _active_ai_cfg:
                _all_u_keys = _thw_load_all_user_ai_keys()
                _uk = _thw_get_active_user_key() if has_request_context() else None
                if _uk and _uk in _all_u_keys:
                    _active_ai_cfg = _all_u_keys[_uk]
                elif not has_request_context():
                    _norm_u = str(url or '').strip().rstrip('/').lower()
                    _active_ai_cfg = _THW_LAST_SCAN_USER_KEY.get(_norm_u) or _THW_LAST_SCAN_USER_KEY.get('latest')
            if _active_ai_cfg:
                _ai_auto_out = _thw_run_ai_pipeline_automation(url, findings, {}, _active_ai_cfg)
                if isinstance(locals().get("result"), dict):
                    result["ai_automation"] = _ai_auto_out
        except Exception as _ai_ex:
            print(f"[THW-AI-HOOK] Skipped: {_ai_ex}", flush=True)
        import re as _re_u
        _fallback_u = response.url if "response" in locals() and getattr(response, "url", None) else locals().get("target_url", "")
        for _uf in findings:
            if isinstance(_uf, dict):
                _ev_m = _re_u.search(r"\[(https?://[^\]\s]+)\]", str(_uf.get("evidence") or ""))
                if _ev_m and (not _uf.get("url") or str(_uf.get("url")).rstrip("/") == str(_fallback_u).rstrip("/")):
                    _uf["url"] = _ev_m.group(1)
                elif not _uf.get("url"):
                    _uf["url"] = _uf.get("source") or _fallback_u
        counts = {level: 0 for level in SEVERITY_ORDER}
        for f in findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1

        score, grade = compute_score(counts)
        report = {
            "target": response.url,
            "status_code": response.status_code,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "crawl_mode": crawl_mode,
            "authenticated": bool(extra_headers),
            "total_pages": len(target_pages),
            "audited_pages": audited_urls,
            "score": score,
            "grade": grade,
            "summary": counts,
            "findings": findings,
        }
        report["id"], report["scan_code"] = save_scan(report, score, grade, client_id=(payload.get("client_id") or "default"), owner_username=((session.get("user") or {}).get("username") or (payload.get("client_id") or "default")))
        if webhook:
            send_webhook_alert(webhook, report)
        yield emit({"type": "progress", "pct": 100, "msg": "Audit complete."})
        yield emit({"type": "complete", "report": report})

    return Response(stream_with_context(generate()), mimetype="application/x-ndjson")



UPLOADS_DIR = Path(__file__).resolve().parent / "uploads"
UPLOADS_DIR.mkdir(exist_ok=True)


def _recalc_report(report: dict):
    counts = {level: 0 for level in SEVERITY_ORDER}
    for f in report.get("findings", []):
        if f.get("status", "Confirmed") == "False Positive":
            continue
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    score, grade = compute_score(counts)
    report["summary"] = counts
    report["score"] = score
    report["grade"] = grade
    return score, grade


@app.route("/api/history/<int:scan_id>/manual", methods=["POST"])
def add_manual_finding(scan_id: int):
    report = get_scan(scan_id)
    if not report:
        return jsonify({"error": "Scan not found"}), 404

    title = (request.form.get("title") or "").strip()
    if not title:
        return jsonify({"error": "Finding title is required."}), 400

    poc_path = ""
    poc_file = request.files.get("poc")
    if poc_file and poc_file.filename:
        ext = Path(poc_file.filename).suffix.lower()
        if ext in (".png", ".jpg", ".jpeg"):
            fname = f"poc-scan{scan_id}-{int(time.time())}{ext}"
            dest = UPLOADS_DIR / fname
            poc_file.save(dest)
            poc_path = str(dest)

    finding = {
        "module": "Manual VAPT",
        "title": title,
        "severity": request.form.get("severity", "High"),
        "owasp": request.form.get("owasp", "A01:2025 - Broken Access Control"),
        "cwe": request.form.get("cwe", "CWE-284"),
        "cvss_score": request.form.get("cvss_score", ""),
        "business_impact": request.form.get("business_impact", ""),
        "description": request.form.get("description", ""),
        "evidence": request.form.get("evidence", "Verified manually by security engineer."),
        "remediation": request.form.get("remediation", ""),
        "status": "Confirmed",
        "poc_path": poc_path,
    }
    enrich_compliance([finding])
    report["findings"].insert(0, finding)
    report["findings"].sort(key=lambda item: SEVERITY_ORDER.get(item["severity"], 99))
    score, grade = _recalc_report(report)
    update_scan(scan_id, report, score, grade)
    return jsonify(report)


@app.route("/api/history/<int:scan_id>/finding/<int:idx>", methods=["PATCH"])
def update_finding_status(scan_id: int, idx: int):
    report = get_scan(scan_id)
    if not report or idx < 0 or idx >= len(report.get("findings", [])):
        return jsonify({"error": "Finding not found"}), 404
    payload = request.get_json(silent=True) or {}
    status = payload.get("status", "Confirmed")
    if status not in ("Confirmed", "False Positive", "Accepted Risk"):
        return jsonify({"error": "Invalid status"}), 400
    report["findings"][idx]["status"] = status
    score, grade = _recalc_report(report)
    update_scan(scan_id, report, score, grade)
    return jsonify(report)



@app.route("/api/fuzz", methods=["POST"])
def api_fuzz():
    payload = request.get_json(silent=True) or {}
    try:
        target_url = validate_target_url(payload.get("url", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    max_words = max(20, min(int(payload.get("max_words", 250)), 1000))
    res = fuzz_directories(target_url, max_words=max_words, extra_headers=extract_auth_headers(payload))
    return jsonify({"target": target_url, **res})


@app.route("/api/repeater", methods=["POST"])
def api_repeater():
    payload = request.get_json(silent=True) or {}
    method = (payload.get("method") or "GET").upper()
    if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"):
        return jsonify({"error": "Unsupported HTTP method."}), 400
    try:
        target_url = validate_target_url(payload.get("url", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    req_headers = {"User-Agent": "DefensivePostureAuditor/1.0"}
    raw_hdrs = payload.get("headers", "")
    if isinstance(raw_hdrs, str):
        for line in raw_hdrs.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                req_headers[k.strip()] = v.strip()

    body = payload.get("body", "")
    t0 = time.time()
    try:
        resp = requests.request(
            method,
            target_url,
            headers=req_headers,
            data=body.encode("utf-8") if body and method not in ("GET", "HEAD") else None,
            timeout=12,
            allow_redirects=bool(payload.get("follow_redirects", False)),
        )
    except requests.RequestException as exc:
        return jsonify({"error": f"Request failed: {exc}"}), 502

    elapsed_ms = int((time.time() - t0) * 1000)
    raw_resp_headers = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    return jsonify({
        "status_code": resp.status_code,
        "reason": resp.reason,
        "elapsed_ms": elapsed_ms,
        "length": len(resp.content),
        "headers": raw_resp_headers,
        "body": resp.text[:50000],
    })



@app.route("/api/hardening/<int:scan_id>/<platform>", methods=["GET"])
def api_hardening_config(scan_id: int, platform: str):
    report = get_scan(scan_id)
    if not report:
        return jsonify({"error": "Scan not found"}), 404
    plat = "apache" if platform.lower() == "apache" else "nginx"
    cfg = generate_hardening_config(report, platform=plat)
    fname = ".htaccess" if plat == "apache" else "nginx-security.conf"
    return Response(cfg, mimetype="text/plain", headers={"Content-Disposition": f"attachment; filename={fname}"})


@app.route("/api/takeover", methods=["POST"])
def api_takeover():
    payload = request.get_json(silent=True) or {}
    subs = payload.get("subdomains", [])
    if not isinstance(subs, list) or not subs:
        return jsonify({"error": "Provide a list of subdomains."}), 400
    issues = check_subdomain_takeover(subs)
    return jsonify({"checked": min(len(subs), 40), "vulnerable": issues})


@app.route("/api/verify-fix", methods=["POST"])
def api_verify_fix():
    payload = request.get_json(silent=True) or {}
    module = payload.get("module", "")
    title = payload.get("title", "")
    try:
        target_url = validate_target_url(payload.get("url", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    try:
        resp = requests.get(target_url, headers={"User-Agent": "DefensivePostureAuditor/1.0"}, timeout=10)
    except requests.RequestException as exc:
        return jsonify({"error": str(exc)}), 502

    recheck = []
    if module == "TLS/SSL":
        recheck = audit_tls(resp.url)
    elif module == "HTTP Headers":
        recheck = audit_headers(dict(resp.headers))
    elif module == "CSP Quality":
        recheck = audit_csp(dict(resp.headers))
    elif module == "Cookies":
        recheck = audit_cookies(resp)
    elif module == "CORS":
        recheck = audit_cors(resp.url)
    elif module == "HTTP Methods":
        recheck = audit_methods(resp.url)
    elif module == "DNS & Email":
        recheck = audit_dns(resp.url)
    elif module in ("Exposed Files", "API Exposure"):
        recheck = audit_exposures(resp.url)
    elif module == "Cache & Rate Limit":
        recheck = audit_cache_and_ratelimit(resp.url, dict(resp.headers))
    elif module == "WAF & Origin":
        recheck = audit_waf_and_origin(resp.url, dict(resp.headers))
    else:
        recheck = audit_html(resp.url, resp.text, resp.headers.get("Content-Type", ""))

    still_present = any(f.get("title") == title for f in recheck)
    return jsonify({"fixed": not still_present, "title": title})


@app.route("/api/monitors", methods=["GET", "POST"])
def api_monitors():
    if request.method == "GET":
        return jsonify({"monitors": list_monitors()})
    payload = request.get_json(silent=True) or {}
    try:
        target_url = validate_target_url(payload.get("url", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    mid = add_monitor(target_url, webhook=(payload.get("webhook") or "").strip())
    return jsonify({"id": mid, "url": target_url})


@app.route("/api/monitors/<int:mid>", methods=["DELETE"])
def api_delete_monitor(mid: int):
    delete_monitor(mid)
    return jsonify({"deleted": mid})



import uuid
ACTIVE_JOBS = {}
JOBS_LOCK = threading.Lock()


SCAN_MODE_CONFIG = {
    "basic": {"ratio": 0.20, "pct": 20, "label": "Basic Scan (First 20% Pages)", "fuzz_words": 80},
    "intermediate": {"ratio": 0.50, "pct": 50, "label": "Intermediate Scan (50% Pages)", "fuzz_words": 180},
    "deep": {"ratio": 1.00, "pct": 100, "label": "Deep Scan (100% Pages)", "fuzz_words": 300},
}


def _run_background_scan(job_id: str, target_url: str, client_id: str, scan_mode: str, selected_urls, extra_headers: dict, webhook: str, notify_email: str = "", actor: str = ""):
    acquire_scan_slot()
    upsert_persisted_job(job_id, client_id, target_url, scan_mode, 'running', 5, 'Executing VAPT & compliance engines...')
    try:
        cfg = SCAN_MODE_CONFIG.get(scan_mode, SCAN_MODE_CONFIG["intermediate"])
        mode_key = scan_mode if scan_mode in SCAN_MODE_CONFIG else "intermediate"
    finally:
        upsert_persisted_job(job_id, client_id, target_url, scan_mode, 'completed', 100, 'Scan completed.')
        release_scan_slot()


    def set_prog(pct: int, msg: str, status: str = "running"):
        with JOBS_LOCK:
            if job_id in ACTIVE_JOBS:
                ACTIVE_JOBS[job_id]["pct"] = pct
                ACTIVE_JOBS[job_id]["msg"] = msg
                ACTIVE_JOBS[job_id]["status"] = status

    try:
        set_prog(5, f"Connecting to target ({cfg['label']})...")
        response = requests.get(target_url, headers={"User-Agent": "DefensivePostureAuditor/1.0", **extra_headers}, timeout=10)
        allowed_host = urlparse(response.url).hostname
        findings = []

        steps = [
            (15, "Checking TLS/SSL posture...", lambda: audit_tls(response.url)),
            (25, "Auditing HTTP headers, CSP & Cache...", lambda: audit_headers(dict(response.headers)) + audit_csp(dict(response.headers)) + audit_cache_and_ratelimit(response.url, dict(response.headers))),
            (35, "Auditing cookies & CORS...", lambda: audit_cookies(response) + audit_cors(response.url)),
            (45, "Checking methods, well-known & exposed files...", lambda: audit_methods(response.url) + audit_wellknown(response.url) + audit_exposures(response.url)),
            (52, "Checking DNS, Email & WAF/Origin...", lambda: audit_dns(response.url) + audit_waf_and_origin(response.url, dict(response.headers))),
            (54, f"Running automated directory fuzzing ({cfg['fuzz_words']} paths)...", lambda: fuzz_directories(response.url, max_words=cfg["fuzz_words"], extra_headers=extra_headers)["findings"]),
            (58, f"Running Nuclei template scanner ({mode_key} mode)...", lambda: audit_nuclei(response.url, scan_mode=mode_key, extra_headers=extra_headers)),
            (61, f"Running OWASP ZAP DAST engine ({mode_key} mode)...", lambda: audit_zap(response.url, scan_mode=mode_key)),
        ]
        for pct, msg, fn in steps:
            set_prog(pct, msg)
            findings.extend(fn())

        if isinstance(selected_urls, list) and len(selected_urls) > 0:
            all_pages = selected_urls
            target_pages = selected_urls
            crawl_mode = "client_arranged"
        else:
            set_prog(62, "Discovering all website pages to calculate scan coverage...")
            disc = discover_site_pages(response.url, max_pages=250, extra_headers=extra_headers)
            all_pages = disc["urls"] or [response.url]
            crawl_mode = disc["mode"]
            slice_count = max(1, math.ceil(len(all_pages) * cfg["ratio"]))
            target_pages = all_pages[:slice_count]

        audited_urls, seen = [], set()
        total_p = max(1, len(target_pages))
        set_prog(65, f"{cfg['label']}: Auditing {len(target_pages)}/{len(all_pages)} discovered pages...")
        for idx, page_url in enumerate(target_pages, start=1):
            if ACTIVE_JOBS.get(job_id, {}).get("cancelled"):
                set_prog(0, "Cancelled by user.", status="cancelled")
                return
            set_prog(65 + int((idx / total_p) * 30), f"[{cfg['pct']}% Mode] Auditing page {idx}/{total_p} (of {len(all_pages)} total): {page_url}")
            page = fetch_page(page_url, allowed_host, extra_headers=extra_headers)
            if not page:
                continue
            audited_urls.append(page["url"])
            js_urls = extract_js_urls(page["url"], page["html"])
            js_findings = scan_js_urls(js_urls) if js_urls else []
            sc_findings = audit_supply_chain(page["url"], page["html"])
            for f in audit_html(page["url"], page["html"], page["content_type"]) + audit_tech(page["url"], page["html"], page["headers"]) + js_findings + sc_findings:
                key = (f["module"], f["title"], f["evidence"])
                if key not in seen:
                    seen.add(key)
                    if not f["evidence"].startswith("["):
                        f["evidence"] = f"[{page['url']}] {f['evidence']}"
                    findings.append(f)

        findings.extend(run_all_addons(response.url, scan_mode=mode_key, extra_headers=extra_headers, progress_cb=set_prog))
        apply_fp_memory(client_id, response.url, findings)
        enrich_compliance(findings)
        # [THW-AUTO-HOOK]
        try:
            import threading as _thw_th
            _thw_url = response.url if 'response' in locals() and getattr(response, 'url', None) else locals().get('target_url', '')
            if _thw_url:
                _thw_th.Thread(
                    target=run_thw_extensions_automation,
                    args=(_thw_url, [_thw_url], list(findings)),
                    daemon=True,
                ).start()
        except Exception as _thw_hook_err:
            print(f'[THW-AUTO-HOOK] Warning: {_thw_hook_err}', flush=True)
        # [THW-INTEGRATED-VAPT]
        try:
            _iv_url = response.url if "response" in locals() and getattr(response, "url", None) else locals().get("target_url", "")
            _iv_hdrs = locals().get("extra_headers") if isinstance(locals().get("extra_headers"), dict) else None
            _iv_resp = locals().get("response")
            _iv_extra = _thw_run_integrated_vapt_modules(_iv_url, response=_iv_resp, extra_headers=_iv_hdrs)
            _seen_iv = {(str(x.get("module")), str(x.get("title")), str(x.get("url"))) for x in findings if isinstance(x, dict)}
            for _ivf in _iv_extra:
                _k = (str(_ivf.get("module")), str(_ivf.get("title")), str(_ivf.get("url")))
                if _k not in _seen_iv:
                    findings.append(_ivf)
                    _seen_iv.add(_k)
        except Exception as _iv_err:
            print(f"[THW-INTEGRATED-VAPT] Warning: {_iv_err}", flush=True)
        # [THW-FP-DEDUP-V2]
        _clean_findings = []
        _seen_fp = set()
        for _f in findings:
            if not isinstance(_f, dict):
                continue
            _t = str(_f.get("title") or "").strip().lower()
            _u = str(_f.get("url") or "").strip().rstrip("/").lower()
            _ev = str(_f.get("evidence") or "").lower()
            # Drop noisy generic 403 hits from fuzzer/endpoint discovery
            if ("(403)" in _t or "http 403" in _ev) and _f.get("severity") in ("Info", "Low"):
                continue
            _dk = (_t, _u)
            if _dk in _seen_fp:
                continue
            _seen_fp.add(_dk)
            _clean_findings.append(_f)
        findings[:] = _clean_findings
        findings.sort(key=lambda item: SEVERITY_ORDER.get(item["severity"], 99))
        # [THW-ENSURE-URL]
        import re as _re_u
        _fallback_u = response.url if "response" in locals() and getattr(response, "url", None) else locals().get("target_url", "")
        for _uf in findings:
            if isinstance(_uf, dict):
                _ev_m = _re_u.search(r"\[(https?://[^\]\s]+)\]", str(_uf.get("evidence") or ""))
                if _ev_m and (not _uf.get("url") or str(_uf.get("url")).rstrip("/") == str(_fallback_u).rstrip("/")):
                    _uf["url"] = _ev_m.group(1)
                elif not _uf.get("url"):
                    _uf["url"] = _uf.get("source") or _fallback_u
        counts = {level: 0 for level in SEVERITY_ORDER}
        for f in findings:
            if f.get("status", "Confirmed") == "False Positive":
                continue
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1

        score, grade = compute_score(counts)
        report = {
            "target": response.url,
            "status_code": response.status_code,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "crawl_mode": crawl_mode,
            "scan_mode": mode_key,
            "scan_mode_label": cfg["label"],
            "coverage_pct": cfg["pct"],
            "authenticated": bool(extra_headers),
            "total_pages": len(all_pages),
            "audited_pages": audited_urls,
            "score": score,
            "grade": grade,
            "summary": counts,
            "findings": findings,
        }
        consent_info = ACTIVE_JOBS.get(job_id, {}).get("consent")
        if consent_info:
            report["authorization_consent"] = consent_info
        scan_id, scan_code = save_scan(report, score, grade, client_id=client_id, owner_username=(actor or client_id))
        send_slack_teams_alert(report)
        if consent_info:
            link_consent_to_scan(consent_info["consent_id"], scan_code)
        if webhook:
            send_webhook_alert(webhook, report)

        email_note = ""
        if notify_email:
            pdf_bytes = generate_pdf_bytes(report, client_name=client_id)
            ok, emsg = send_report_email(notify_email, report, pdf_bytes)
            email_note = f" | {emsg}"
            log_activity(actor or client_id, "auto_email_report", f"{scan_code} -> {emsg}")

        with JOBS_LOCK:
            if job_id in ACTIVE_JOBS:
                ACTIVE_JOBS[job_id]["status"] = "completed"
                ACTIVE_JOBS[job_id]["pct"] = 100
                ACTIVE_JOBS[job_id]["msg"] = f"Completed {cfg['pct']}% ({len(audited_urls)}/{len(all_pages)} pages) • Grade {grade} ({score}/100){email_note}"
                ACTIVE_JOBS[job_id]["scan_id"] = scan_id
                ACTIVE_JOBS[job_id]["scan_code"] = scan_code
    except Exception as exc:
        with JOBS_LOCK:
            if job_id in ACTIVE_JOBS:
                ACTIVE_JOBS[job_id]["status"] = "failed"
                ACTIVE_JOBS[job_id]["msg"] = f"Error: {exc}"


@app.route("/api/scan/start", methods=["POST"])
def api_scan_start():
    payload = request.get_json(silent=True) or {}
    try:
        target_url = validate_target_url(payload.get("url", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    sess_user = session.get("user") or {}
    fresh_user = get_user(sess_user.get("username", "")) if sess_user else None
    if fresh_user and not fresh_user.get("is_active", 1):
        session.clear()
        return jsonify({"error": "Account suspended. Contact Techhackworld Admin."}), 403

    scan_mode = (payload.get("scan_mode") or "intermediate").lower()
    if scan_mode not in SCAN_MODE_CONFIG:
        scan_mode = "intermediate"

    # Enforce Global Govt/Major Blocklist, Admin Unblock Overrides & New-User Domain Lock
    ok_guard, guard_err = evaluate_domain_access(fresh_user, target_url)
    if not ok_guard:
        log_activity((fresh_user or {}).get("username", "anonymous"), "domain_blocked", f"{target_url} -> {guard_err}", request.remote_addr or "")
        return jsonify({"error": guard_err, "domain_blocked": True}), 403

    # Enforce Domain Scope Lock & Plan/Quota for client accounts
    if fresh_user and fresh_user.get("role") == "client":
        ok_dom, dom_err = check_domain_allowed(fresh_user, target_url)
        if not ok_dom:
            return jsonify({"error": dom_err}), 403
        ok_q, q_err = check_plan_and_quota(fresh_user, scan_mode)
        if not ok_q:
            return jsonify({"error": q_err}), 403

    imp = session.get("impersonating")
    if imp and fresh_user and fresh_user.get("role") == "admin":
        client_id = imp.get("client_id") or "default"
        target_acct = get_user(imp.get("username", ""))
        notify_email = (target_acct or {}).get("email", "")
    elif fresh_user and fresh_user.get("role") == "client":
        client_id = fresh_user.get("client_id") or fresh_user.get("username") or "default"
        notify_email = fresh_user.get("email", "")
    else:
        client_id = (payload.get("client_id") or "default").strip() or "default"
        notify_email = (payload.get("email") or (fresh_user or {}).get("email") or "").strip()

    selected_urls = payload.get("selected_urls")
    extra_headers = extract_auth_headers(payload)
    webhook = (payload.get("webhook") or "").strip()

    # Mandatory User Authorization & Responsibility Consent Gate
    try:
        consent_rec = record_consent(
            consent_accepted=bool(payload.get("consent_accepted") is True),
            signer_name=payload.get("signer_name") or "",
            username=(fresh_user or {}).get("username") or client_id,
            client_id=client_id,
            target_url=target_url,
            scan_mode=scan_mode,
            ip_address=request.remote_addr or "",
            user_agent=request.headers.get("User-Agent", ""),
            consent_version=payload.get("consent_version") or CONSENT_VERSION,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc), "consent_required": True}), 400

    job_id = "JOB-" + uuid.uuid4().hex[:6].upper()
    with JOBS_LOCK:
        ACTIVE_JOBS[job_id] = {
            "job_id": job_id,
            "scan_code": "Pending...",
            "client_id": client_id,
            "url": target_url,
            "status": "running",
            "pct": 2,
            "msg": f"Queued ({SCAN_MODE_CONFIG[scan_mode]['label']})...",
            "scan_id": None,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "consent": consent_rec,
        }

    actor = (fresh_user or {}).get("username") or client_id
    log_activity(actor, "scan_start", f"{scan_mode.upper()} ({SCAN_MODE_CONFIG[scan_mode]['pct']}%) -> {target_url} [Workspace: {client_id}]", request.remote_addr or "")

    t = threading.Thread(
        target=_run_background_scan,
        args=(job_id, target_url, client_id, scan_mode, selected_urls, extra_headers, webhook, notify_email, actor),
        daemon=True,
    )
    t.start()
    upsert_persisted_job(
        job_id=job_id,
        client_id=client_id,
        target_url=target_url,
        scan_mode=scan_mode,
        status='queued',
        progress=1,
        message='Queued in Techhackworld scan worker pool...',
        consent_id=(ACTIVE_JOBS.get(job_id, {}).get('consent') or {}).get('consent_id', ''),
    )
    return jsonify({"job_id": job_id, "client_id": client_id, "url": target_url, "scan_mode": scan_mode, "consent_id": consent_rec["consent_id"]})


@app.route("/api/scan/jobs", methods=["GET"])
def api_scan_jobs():
    with JOBS_LOCK:
        jobs = list(ACTIVE_JOBS.values())[::-1][:15]
    return jsonify({"jobs": jobs})



@app.route("/api/ai/analyze", methods=["POST"])
def api_ai_analyze():
    payload = request.get_json(silent=True) or {}
    scan_id = payload.get("scan_id")
    report = get_scan(int(scan_id)) if scan_id else None
    if not report:
        return jsonify({"error": "Select or run a scan first."}), 404
    res = analyze_attack_chains(report, business_type=payload.get("business_type", "SaaS"))
    return jsonify(res)


@app.route("/api/ai/patch", methods=["POST"])
def api_ai_patch():
    payload = request.get_json(silent=True) or {}
    scan_id = payload.get("scan_id")
    report = get_scan(int(scan_id)) if scan_id else {"target": "your-app", "findings": []}
    return jsonify(generate_framework_patch(payload.get("stack", "express"), report))


@app.route("/api/api-test", methods=["POST"])
def api_spec_test():
    payload = request.get_json(silent=True) or {}
    raw = (payload.get("spec_json") or "").strip()
    if not raw:
        return jsonify({"error": "Paste OpenAPI/Swagger or Postman JSON."}), 400
    try:
        res = test_api_spec(raw, base_url=(payload.get("base_url") or "").strip(), extra_headers=extract_auth_headers(payload))
        return jsonify(res)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/share/create", methods=["POST"])
def api_share_create():
    payload = request.get_json(silent=True) or {}
    scan_id = payload.get("scan_id")
    pin = (payload.get("pin") or "").strip()
    if not scan_id or len(pin) < 4:
        return jsonify({"error": "Provide scan_id and a PIN (min 4 chars)."}), 400
    if not get_scan(int(scan_id)):
        return jsonify({"error": "Scan not found."}), 404
    link = create_share_link(int(scan_id), pin, hours=int(payload.get("hours", 72)))
    return jsonify({"url": f"/share/{link['token']}", **link})


@app.route("/share/<token>", methods=["GET", "POST"])
def view_shared_report(token: str):
    if request.method == "POST":
        pin = (request.form.get("pin") or "").strip()
        scan_id = verify_share_link(token, pin)
        if not scan_id:
            return render_template("shared_report.html", report=None, error="Invalid PIN or expired link.")
        return render_template("shared_report.html", report=get_scan(scan_id), error=None)
    return render_template("shared_report.html", report=None, error=None)


@app.route("/api/users", methods=["GET", "POST"])
def api_users():
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    if request.method == "GET":
        return jsonify({"users": list_users()})
    p = request.get_json(silent=True) or {}
    if not p.get("username") or not p.get("password"):
        return jsonify({"error": "Username and password required."}), 400
    try:
        create_user(
            p["username"], p["password"],
            role=p.get("role", "client"),
            client_id=p.get("client_id", ""),
            plan=p.get("plan", "basic"),
            daily_quota=int(p.get("daily_quota", 3) or 0),
            allowed_domains=p.get("allowed_domains", ""),
            email=p.get("email", ""),
        )
        log_activity(u.get("username", "admin"), "create_user", f"Created {p['username']} (plan={p.get('plan','basic')})", request.remote_addr or "")
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 409
    return jsonify({"status": "created", "username": p["username"]})


@app.route("/api/auto-login", methods=["POST"])
def api_auto_login():
    p = request.get_json(silent=True) or {}
    try:
        login_url = validate_target_url(p.get("login_url", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    try:
        res = playwright_auto_login(login_url, p.get("username", ""), p.get("password", ""))
        return jsonify(res)
    except Exception as exc:
        return jsonify({"error": f"Auto-login failed: {exc}"}), 500



@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm_password") or ""
        if password != confirm:
            return render_template("signup.html", error="Passwords do not match.")
        try:
            user = create_user(username, password, role="client", client_id=username.lower(), plan="basic", daily_quota=3)
            log_activity(username, "signup", "New client account created (basic plan)", request.remote_addr or "")
        except ValueError as exc:
            return render_template("signup.html", error=str(exc))
        session.pop("impersonating", None)
        session["user"] = user
        return redirect(url_for("index"))
    return render_template("signup.html", error=None)

@app.route("/api/admin/switch-user", methods=["POST"])
def api_admin_switch_user():
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    p = request.get_json(silent=True) or {}
    target = get_user(p.get("username", ""))
    if not target:
        return jsonify({"error": "User not found."}), 404
    session["impersonating"] = {
        "username": target["username"],
        "role": target["role"],
        "client_id": target["client_id"],
    }
    log_activity(u.get("username", "admin"), "open_user_dashboard", f"Opened dashboard of {target['username']}", request.remote_addr or "")
    return jsonify({"status": "switched", "viewing": session["impersonating"]})


@app.route("/admin/exit-switch", methods=["GET", "POST"])
def admin_exit_switch():
    session.pop("impersonating", None)
    if request.method == "POST":
        return jsonify({"status": "restored"})
    return redirect(url_for("index"))



@app.before_request
def enforce_active_session():
    u = session.get("user")
    if u and request.endpoint not in ("login", "logout", "signup", "view_shared_report", "static"):
        fresh = get_user(u.get("username", ""))
        if not fresh or not fresh.get("is_active", 1):
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify({"error": "Session ended: Account suspended."}), 403
            return redirect(url_for("login"))


@app.after_request
def log_pdf_downloads(resp):
    if request.path.endswith("/pdf") and resp.status_code == 200:
        u = (session.get("user") or {}).get("username", "guest")
        log_activity(u, "pdf_download", request.path, request.remote_addr or "")
    return resp


@app.route("/api/users/<username>", methods=["PATCH"])
def api_update_user(username: str):
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    p = request.get_json(silent=True) or {}
    try:
        updated = update_user_controls(
            username,
            allowed_domains=p.get("allowed_domains"),
            is_active=p.get("is_active"),
            plan=p.get("plan"),
            daily_quota=p.get("daily_quota"),
            email=p.get("email"),
            new_password=p.get("new_password"),
        )
        action_note = ", ".join(k for k in p.keys() if k != "new_password") + (" + password_reset" if p.get("new_password") else "")
        log_activity(u.get("username", "admin"), "update_user", f"{username}: {action_note}", request.remote_addr or "")
        return jsonify({"user": updated})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/audit-logs", methods=["GET"])
def api_audit_logs():
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    return jsonify({"logs": list_activity_logs(60)})



@app.route("/api/addons/status", methods=["GET"])
def api_addons_status():
    return jsonify(get_addons_status())



@app.before_request
def addon_bruteforce_guard():
    if request.method == "POST" and request.endpoint in ("login", "view_shared_report"):
        locked, wait = check_bruteforce_locked(request.remote_addr or "local", request.endpoint)
        if locked:
            msg = f"Too many failed attempts. Please wait {wait} seconds before trying again."
            if request.endpoint == "login":
                return render_template("login.html", error=msg), 429
            return render_template("shared_report.html", report=None, error=msg), 429


@app.after_request
def addon_post_hooks(resp):
    ip = request.remote_addr or "local"
    if request.method == "POST" and request.endpoint in ("login", "view_shared_report"):
        if resp.status_code == 200:
            record_bruteforce_failure(ip, request.endpoint)
        elif resp.status_code in (301, 302):
            clear_bruteforce(ip, request.endpoint)
    # Self-learning False-Positive Memory hook on finding status updates
    if request.method == "PATCH" and request.endpoint == "update_finding_status" and resp.status_code == 200:
        try:
            payload = request.get_json(silent=True) or {}
            status = payload.get("status")
            scan_id = request.view_args.get("scan_id")
            idx = request.view_args.get("idx")
            rep = get_scan(int(scan_id))
            if rep and 0 <= int(idx) < len(rep.get("findings", [])):
                f = rep["findings"][int(idx)]
                if status == "False Positive":
                    record_false_positive(rep.get("client_id", "default"), rep.get("target", ""), f.get("module", ""), f.get("title", ""))
                else:
                    remove_false_positive(rep.get("client_id", "default"), rep.get("target", ""), f.get("module", ""), f.get("title", ""))
        except Exception:
            pass
    return resp


@app.route("/api/scan/cancel/<job_id>", methods=["POST"])
def api_cancel_job(job_id: str):
    with JOBS_LOCK:
        if job_id not in ACTIVE_JOBS:
            return jsonify({"error": "Job not found."}), 404
        ACTIVE_JOBS[job_id]["cancelled"] = True
        ACTIVE_JOBS[job_id]["status"] = "cancelled"
        ACTIVE_JOBS[job_id]["msg"] = "Cancellation requested..."
    return jsonify({"job_id": job_id, "status": "cancelled"})


@app.route("/badge/<scan_code>.svg", methods=["GET"])
def public_trust_badge(scan_code: str):
    rec = get_scan_by_code(scan_code)
    svg = generate_badge_svg(scan_code, rec["grade"], rec["score"], valid=True) if rec else generate_badge_svg(scan_code, valid=False)
    return Response(svg, mimetype="image/svg+xml", headers={"Cache-Control": "no-cache"})


@app.route("/verify/<scan_code>", methods=["GET"])
def public_verify_certificate(scan_code: str):
    rec = get_scan_by_code(scan_code)
    if not rec:
        return Response("<h2>Techhackworld VAPT Certificate Not Found</h2>", status=404, mimetype="text/html")
    html = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Verify {rec['scan_code']} — Techhackworld</title>
    <style>body{{margin:0;font-family:Inter,system-ui,sans-serif;background:#0b1120;color:#f8fafc;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:1rem;}}
    .card{{max-width:520px;width:100%;background:#1e293b;border:1px solid #334155;border-radius:16px;padding:2rem;}}
    .tag{{display:inline-block;background:rgba(16,185,129,0.18);color:#6ee7b7;padding:0.25rem 0.65rem;border-radius:999px;font-size:0.8rem;font-weight:700;}}</style></head>
    <body><div class="card">
      <div style="font-size:1.3rem;font-weight:800;color:#38bdf8;">TECHHACKWORLD SECURITY</div>
      <div style="margin:0.5rem 0 1.2rem;"><span class="tag">VERIFIED VAPT ATTESTATION</span></div>
      <p><strong>Certificate ID:</strong> {rec['scan_code']}</p>
      <p><strong>Target Application:</strong> {rec['target']}</p>
      <p><strong>Security Grade:</strong> {rec['grade']} ({rec['score']}/100)</p>
      <p><strong>Assessment Date:</strong> {str(rec['timestamp'])[:10]}</p>
      <p style="font-size:0.82rem;color:#94a3b8;margin-top:1.2rem;">Embeddable Badge URL: <code>/badge/{rec['scan_code']}.svg</code></p>
    </div></body></html>"""
    return Response(html, mimetype="text/html")


@app.route("/api/history/<int:scan_id>/bundle", methods=["GET"])
def api_download_audit_bundle(scan_id: int):
    report = get_scan(scan_id)
    if not report:
        return jsonify({"error": "Scan not found"}), 404
    pdf_bytes = generate_pdf_bytes(report, client_name=report.get("client_id", ""))
    nginx_cfg = generate_hardening_config(report, platform="nginx")
    apache_cfg = generate_hardening_config(report, platform="apache")
    bundle = build_audit_bundle_zip(report, pdf_bytes, nginx_cfg, apache_cfg)
    code_str = report.get("scan_code") or f"THW-{scan_id}"
    return Response(
        bundle,
        mimetype="application/zip",
        headers={"Content-Disposition": f"attachment; filename=Techhackworld-Audit-Pack-{code_str}.zip"},
    )


@app.route("/api/fp-memory", methods=["GET"])
def api_list_fp_memory():
    u = session.get("user") or {}
    cid = u.get("client_id") if u.get("role") == "client" else request.args.get("client_id", "")
    return jsonify({"rules": list_fp_rules(cid)})


@app.route("/api/apikeys", methods=["GET", "POST", "DELETE"])
def api_manage_keys():
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    if request.method == "GET":
        return jsonify({"keys": list_api_keys()})
    p = request.get_json(silent=True) or {}
    if request.method == "DELETE":
        revoke_api_key(p.get("key_prefix", ""))
        return jsonify({"revoked": p.get("key_prefix", "")})
    created = generate_api_key(p.get("label", "CI/CD Pipeline"), p.get("client_id", "default"), p.get("plan", "pro"))
    log_activity(u.get("username", "admin"), "create_api_key", f"{created['label']} ({created['client_id']})", request.remote_addr or "")
    return jsonify(created)


@app.route("/api/ci/scan", methods=["POST"])
def api_ci_trigger_scan():
    key_rec = verify_api_key(request.headers.get("X-API-Key", ""))
    if not key_rec:
        return jsonify({"error": "Valid X-API-Key header required."}), 401
    p = request.get_json(silent=True) or {}
    try:
        target_url = validate_target_url(p.get("url", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    ok_ci_dom, ci_dom_err = evaluate_domain_access({"username": f"ci:{key_rec['label']}", "role": "ci"}, target_url)
    if not ok_ci_dom:
        return jsonify({"error": ci_dom_err, "domain_blocked": True}), 403
    scan_mode = (p.get("scan_mode") or "intermediate").lower()
    if scan_mode not in SCAN_MODE_CONFIG:
        scan_mode = "intermediate"
    job_id = "JOB-" + uuid.uuid4().hex[:6].upper()
    with JOBS_LOCK:
        ACTIVE_JOBS[job_id] = {
            "job_id": job_id,
            "scan_code": "Pending...",
            "client_id": key_rec["client_id"],
            "url": target_url,
            "status": "running",
            "pct": 2,
            "msg": f"CI/CD Triggered ({SCAN_MODE_CONFIG[scan_mode]['label']})...",
            "scan_id": None,
            "started_at": datetime.now(timezone.utc).isoformat(),
        }
    t = threading.Thread(
        target=_run_background_scan,
        args=(job_id, target_url, key_rec["client_id"], scan_mode, None, extract_auth_headers(p), (p.get("webhook") or "").strip(), "", f"ci:{key_rec['label']}"),
        daemon=True,
    )
    t.start()
    return jsonify({"job_id": job_id, "client_id": key_rec["client_id"], "scan_mode": scan_mode})


@app.route("/api/admin/backup", methods=["GET"])
def api_admin_backup():
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    data = create_db_backup_zip()
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    log_activity(u.get("username", "admin"), "db_backup", f"Downloaded backup ({len(data)} bytes)", request.remote_addr or "")
    return Response(data, mimetype="application/zip", headers={"Content-Disposition": f"attachment; filename=techhackworld-backup-{ts}.zip"})



@app.route("/api/consents", methods=["GET"])
def api_list_consents():
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    return jsonify({"version": CONSENT_VERSION, "clauses": CONSENT_CLAUSES, "consents": list_consents(100)})


@app.route("/api/consents/csv", methods=["GET"])
def api_export_consents_csv():
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    csv_data = export_consents_csv()
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    log_activity(u.get("username", "admin"), "export_consents_csv", "Downloaded signed consent ledger", request.remote_addr or "")
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=techhackworld-consent-ledger-{ts}.csv"},
    )



# --- Purely Additive PDF Enrichment Hook (Policy Scorecard + Coverage Box + Consent Proof) ---
from addons.pdf_enrichment import enrich_pdf_bytes as _thw_enrich_pdf_bytes
if "generate_pdf_bytes" in globals() and not getattr(generate_pdf_bytes, "_thw_enriched", False):
    _orig_generate_pdf_bytes = generate_pdf_bytes
    def generate_pdf_bytes(report, *args, **kwargs):
        raw_pdf = _orig_generate_pdf_bytes(report, *args, **kwargs)
        return _thw_enrich_pdf_bytes(raw_pdf, report)
    generate_pdf_bytes._thw_enriched = True



@app.route("/api/history/<int:scan_id>/patches", methods=["GET"])
def api_modern_patches(scan_id: int):
    u = session.get("user") or {}
    if not u:
        return jsonify({"error": "Login required."}), 401
    report = get_scan(scan_id)
    if not report:
        return jsonify({"error": "Scan not found."}), 404
    if u.get("role") == "client" and report.get("client_id") != u.get("client_id"):
        return jsonify({"error": "Access denied."}), 403
    patches = generate_modern_patches(report)
    fmt = (request.args.get("format") or "").lower()
    if fmt == "vercel":
        return Response(patches["vercel.json"], mimetype="application/json", headers={"Content-Disposition": "attachment; filename=vercel.json"})
    if fmt == "netlify":
        return Response(patches["netlify_headers"], mimetype="text/plain", headers={"Content-Disposition": "attachment; filename=_headers"})
    if fmt == "cloudflare":
        return Response(patches["cloudflare_worker.js"], mimetype="application/javascript", headers={"Content-Disposition": "attachment; filename=cloudflare-security-worker.js"})
    return jsonify(patches)


@app.route("/api/retest/<int:scan_id>/<int:finding_idx>", methods=["POST"])
def api_targeted_retest(scan_id: int, finding_idx: int):
    u = session.get("user") or {}
    if not u:
        return jsonify({"error": "Login required."}), 401
    report = get_scan(scan_id)
    if not report:
        return jsonify({"error": "Scan not found."}), 404
    if u.get("role") == "client" and report.get("client_id") != u.get("client_id"):
        return jsonify({"error": "Access denied."}), 403
    try:
        res = retest_single_finding(scan_id, finding_idx, report)
        log_activity(u.get("username", "user"), "targeted_retest", f"Scan #{scan_id} finding #{finding_idx} -> {res['retest_status']}", request.remote_addr or "")
        return jsonify(res)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/analytics/<client_id>", methods=["GET"])
def api_mttr_analytics(client_id: str):
    u = session.get("user") or {}
    if not u:
        return jsonify({"error": "Login required."}), 401
    if u.get("role") == "client" and u.get("client_id") != client_id:
        return jsonify({"error": "Access denied."}), 403
    return jsonify(compute_mttr_analytics(client_id))


@app.route("/analytics/<client_id>", methods=["GET"])
def view_mttr_analytics(client_id: str):
    u = session.get("user") or {}
    if not u:
        return redirect(url_for("login"))
    if u.get("role") == "client" and u.get("client_id") != client_id:
        return Response("<h3>Forbidden</h3>", status=403, mimetype="text/html")
    d = compute_mttr_analytics(client_id)
    rows = "".join(
        f"<tr><td><strong>{t['scan_code']}</strong></td><td>{t['date']}</td><td>{t['target']}</td>"
        f"<td><strong>{t['grade']} ({t['score']}/100)</strong></td></tr>"
        for t in reversed(d["trend"])
    ) or "<tr><td colspan='4' style='color:#94a3b8;'>No scan history yet.</td></tr>"
    delta_sign = "+" if d["score_improvement"] > 0 else ""
    html = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Security Trend & MTTR — {d['client_id']}</title>
    <style>
      body{{margin:0;font-family:Inter,system-ui,sans-serif;background:#0b1120;color:#f8fafc;padding:2rem;}}
      .wrap{{max-width:980px;margin:0 auto;}}
      .kpis{{display:grid;grid-template-columns:repeat(4,1fr);gap:1rem;margin:1.25rem 0;}}
      .kpi{{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:1rem;}}
      .kpi .v{{font-size:1.55rem;font-weight:800;color:#38bdf8;margin-top:0.25rem;}}
      table{{width:100%;border-collapse:collapse;background:#1e293b;border-radius:12px;overflow:hidden;}}
      th,td{{padding:0.75rem 0.9rem;text-align:left;border-bottom:1px solid #334155;font-size:0.88rem;}}
      th{{background:#0f172a;color:#94a3b8;font-size:0.78rem;text-transform:uppercase;}}
      .btn{{padding:0.55rem 1rem;border:none;border-radius:8px;background:#38bdf8;color:#0b1120;font-weight:700;cursor:pointer;}}
      @media print{{.btn{{display:none;}} body{{background:#fff;color:#0f172a;}} .kpi,table{{border:1px solid #cbd5e1;background:#fff;}}}}
    </style></head><body><div class="wrap">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <div>
          <div style="font-size:1.4rem;font-weight:800;color:#38bdf8;">TECHHACKWORLD — Quarterly Trend & MTTR Analytics</div>
          <div style="color:#94a3b8;font-size:0.86rem;">Workspace: <strong>{d['client_id']}</strong> • Scans Analyzed: <strong>{d['total_scans']}</strong></div>
        </div>
        <button class="btn" onclick="window.print()">Print / Save Executive PDF</button>
      </div>
      <div class="kpis">
        <div class="kpi"><div style="color:#94a3b8;font-size:0.76rem;">LATEST SCORE</div><div class="v">{d['latest_score']}/100</div></div>
        <div class="kpi"><div style="color:#94a3b8;font-size:0.76rem;">SCORE TREND</div><div class="v" style="color:#10b981;">{delta_sign}{d['score_improvement']} pts</div></div>
        <div class="kpi"><div style="color:#94a3b8;font-size:0.76rem;">SLA FIXED / OPEN</div><div class="v">{d['sla_fixed']} / {d['sla_open']}</div></div>
        <div class="kpi"><div style="color:#94a3b8;font-size:0.76rem;">AVG MTTR</div><div class="v" style="color:#fbbf24;">{d['mttr_days']} days</div></div>
      </div>
      <table>
        <thead><tr><th>Scan ID</th><th>Date</th><th>Target</th><th>Grade / Score</th></tr></thead>
        <tbody>{rows}</tbody>
      </table>
    </div></body></html>"""
    return Response(html, mimetype="text/html")


@app.route("/api/integrations/slack-teams-test", methods=["POST"])
def api_test_slack_teams():
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    res = send_slack_teams_alert({"scan_code": "TEST-0001", "client_id": "admin", "target": "https://techhackworld.com", "grade": "A", "score": 97, "summary": {}})
    if not res:
        return jsonify({"error": "Set SLACK_WEBHOOK_URL or TEAMS_WEBHOOK_URL env var first."}), 400
    return jsonify({"sent": res})



@app.route("/api/admin/domain-guard", methods=["GET"])
def api_get_domain_guard():
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    return jsonify({
        "strict_new_user_lock": get_strict_new_user_lock(),
        "blocked_rules": list_blocked_rules(),
        "overrides": list_overrides(),
        "users": list_users(),
    })


@app.route("/api/admin/domain-guard/settings", methods=["PATCH"])
def api_update_domain_guard_settings():
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    p = request.get_json(silent=True) or {}
    enabled = bool(p.get("strict_new_user_lock"))
    set_strict_new_user_lock(enabled)
    log_activity(u.get("username", "admin"), "domain_guard_setting", f"strict_new_user_lock={enabled}", request.remote_addr or "")
    return jsonify({"strict_new_user_lock": enabled})


@app.route("/api/admin/domain-guard/rules", methods=["POST"])
def api_add_blocked_domain():
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    p = request.get_json(silent=True) or {}
    try:
        rule = add_blocked_rule(p.get("pattern", ""), p.get("category", "Custom"), p.get("reason", ""), actor=u.get("username", "admin"))
        log_activity(u.get("username", "admin"), "block_domain", f"{rule['pattern']} ({rule['category']})", request.remote_addr or "")
        return jsonify({"rule": rule}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/admin/domain-guard/rules/<int:rule_id>", methods=["PATCH"])
def api_toggle_blocked_domain(rule_id: int):
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    p = request.get_json(silent=True) or {}
    try:
        is_blk = bool(p.get("is_blocked"))
        rule = toggle_blocked_rule(rule_id, is_blk, actor=u.get("username", "admin"))
        act = "reblock_domain" if is_blk else "unblock_domain"
        log_activity(u.get("username", "admin"), act, f"{rule['pattern']} -> {'BLOCKED' if is_blk else 'UNBLOCKED'}", request.remote_addr or "")
        return jsonify({"rule": rule})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/admin/domain-guard/overrides", methods=["POST"])
def api_add_domain_override():
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    p = request.get_json(silent=True) or {}
    try:
        ov = add_override(p.get("username", "*"), p.get("domain", ""), p.get("reason", ""), granted_by=u.get("username", "admin"))
        log_activity(u.get("username", "admin"), "grant_domain_override", f"{ov['username']} -> {ov['domain']}", request.remote_addr or "")
        return jsonify({"override": ov}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/admin/domain-guard/overrides/<int:override_id>", methods=["DELETE"])
def api_revoke_domain_override(override_id: int):
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    revoke_override(override_id)
    log_activity(u.get("username", "admin"), "revoke_domain_override", f"Override #{override_id} revoked", request.remote_addr or "")
    return jsonify({"revoked": override_id})



@app.route("/api/domain-requests", methods=["GET", "POST"])
def api_domain_requests():
    u = session.get("user") or {}
    if not u:
        return jsonify({"error": "Login required."}), 401
    if request.method == "GET":
        uname = None if u.get("role") == "admin" else u.get("username")
        return jsonify({"requests": list_domain_requests(uname)})
    p = request.get_json(silent=True) or {}
    try:
        rec = submit_domain_request(
            username=u.get("username", "client"),
            client_id=u.get("client_id", u.get("username", "client")),
            domain=p.get("domain", ""),
            company=p.get("company", ""),
            notes=p.get("notes", ""),
        )
        log_activity(u.get("username", "client"), "domain_request_submit", rec["domain"], request.remote_addr or "")
        return jsonify({"request": rec}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/admin/domain-requests/<int:req_id>", methods=["PATCH"])
def api_review_domain_request(req_id: int):
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    p = request.get_json(silent=True) or {}
    try:
        updated = review_domain_request(req_id, p.get("decision", ""), u.get("username", "admin"))
        log_activity(u.get("username", "admin"), "domain_request_review", f"#{req_id} {updated['domain']} -> {updated['status']}", request.remote_addr or "")
        return jsonify({"request": updated})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/admin/schedules", methods=["GET", "POST"])
def api_admin_schedules():
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    if request.method == "GET":
        return jsonify({"schedules": list_scheduled_monitors()})
    p = request.get_json(silent=True) or {}
    try:
        target = p.get("target_url", "")
        ok_dom, dom_err = evaluate_domain_access({"username": "scheduler", "role": "ci"}, target if "://" in target else "https://" + target)
        if not ok_dom:
            return jsonify({"error": dom_err}), 403
        rec = add_scheduled_monitor(p.get("client_id", "default"), target, p.get("interval_hours", 168), actor=u.get("username", "admin"))
        log_activity(u.get("username", "admin"), "add_drift_schedule", rec["target_url"], request.remote_addr or "")
        return jsonify({"schedule": rec}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/admin/schedules/<int:sched_id>", methods=["DELETE"])
def api_delete_admin_drift_schedule(sched_id: int):
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    delete_scheduled_monitor(sched_id)
    return jsonify({"deleted": sched_id})


@app.route("/api/admin/schedules/<int:sched_id>/run", methods=["POST"])
def api_run_schedule_now(sched_id: int):
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    try:
        res = run_scheduled_monitor_now(sched_id)
        return jsonify(res)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/admin/whitelabel", methods=["GET", "POST"])
def api_admin_whitelabel():
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    if request.method == "GET":
        return jsonify({"profiles": list_agency_profiles()})
    p = request.get_json(silent=True) or {}
    try:
        prof = save_agency_profile(
            p.get("client_id", ""),
            p.get("agency_name", ""),
            p.get("support_email", ""),
            p.get("website_url", ""),
            p.get("footer_note", ""),
        )
        log_activity(u.get("username", "admin"), "save_whitelabel_profile", f"{prof['client_id']} -> {prof['agency_name']}", request.remote_addr or "")
        return jsonify({"profile": prof})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/admin/leads/csv", methods=["GET"])
def api_export_public_leads():
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    return Response(
        export_public_leads_csv(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=techhackworld-free-leads-{ts}.csv"},
    )


@app.route("/api/public/free-check", methods=["POST"])
def api_public_free_check():
    ip = request.remote_addr or "unknown"
    allowed, wait_sec = check_public_rate_limit(ip)
    if not allowed:
        return jsonify({"error": f"Rate limit exceeded. Try again in {wait_sec}s."}), 429

    p = request.get_json(silent=True) or {}
    raw_url = (p.get("url") or "").strip()
    if not raw_url:
        return jsonify({"error": "Enter your website URL."}), 400
    full_url = raw_url if "://" in raw_url else ("https://" + raw_url)

    # Strictly enforce Global Govt/Banking/Major Blocklist & SSRF Protection on public endpoint
    ok_dom, dom_err = evaluate_domain_access({"username": "public_lead", "role": "ci"}, full_url)
    if not ok_dom:
        return jsonify({"error": dom_err}), 403

    try:
        snap = run_passive_posture_snapshot(full_url)
        if p.get("email"):
            record_public_lead(p.get("email", ""), p.get("company", ""), snap["target_url"], snap["score"], snap["grade"], ip)
        return jsonify(snap)
    except Exception as exc:
        return jsonify({"error": f"Unable to inspect target passively: {exc}"}), 400


@app.route("/free-check", methods=["GET"])
def view_public_free_check():
    html = """<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Free Website Security & DPDP Quick Check — Techhackworld</title>
    <style>
      body{margin:0;font-family:Inter,system-ui,sans-serif;background:#0b1120;color:#f8fafc;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1.5rem;}
      .card{width:100%;max-width:640px;background:#1e293b;border:1px solid #334155;border-radius:16px;padding:1.75rem;box-shadow:0 24px 60px rgba(0,0,0,0.5);}
      h1{margin:0 0 0.35rem;font-size:1.35rem;color:#38bdf8;}
      .sub{color:#94a3b8;font-size:0.86rem;margin-bottom:1.1rem;}
      input{width:100%;box-sizing:border-box;padding:0.75rem 0.9rem;border-radius:10px;border:1px solid #334155;background:#0b1120;color:#f8fafc;font-size:0.9rem;margin-bottom:0.65rem;}
      .row{display:flex;gap:0.6rem;}
      button{width:100%;padding:0.8rem;border:none;border-radius:10px;background:#10b981;color:#052e16;font-weight:800;font-size:0.95rem;cursor:pointer;}
      button:disabled{opacity:0.5;cursor:not-allowed;}
      .res{margin-top:1.1rem;background:#0b1120;border:1px solid #334155;border-radius:12px;padding:1rem;display:none;}
      .err{color:#f87171;font-size:0.85rem;margin-top:0.6rem;display:none;}
      .tag{display:inline-block;padding:0.2rem 0.55rem;border-radius:999px;font-size:0.75rem;font-weight:700;margin:0.15rem;}
    </style></head><body><div class="card">
      <h1>TECHHACKWORLD — Free Security &amp; DPDP Quick Check</h1>
      <div class="sub">100% passive check: HTTPS/TLS expiry, 6 core browser headers, RFC 9116 security.txt &amp; DPDP Privacy Notice readiness.</div>
      <input id="fcUrl" type="text" placeholder="Enter your website (e.g. https://yourcompany.com)" />
      <div class="row">
        <input id="fcEmail" type="email" placeholder="Work Email (for Full VAPT Report invite)" />
        <input id="fcCompany" type="text" placeholder="Company Name (optional)" />
      </div>
      <button id="fcBtn" onclick="runFreeCheck()">Run Free Passive Audit</button>
      <div id="fcErr" class="err"></div>
      <div id="fcRes" class="res"></div>
      <div style="margin-top:0.9rem;font-size:0.75rem;color:#94a3b8;text-align:center;">
        Need Full 100% Deep VAPT + DPDP Rules 2025 Certificate? <a href="/login" style="color:#38bdf8;">Login to Techhackworld VAPT Portal</a>
      </div>
    </div>
    <script>
      async function runFreeCheck() {
        const btn = document.getElementById("fcBtn");
        const err = document.getElementById("fcErr");
        const box = document.getElementById("fcRes");
        err.style.display = "none"; box.style.display = "none";
        btn.disabled = true; btn.textContent = "Checking passively...";
        try {
          const r = await fetch("/api/public/free-check", {
            method: "POST", headers: {"Content-Type":"application/json"},
            body: JSON.stringify({
              url: document.getElementById("fcUrl").value.trim(),
              email: document.getElementById("fcEmail").value.trim(),
              company: document.getElementById("fcCompany").value.trim()
            })
          });
          const d = await r.json();
          if (!r.ok) { err.textContent = d.error || "Check failed."; err.style.display = "block"; return; }
          const miss = (d.missing_headers || []).map(h => `<span class="tag" style="background:#7f1d1d;color:#fecaca;">Missing: ${h}</span>`).join("") || `<span class="tag" style="background:#064e3b;color:#a7f3d0;">All 6 Core Headers Present</span>`;
          box.innerHTML = `
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.6rem;">
              <strong>${d.target_url}</strong>
              <span style="font-size:1.25rem;font-weight:800;color:#38bdf8;">Grade ${d.grade} (${d.score}/100)</span>
            </div>
            <div style="font-size:0.84rem;color:#cbd5e1;margin-bottom:0.5rem;">
              SSL Days Left: <strong>${d.ssl_days_left ?? "N/A"}</strong> &nbsp;|&nbsp;
              Privacy Policy Link: <strong>${d.has_privacy_link ? "Found" : "Missing"}</strong> &nbsp;|&nbsp;
              security.txt: <strong>${d.has_security_txt ? "Valid" : "Missing"}</strong>
            </div>
            <div>${miss}</div>`;
          box.style.display = "block";
        } finally {
          btn.disabled = false; btn.textContent = "Run Free Passive Audit";
        }
      }
    </script></body></html>"""
    return Response(html, mimetype="text/html")



@app.route("/api/tools/jwt-audit", methods=["POST"])
def api_defensive_jwt_audit():
    u = session.get("user") or {}
    if not u:
        return jsonify({"error": "Login required."}), 401
    p = request.get_json(silent=True) or {}
    token = (p.get("token") or "").strip()
    if not token:
        return jsonify({"error": "Provide a JWT string in 'token'."}), 400
    try:
        res = analyze_jwt_hygiene(token, source_label="Manual Audit")
        return jsonify(res)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400



@app.route("/api/queue/status", methods=["GET"])
def api_scan_queue_status():
    return jsonify({"queue": get_queue_stats(), "recent_jobs": list_persisted_jobs(20)})


@app.route("/api/auth/forgot-password", methods=["POST"])
def api_forgot_password():
    p = request.get_json(silent=True) or {}
    uname = (p.get("username") or "").strip()
    if not uname:
        return jsonify({"error": "Enter your username."}), 400
    tok = create_password_reset_token(uname)
    resp = {"message": "If the account exists, a password reset token has been generated."}
    if os.environ.get("THW_DEV_RESET_TOKEN", "1") == "1" and tok:
        resp["dev_reset_token"] = tok
    return jsonify(resp)


@app.route("/api/auth/reset-password", methods=["POST"])
def api_reset_password():
    p = request.get_json(silent=True) or {}
    tok = (p.get("token") or "").strip()
    new_pw = p.get("new_password") or ""
    if not tok or not new_pw:
        return jsonify({"error": "Provide 'token' and 'new_password'."}), 400
    try:
        ok = consume_password_reset_token(tok, new_pw)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if not ok:
        return jsonify({"error": "Invalid or expired reset token."}), 400
    return jsonify({"status": "password_updated"})


@app.route("/api/auth/2fa/enroll", methods=["POST"])
def api_2fa_enroll():
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    return jsonify(enroll_totp_2fa(u.get("username", "admin")))


@app.route("/api/auth/2fa/verify", methods=["POST"])
def api_2fa_verify():
    u = session.get("user") or {}
    if not u:
        return jsonify({"error": "Login required."}), 401
    p = request.get_json(silent=True) or {}
    ok = verify_totp_code(u.get("username", ""), p.get("code", ""), activate_if_pending=bool(p.get("activate")))
    if not ok:
        return jsonify({"error": "Invalid 2FA authenticator code."}), 400
    session["2fa_verified"] = True
    return jsonify({"verified": True, "enabled": is_2fa_enabled(u.get("username", ""))})


@app.route("/api/billing/webhook", methods=["POST"])
def api_billing_webhook():
    p = request.get_json(silent=True) or {}
    uname = (p.get("username") or "").strip()
    tier = (p.get("plan_tier") or "").strip()
    if not uname or not tier:
        return jsonify({"error": "Provide 'username' and 'plan_tier'."}), 400
    sig = request.headers.get("X-Razorpay-Signature", "")
    try:
        res = verify_and_apply_plan_upgrade(
            username=uname,
            plan_tier=tier,
            order_id=p.get("order_id", ""),
            amount_inr=p.get("amount_inr", 0),
            raw_body=request.get_data() or b"",
            signature=sig,
        )
        log_activity("billing_webhook", "plan_upgrade", f"{uname} -> {tier} ({res['order_id']})", request.remote_addr or "")
        return jsonify(res)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/auth-session/check", methods=["POST"])
def api_auth_session_check():
    u = session.get("user") or {}
    if not u:
        return jsonify({"error": "Login required."}), 401
    p = request.get_json(silent=True) or {}
    url = (p.get("url") or "").strip()
    if not url:
        return jsonify({"error": "Provide 'url'."}), 400
    full = url if "://" in url else ("https://" + url)
    ok_d, err_d = evaluate_domain_access(u, full)
    if not ok_d:
        return jsonify({"error": err_d}), 403
    try:
        return jsonify(probe_auth_session(full, headers=p.get("headers"), cookies=p.get("cookies", "")))
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/admin/users/search", methods=["GET"])
def api_admin_users_search():
    import sqlite3 as _sqlite3
    u = session.get("user") or {}
    if u.get("role") != "admin":
        return jsonify({"error": "Admin access required."}), 403
    q = (request.args.get("q") or "").strip().lower()
    rows = []
    try:
        if "get_db" in globals() and callable(globals()["get_db"]):
            ctx = globals()["get_db"]()
            if hasattr(ctx, "__enter__") and hasattr(ctx, "__exit__"):
                with ctx as c:
                    rows = c.execute("SELECT username, role, client_id, plan, is_active FROM users ORDER BY username ASC").fetchall()
            else:
                try:
                    ctx.row_factory = _sqlite3.Row
                except Exception:
                    pass
                try:
                    rows = ctx.execute("SELECT username, role, client_id, plan, is_active FROM users ORDER BY username ASC").fetchall()
                finally:
                    if hasattr(ctx, "close"):
                        ctx.close()
        else:
            with _sqlite3.connect("scans.db") as c:
                c.row_factory = _sqlite3.Row
                rows = c.execute("SELECT username, role, client_id, plan, is_active FROM users ORDER BY username ASC").fetchall()

        matches = []
        for r in rows:
            if isinstance(r, dict):
                uname = (r.get("username") or "").strip()
                role = (r.get("role") or "client").strip()
                cid = (r.get("client_id") or "").strip()
                plan = r.get("plan") or "basic"
                active = bool(r.get("is_active", 1))
            else:
                try:
                    uname = (r["username"] or "").strip()
                    role = (r["role"] or "client").strip()
                    cid = (r["client_id"] or "").strip()
                    plan = r["plan"] or "basic"
                    active = bool(r["is_active"])
                except Exception:
                    uname = str(r[0] or "").strip()
                    role = str(r[1] or "client").strip()
                    cid = str(r[2] or "").strip()
                    plan = str(r[3] or "basic")
                    active = bool(r[4]) if len(r) > 4 else True

            if not uname:
                continue
            if not q or q in uname.lower() or q in cid.lower() or q in role.lower():
                matches.append({
                    "username": uname,
                    "user_id": cid or uname,
                    "client_id": cid or uname,
                    "role": role,
                    "plan": plan,
                    "is_active": active,
                })
        return jsonify({"users": matches[:30]})
    except Exception as exc:
        return jsonify({"error": f"User search error: {exc}", "users": []}), 500



# --- THW Automated Extensions Blueprint ---
try:
    from extensions.thw_automation_bridge import thw_auto_bp, run_thw_extensions_automation
    app.register_blueprint(thw_auto_bp)
except Exception as _thw_err:
    print(f'[THW-EXT] Blueprint load warning: {_thw_err}', flush=True)


@app.route("/api/settings/gemini", methods=["GET", "POST"])
def api_settings_gemini():
    import os
    from pathlib import Path as _Path

    env_file = _Path(".env")
    if request.method == "GET":
        key = (os.getenv("GEMINI_API_KEY") or "").strip()
        configured = bool(key and key != "YOUR_GEMINI_API_KEY_HERE")
        masked = (key[:6] + "..." + key[-4:]) if configured and len(key) > 12 else ("Set" if configured else "")
        return jsonify({
            "configured": configured,
            "masked_key": masked,
            "model": (os.getenv("GEMINI_MODEL") or "gemini-3.5-flash-lite").strip()
        })

    data = request.get_json(silent=True) or {}
    new_key = (data.get("api_key") or "").strip()
    new_model = (data.get("model") or os.getenv("GEMINI_MODEL") or "gemini-3.5-flash-lite").strip()

    if not new_key:
        return jsonify({"error": "Please enter a valid Gemini API key."}), 400

    # Activate immediately in live process
    os.environ["GEMINI_API_KEY"] = new_key
    os.environ["GEMINI_MODEL"] = new_model

    # Persist to .env file safely
    lines = []
    if env_file.exists():
        for ln in env_file.read_text(encoding="utf-8").splitlines():
            if not ln.startswith("GEMINI_API_KEY=") and not ln.startswith("GEMINI_MODEL="):
                lines.append(ln)
    lines.append(f"GEMINI_API_KEY={new_key}")
    lines.append(f"GEMINI_MODEL={new_model}")
    env_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    masked = (new_key[:6] + "..." + new_key[-4:]) if len(new_key) > 12 else "Set"
    return jsonify({"ok": True, "configured": True, "masked_key": masked, "model": new_model})



@app.route("/api/ai/repeater-analyze", methods=["POST"])
def api_ai_repeater_analyze():
    from auditor.ai_analyzer import ai_analyze_http_response
    d = request.get_json(silent=True) or {}
    return jsonify(ai_analyze_http_response(
        url=str(d.get("url") or ""),
        status=int(d.get("status") or 0),
        headers_text=str(d.get("headers") or ""),
        body_text=str(d.get("body") or ""),
    ))


@app.route("/api/ai/triage", methods=["POST"])
def api_ai_triage():
    from auditor.ai_analyzer import ai_triage_findings
    d = request.get_json(silent=True) or {}
    return jsonify(ai_triage_findings(d.get("findings") or []))


@app.route("/api/ai/smart-patch", methods=["POST"])
def api_ai_smart_patch():
    from auditor.ai_analyzer import ai_generate_patch
    d = request.get_json(silent=True) or {}
    return jsonify(ai_generate_patch(
        title=str(d.get("title") or ""),
        url=str(d.get("url") or ""),
        evidence=str(d.get("evidence") or ""),
        stack=str(d.get("stack") or "Nginx / Linux"),
    ))


@app.route("/api/ai/pdf-summary", methods=["POST"])
def api_ai_pdf_summary():
    from auditor.ai_analyzer import ai_pdf_executive_summary
    d = request.get_json(silent=True) or {}
    return jsonify(ai_pdf_executive_summary(d.get("report") or d))




# [THW-PER-USER-AI-STORE]
def _thw_ai_store_path():
    from pathlib import Path as _P
    return _P("user_ai_keys.json")

def _thw_get_active_user_key() -> str:
    """Identifies the active workspace (e.g. client-01) or logged-in user for strict AI key isolation."""
    try:
        ws_hdr = (request.headers.get("X-THW-Workspace") or request.args.get("workspace") or "").strip()
        if ws_hdr:
            return f"ws:{ws_hdr.lower()}"
    except Exception:
        pass
    try:
        from flask import session as _sess
        # Check impersonated / viewed workspace first (Admin View Mode -> client-01)
        for wk in ("view_workspace", "impersonate_workspace", "active_workspace", "workspace", "view_user", "impersonate_user", "client_workspace"):
            wval = _sess.get(wk)
            if wval is not None and str(wval).strip():
                return f"ws:{str(wval).strip().lower()}"
        # Then check logged-in user
        for k in ("user_id", "uid", "username", "email", "client_id", "active_user", "user"):
            val = _sess.get(k)
            if isinstance(val, dict):
                sub = val.get("id") or val.get("user_id") or val.get("username") or val.get("email")
                if sub:
                    return f"user:{str(sub).strip().lower()}"
            elif val is not None and str(val).strip():
                return f"user:{str(val).strip().lower()}"
    except Exception:
        pass
    try:
        for ck in ("thw_workspace", "thw_user", "user_id", "username"):
            cv = request.cookies.get(ck)
            if cv and str(cv).strip():
                return f"user:{str(cv).strip().lower()}"
    except Exception:
        pass
    return "guest"


# [THW-KEY-ENCRYPTION-P7]
def _thw_get_cipher_key() -> bytes:
    import os, secrets
    from pathlib import Path as _P
    kp = _P(".thw_secret.key")
    if not kp.exists():
        raw = secrets.token_bytes(32)
        kp.write_bytes(raw)
        try:
            os.chmod(kp, 0o600)
        except Exception:
            pass
        return raw
    return kp.read_bytes()

def _thw_encrypt_secret(plain: str) -> str:
    import base64, hashlib, secrets
    s = str(plain or "")
    if not s or s.startswith("enc:v1:"):
        return s
    key = _thw_get_cipher_key()
    nonce = secrets.token_bytes(16)
    data = s.encode("utf-8")
    stream = bytearray()
    ctr = 0
    while len(stream) < len(data):
        stream.extend(hashlib.sha256(key + nonce + ctr.to_bytes(4, "big")).digest())
        ctr += 1
    ct = bytes(a ^ b for a, b in zip(data, stream[:len(data)]))
    return "enc:v1:" + base64.urlsafe_b64encode(nonce + ct).decode("ascii")

def _thw_decrypt_secret(val: str) -> str:
    import base64, hashlib
    s = str(val or "")
    if not s.startswith("enc:v1:"):
        return s
    try:
        raw = base64.urlsafe_b64decode(s[7:].encode("ascii"))
        nonce, ct = raw[:16], raw[16:]
        key = _thw_get_cipher_key()
        stream = bytearray()
        ctr = 0
        while len(stream) < len(ct):
            stream.extend(hashlib.sha256(key + nonce + ctr.to_bytes(4, "big")).digest())
            ctr += 1
        return bytes(a ^ b for a, b in zip(ct, stream[:len(ct)])).decode("utf-8")
    except Exception:
        return ""

def _thw_load_all_user_ai_keys() -> dict:
    import json
    fp = _thw_ai_store_path()
    if not fp.exists():
        return {}
    try:
        data = json.loads(fp.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {}
        out = {}
        needs_migrate = False
        for k, v in data.items():
            if isinstance(v, dict):
                nv = dict(v)
                raw_k = str(nv.get("api_key") or "")
                if raw_k and not raw_k.startswith("enc:v1:"):
                    needs_migrate = True
                nv["api_key"] = _thw_decrypt_secret(raw_k)
                out[k] = nv
        if needs_migrate:
            _thw_save_all_user_ai_keys(out)
        return out
    except Exception:
        return {}

def _thw_save_all_user_ai_keys(data: dict):
    import json, os
    fp = _thw_ai_store_path()
    enc_data = {}
    for k, v in (data or {}).items():
        if isinstance(v, dict):
            nv = dict(v)
            if nv.get("api_key"):
                nv["api_key"] = _thw_encrypt_secret(nv["api_key"])
            enc_data[k] = nv
    fp.write_text(json.dumps(enc_data, indent=2), encoding="utf-8")
    try:
        os.chmod(fp, 0o600)
    except Exception:
        pass

_THW_LAST_SCAN_USER_KEY = {}
_THW_SCAN_INCLUDE_AGENT = {}

@app.before_request
def _thw_bind_user_ai_key():
    # [THW-BG-AI-CACHE]
    from auditor.ai_analyzer import set_request_ai_config
    ukey = _thw_get_active_user_key()
    all_keys = _thw_load_all_user_ai_keys()
    cfg = all_keys.get(ukey)
    set_request_ai_config(cfg)
    # [THW-FIXALL-P6]
    if request.method == 'POST' and '/api/scan' in (request.path or ''):
        _THW_LAST_SCAN_USER_KEY['latest'] = cfg
        _body = request.get_json(silent=True) or {}
        _turl = str(_body.get('url') or _body.get('target') or '').strip().rstrip('/').lower()
        if _turl:
            _THW_LAST_SCAN_USER_KEY[_turl] = cfg
            _THW_SCAN_INCLUDE_AGENT[_turl] = bool(_body.get('include_ai_agent', True))
        _THW_SCAN_INCLUDE_AGENT['latest'] = bool(_body.get('include_ai_agent', True))

@app.route("/api/settings/ai", methods=["GET", "POST", "DELETE"])
def api_settings_ai():
    from auditor.ai_analyzer import set_request_ai_config
    ukey = _thw_get_active_user_key()
    all_keys = _thw_load_all_user_ai_keys()

    if request.method == "GET":
        cfg = all_keys.get(ukey) or {}
        key = str(cfg.get("api_key") or "").strip()
        configured = bool(key)
        masked = (key[:6] + "..." + key[-4:]) if configured and len(key) > 12 else ("Set" if configured else "")
        return jsonify({
            "user": ukey,
            "configured": configured,
            "provider": str(cfg.get("provider") or "gemini"),
            "masked_key": masked,
            "model": str(cfg.get("model") or "gemini-3.5-flash-lite"),
            "base_url": str(cfg.get("base_url") or ""),
        })

    if request.method == "DELETE":
        if ukey in all_keys:
            all_keys.pop(ukey, None)
            _thw_save_all_user_ai_keys(all_keys)
        set_request_ai_config(None)
        return jsonify({"ok": True, "user": ukey, "configured": False, "message": "API key removed for this user."})

    data = request.get_json(silent=True) or {}
    provider = str(data.get("provider") or "gemini").strip().lower()
    api_key = str(data.get("api_key") or "").strip()
    model = str(data.get("model") or "gemini-3.5-flash-lite").strip()
    base_url = str(data.get("base_url") or "").strip()

    if not api_key:
        return jsonify({"error": "Please enter a valid API key."}), 400

    cfg = {"provider": provider, "api_key": api_key, "model": model, "base_url": base_url}
    all_keys[ukey] = cfg
    _thw_save_all_user_ai_keys(all_keys)
    set_request_ai_config(cfg)

    masked = (api_key[:6] + "..." + api_key[-4:]) if len(api_key) > 12 else "Set"
    return jsonify({"ok": True, "user": ukey, "configured": True, "provider": provider, "masked_key": masked, "model": model})



# [THW-AI-PIPELINE-AUTOMATION]
def _thw_run_ai_pipeline_automation(target_url: str, findings: list, report_meta: dict, user_ai_cfg: dict):
    """Runs automated AI Triage, Attack Chains, Executive Summary, and High/Critical Patching for a scan."""
    if not isinstance(user_ai_cfg, dict) or not str(user_ai_cfg.get("api_key") or "").strip():
        return {"ai_automated": False, "reason": "No user AI key configured"}

    from auditor.ai_analyzer import (
        set_request_ai_config,
        ai_triage_findings,
        analyze_attack_chains,
        ai_generate_patch,
        ai_pdf_executive_summary,
    )
    set_request_ai_config(user_ai_cfg)

    ai_bundle = {"ai_automated": True, "provider": user_ai_cfg.get("provider", "gemini")}
    try:
        # 1. Auto False-Positive Triage
        if findings:
            triage_res = ai_triage_findings(findings)
            if triage_res.get("ai_powered"):
                for item in triage_res.get("triaged") or []:
                    idx = item.get("idx")
                    if isinstance(idx, int) and 0 <= idx < len(findings):
                        findings[idx]["ai_verdict"] = item.get("verdict", "Confirmed")
                        findings[idx]["ai_reason"] = item.get("reason", "")
                        if str(item.get("verdict", "")).lower().startswith("likely false"):
                            findings[idx]["status"] = "Likely False Positive"
            ai_bundle["triage"] = triage_res

        # 2. Auto-Patcher for top High/Critical findings (max 5 to keep scans fast)
        patched_count = 0
        for f in findings:
            if patched_count >= 5:
                break
            if isinstance(f, dict) and f.get("severity") in ("Critical", "High") and f.get("status") != "Likely False Positive":
                patch_res = ai_generate_patch(
                    title=str(f.get("title") or ""),
                    url=str(f.get("url") or target_url),
                    evidence=str(f.get("evidence") or ""),
                )
                if patch_res.get("ai_powered"):
                    f["ai_patch"] = patch_res
                    patched_count += 1
        ai_bundle["patched_high_critical"] = patched_count

        # 3. Auto Attack-Chain Analysis
        temp_report = {"target": target_url, "url": target_url, "findings": findings, "summary": report_meta}
        ai_bundle["attack_chains"] = analyze_attack_chains(temp_report, business_type="SaaS")

        # 4. Auto PDF Executive Summary & 30-Day Roadmap
        ai_bundle["executive_summary"] = ai_pdf_executive_summary(temp_report)
    except Exception as exc:
        print(f"[THW-AI-AUTO] Error during automated AI stage: {exc}", flush=True)
        ai_bundle["error"] = str(exc)

    return ai_bundle



@app.route("/api/agent/start", methods=["POST"])
def api_agent_start():
    from auditor.ai_agent import start_agent_job
    d = request.get_json(silent=True) or {}
    target = str(d.get("url") or "").strip()
    objective = str(d.get("objective") or "Full autonomous web security posture audit").strip()
    if not target:
        return jsonify({"error": "Please enter a target URL."}), 400
    ukey = _thw_get_active_user_key()
    all_keys = _thw_load_all_user_ai_keys()
    user_ai_cfg = all_keys.get(ukey) or {}
    auth_header = str(d.get('auth_header') or '').strip()
    job = start_agent_job(target, objective, user_ai_cfg, owner=ukey, auth_header=auth_header)
    return jsonify(job)


@app.route("/api/agent/status/<job_id>", methods=["GET"])
def api_agent_status(job_id):
    from auditor.ai_agent import get_agent_job
    job = get_agent_job(job_id)
    if not job:
        return jsonify({"error": "Agent job not found"}), 404
    return jsonify(job)



@app.route("/api/agent/brain", methods=["GET"])
def api_agent_brain():
    from auditor.agent_brain import recall_lessons
    q = (request.args.get("q") or "").strip()
    lessons = recall_lessons(q, limit=30)
    return jsonify({"count": len(lessons), "lessons": lessons})



@app.route("/api/agent/wordlists", methods=["GET", "POST"])
def api_agent_wordlists():
    from auditor.plugin_sandbox import list_wordlists, fetch_github_wordlist
    if request.method == "GET":
        return jsonify({"wordlists": list_wordlists()})
    d = request.get_json(silent=True) or {}
    return jsonify(fetch_github_wordlist(str(d.get("name") or ""), str(d.get("raw_url") or "")))


@app.route("/api/agent/plugins", methods=["GET"])
def api_agent_plugins():
    from auditor.plugin_sandbox import list_plugins
    return jsonify(list_plugins())


@app.route("/api/agent/plugins/approve", methods=["POST"])
def api_agent_plugins_approve():
    from auditor.plugin_sandbox import approve_plugin
    d = request.get_json(silent=True) or {}
    return jsonify(approve_plugin(str(d.get("name") or "")))


@app.route("/api/agent/plugins/run", methods=["POST"])
def api_agent_plugins_run():
    from auditor.plugin_sandbox import run_active_plugins
    d = request.get_json(silent=True) or {}
    url = str(d.get("url") or "").strip()
    if not url:
        return jsonify({"error": "Target URL required"}), 400
    return jsonify(run_active_plugins(url))
    # [THW-UNIFIED-SCAN-HOOK] Merge Autonomous AI Agent findings into unified scan
    try:
        _norm_u_ag = str(url or '').strip().rstrip('/').lower()
        _inc_ag = _THW_SCAN_INCLUDE_AGENT.get(_norm_u_ag, _THW_SCAN_INCLUDE_AGENT.get('latest', True))
        if _inc_ag:
            from auditor.ai_agent import run_agent_sync
            _ag_cfg = _THW_LAST_SCAN_USER_KEY.get(_norm_u_ag) or _THW_LAST_SCAN_USER_KEY.get('latest') or {}
            _ag_res = run_agent_sync(url, _ag_cfg, max_steps=5, scan_context=report if isinstance(report, dict) else {})
            _ag_findings = _ag_res.get('findings') or []
            if isinstance(report, dict):
                report['ai_agent_summary'] = _ag_res.get('summary', '')
                report['ai_agent_job_id'] = _ag_res.get('job_id', '')
                if isinstance(report.get('findings'), list):
                    for _af in _ag_findings:
                        report['findings'].append({
                            'title': '[AI Agent] ' + str(_af.get('title', 'Finding')),
                            'severity': _af.get('severity', 'Medium'),
                            'url': _af.get('url', url),
                            'evidence': _af.get('evidence', ''),
                            'source': 'Autonomous AI Agent'
                        })
    except Exception as _ag_exc:
        print(f'[THW-UNIFIED-AGENT] Skipped: {_ag_exc}', flush=True)




@app.route("/api/agent/stop/<job_id>", methods=["POST"])
def api_agent_stop(job_id):
    from auditor.ai_agent import stop_agent_job
    return jsonify(stop_agent_job(job_id))


@app.route("/api/agent/history", methods=["GET"])
def api_agent_history():
    from auditor.ai_agent import list_saved_agent_reports
    ukey = _thw_get_active_user_key()
    reports = list_saved_agent_reports(owner=ukey)
    return jsonify({"count": len(reports), "reports": reports})


@app.route("/api/agent/plugins/delete", methods=["POST"])
def api_agent_plugins_delete():
    from auditor.plugin_sandbox import delete_plugin
    d = request.get_json(silent=True) or {}
    return jsonify(delete_plugin(str(d.get("name") or "")))



@app.route("/api/settings/ai/test", methods=["POST"])
def api_settings_ai_test():
    from auditor.ai_analyzer import set_request_ai_config, _thw_universal_ai_json
    d = request.get_json(silent=True) or {}
    ukey = _thw_get_active_user_key()
    all_keys = _thw_load_all_user_ai_keys()
    saved = all_keys.get(ukey) or {}

    api_key = str(d.get("api_key") or saved.get("api_key") or "").strip()
    provider = str(d.get("provider") or saved.get("provider") or "gemini").strip().lower()
    model = str(d.get("model") or saved.get("model") or "gemini-3.5-flash-lite").strip()
    base_url = str(d.get("base_url") or saved.get("base_url") or "").strip()

    if not api_key:
        return jsonify({"ok": False, "error": "No API key provided or saved for this user."}), 400

    set_request_ai_config({"provider": provider, "api_key": api_key, "model": model, "base_url": base_url})
    res = _thw_universal_ai_json('Reply with ONLY valid JSON: {"status": "ok", "pong": true}', timeout=15)
    if isinstance(res, dict) and (res.get("status") == "ok" or res.get("pong") is True):
        return jsonify({"ok": True, "provider": provider, "model": model, "message": "Connection verified! AI key is live."})
    return jsonify({"ok": False, "provider": provider, "model": model, "error": "AI call failed. Check your API key, quota, or model name."}), 400


@app.route("/api/agent/export/<job_id>", methods=["GET"])
def api_agent_export(job_id):
    import html as _html
    from flask import Response
    from auditor.ai_agent import get_agent_report_any
    ukey = _thw_get_active_user_key()
    rep = get_agent_report_any(job_id, owner=ukey)
    if not rep:
        return jsonify({"error": "Agent report not found for this user."}), 404
    fmt = (request.args.get("fmt") or "html").strip().lower()
    if fmt == "json":
        return Response(
            json.dumps(rep, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": f"attachment; filename=thw_agent_{job_id}.json"},
        )
    elif fmt == "txt":
        lines = [
            "============================================================",
            "TECHHACKWORLD VAPT - AUTONOMOUS AI AGENT REPORT (TXT)",
            "============================================================",
            f"Job ID   : {rep.get('job_id', job_id)}",
            f"Target   : {rep.get('target', '')}",
            f"Status   : {rep.get('status', '')}",
            f"Saved At : {rep.get('saved_at', '')}",
            "",
            "--- EXECUTIVE SUMMARY ---",
            str(rep.get("summary") or "No summary available."),
            "",
            "--- FINDINGS ---",
        ]
        f_list = rep.get("findings") or []
        if not f_list:
            lines.append("No findings recorded.")
        else:
            for idx, f in enumerate(f_list, 1):
                lines.append(f"{idx}. [{f.get('severity', 'Info')}] {f.get('title', '')}")
                lines.append(f"   URL      : {f.get('url', '')}")
                lines.append(f"   Evidence : {f.get('evidence', '')}")
        lines.append("")
        lines.append("--- AGENT REASONING STEPS ---")
        for st in (rep.get("steps") or []):
            lines.append(f"[{st.get('time', '')}] Step {st.get('step', '')} | THINK: {st.get('thought', '')}")
            lines.append(f"   ACTION : {st.get('action', '')}({json.dumps(st.get('args') or {})})")
        txt_body = "\n".join(lines) + "\n"
        return Response(
            txt_body,
            mimetype="text/plain; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename=thw_agent_{job_id}.txt"},
        )
    rows = "".join(
        f"<tr><td>{_html.escape(str(f.get('severity','Info')))}</td>"
        f"<td>{_html.escape(str(f.get('title','')))}</td>"
        f"<td>{_html.escape(str(f.get('url','')))}</td>"
        f"<td>{_html.escape(str(f.get('evidence','')))}</td></tr>"
        for f in (rep.get("findings") or [])
    ) or "<tr><td colspan='4'>No findings recorded.</td></tr>"
    doc = f"""<!doctype html><html><head><meta charset='utf-8'><title>Techhackworld AI Agent Report</title>
    <style>body{{font-family:sans-serif;background:#0f172a;color:#e2e8f0;padding:24px;}}
    table{{width:100%;border-collapse:collapse;margin-top:16px;}}th,td{{border:1px solid #334155;padding:8px;text-align:left;}}
    th{{background:#1e293b;color:#38bdf8;}}</style></head><body>
    <h1>Techhackworld VAPT — Autonomous AI Agent Report</h1>
    <p><strong>Target:</strong> {_html.escape(str(rep.get('target','')))} | <strong>Status:</strong> {_html.escape(str(rep.get('status','')))}</p>
    <h3>Executive Summary</h3><p>{_html.escape(str(rep.get('summary','')))}</p>
    <h3>Findings</h3><table><thead><tr><th>Severity</th><th>Title</th><th>URL</th><th>Evidence</th></tr></thead><tbody>{rows}</tbody></table>
    </body></html>"""
    return Response(
        doc,
        mimetype="text/html",
        headers={"Content-Disposition": f"attachment; filename=thw_agent_{job_id}.html"},
    )



@app.route("/api/agent/brain/clear", methods=["POST"])
def api_agent_brain_clear():
    from auditor.agent_brain import clear_brain
    return jsonify(clear_brain())



@app.route("/api/agent/brain/prune", methods=["POST"])
def api_agent_brain_prune():
    from auditor.agent_brain import prune_useless_lessons
    return jsonify(prune_useless_lessons())


@app.route("/api/agent/brain/delete", methods=["POST"])
def api_agent_brain_delete():
    from auditor.agent_brain import delete_lesson
    d = request.get_json(silent=True) or {}
    lid = d.get("id")
    if lid is None:
        return jsonify({"ok": False, "error": "Lesson id required"}), 400
    return jsonify(delete_lesson(int(lid)))



@app.route("/api/agent/input/<job_id>", methods=["POST"])
def api_agent_user_input(job_id):
    from auditor.ai_agent import submit_agent_user_input
    d = request.get_json(silent=True) or {}
    return jsonify(submit_agent_user_input(job_id, value=d.get("value", ""), skip=bool(d.get("skip", False))))


@app.route("/api/agent/terminal/<job_id>", methods=["GET"])
def api_agent_terminal(job_id):
    from auditor.ai_agent import get_agent_job
    job = get_agent_job(job_id)
    if not job:
        return jsonify({"ok": False, "logs": []}), 404
    return jsonify({"ok": True, "status": job.get("status"), "logs": job.get("terminal_logs") or []})



@app.route("/api/agent/active", methods=["GET"])
def api_agent_active():
    from auditor.ai_agent import get_active_agent_job
    job = get_active_agent_job()
    if not job:
        return jsonify({"active": False})
    return jsonify({
        "active": True,
        "job_id": job.get("job_id"),
        "status": job.get("status"),
        "target": job.get("target"),
        "terminal_logs": job.get("terminal_logs") or [],
        "input_request": job.get("input_request"),
    })



@app.route("/api/agent/pause/<job_id>", methods=["POST"])
def api_agent_pause(job_id):
    from auditor.ai_agent import pause_agent_job
    return jsonify(pause_agent_job(job_id))


@app.route("/api/agent/resume/<job_id>", methods=["POST"])
def api_agent_resume(job_id):
    from auditor.ai_agent import resume_agent_job
    return jsonify(resume_agent_job(job_id))



# [THW-P28-DELETE-SINGLE-REPORT] Permanently delete a specific report/scan artifact
@app.route("/api/reports/delete", methods=["POST"])
def api_delete_single_report():
    import re as _re
    from flask import request, jsonify

    data = request.get_json(silent=True) or {}
    scan_id = str(data.get("scan_id") or "").strip()
    rel_file = str(data.get("file") or "").strip()

    if not scan_id and not rel_file:
        return jsonify({"ok": False, "error": "scan_id or file is required"}), 400

    if scan_id and not _re.fullmatch(r"[A-Za-z0-9_-]{2,64}", scan_id):
        return jsonify({"ok": False, "error": "Invalid scan_id format"}), 400

    base_dir = Path(__file__).resolve().parent
    search_dirs = [
        base_dir / "reports",
        base_dir / "output",
        base_dir / "scan_reports",
        base_dir / "agent_reports",
        base_dir / "static" / "reports",
        base_dir / "history",
    ]
    allowed_exts = {".pdf", ".html", ".htm", ".json", ".txt", ".csv", ".xml"}
    removed = []
    freed_bytes = 0

    # Direct relative path check inside allowed report directories
    if rel_file:
        clean_rel = rel_file.lstrip("/").replace(chr(92), "/")
        if ".." not in clean_rel.split("/"):
            for sdir in search_dirs:
                cand = (sdir / clean_rel).resolve()
                try:
                    cand.relative_to(sdir.resolve())
                except Exception:
                    continue
                if cand.is_file() and cand.suffix.lower() in allowed_exts:
                    freed_bytes += cand.stat().st_size
                    cand.unlink()
                    removed.append(str(cand.relative_to(base_dir)))

    # Match files containing scan_id inside report directories
    if scan_id:
        for sdir in search_dirs:
            if not sdir.exists() or not sdir.is_dir():
                continue
            for fp in sdir.rglob("*"):
                if not fp.is_file():
                    continue
                if fp.suffix.lower() not in allowed_exts:
                    continue
                if scan_id in fp.name:
                    try:
                        freed_bytes += fp.stat().st_size
                        fp.unlink()
                        removed.append(str(fp.relative_to(base_dir)))
                    except Exception:
                        continue

    return jsonify({
        "ok": True,
        "scan_id": scan_id,
        "deleted_count": len(removed),
        "freed_bytes": freed_bytes,
        "deleted": removed,
    })


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8081))
    app.run(host="127.0.0.1", port=port, debug=False)

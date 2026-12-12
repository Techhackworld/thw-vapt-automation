import json
from pathlib import Path
from urllib.parse import urlparse
from flask import Blueprint, jsonify, request

thw_auto_bp = Blueprint("thw_auto_bp", __name__)
BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def run_thw_extensions_automation(target_url, pages=None, findings=None):
    """Run all THW automated extensions for a target and sync reports."""
    from extensions.js_secret_scanner import scan_urls, save_scan_report
    from extensions.sitemap_builder import build_sitemap_tree, save_sitemap
    from extensions.vuln_checks import run_vuln_checks
    from extensions.param_tester import test_url_parameters
    from extensions.report_sync import write_scan_summary

    pages = list(pages or [target_url])
    all_findings = list(findings or [])
    host = (urlparse(target_url).hostname or "target").replace(".", "_")

    # 1. JS Secret & Endpoint Scanner
    try:
        js_res = scan_urls(pages)
        js_res["target"] = target_url
        save_scan_report(js_res, REPORTS_DIR / f"js_secrets_{host}.json")
    except Exception as e:
        js_res = {"error": str(e)}

    # 2. Site Map Builder
    try:
        sm_res = build_sitemap_tree(target_url, pages)
        save_sitemap(sm_res, REPORTS_DIR / f"sitemap_{host}.json")
    except Exception as e:
        sm_res = {"error": str(e)}

    # 3. Automated Vuln Checks
    try:
        v_findings = run_vuln_checks(target_url, pages)
        if isinstance(v_findings, list):
            all_findings.extend(v_findings)
    except Exception:
        pass

    # 4. Safe Parameter Testing
    for url in pages[:10]:
        try:
            p_findings = test_url_parameters(url)
            if isinstance(p_findings, list):
                all_findings.extend(p_findings)
        except Exception:
            pass

    # 5. Sync Summary
    try:
        summary = write_scan_summary(
            reports_dir=REPORTS_DIR,
            targets=[target_url],
            findings=all_findings,
        )
    except TypeError:
        try:
            summary = write_scan_summary(REPORTS_DIR)
        except Exception as e:
            summary = {"error": str(e), "total_findings": len(all_findings)}
    except Exception as e:
        summary = {"error": str(e), "total_findings": len(all_findings)}

    return {
        "ok": True,
        "target": target_url,
        "findings_count": len(all_findings),
        "summary": json.loads(summary.read_text(encoding="utf-8")) if isinstance(summary, Path) and summary.exists() else str(summary) if isinstance(summary, Path) else summary,
        "js_secrets": js_res,
        "sitemap": sm_res,
    }


@thw_auto_bp.route("/api/thw/artifacts", methods=["GET"])
def api_thw_artifacts():
    summary_path = REPORTS_DIR / "scan_summary.json"
    summary = {}
    if summary_path.exists():
        try:
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
        except Exception:
            summary = {}

    js_reports = []
    for p in sorted(REPORTS_DIR.glob("js_secrets_*.json")):
        try:
            js_reports.append({"file": p.name, "data": json.loads(p.read_text(encoding="utf-8"))})
        except Exception:
            pass

    sitemaps = []
    for p in sorted(REPORTS_DIR.glob("sitemap_*.json")):
        try:
            sitemaps.append({"file": p.name, "data": json.loads(p.read_text(encoding="utf-8"))})
        except Exception:
            pass

    return jsonify({"ok": True, "summary": summary, "js_secrets": js_reports, "sitemaps": sitemaps})


@thw_auto_bp.route("/api/thw/auto-run", methods=["POST"])
def api_thw_auto_run():
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    if not target:
        return jsonify({"ok": False, "error": "target URL is required"}), 400
    pages = data.get("pages") or [target]
    res = run_thw_extensions_automation(target, pages=pages)
    return jsonify(res)


@thw_auto_bp.route("/api/thw/jwt-analyze", methods=["POST"])
def api_thw_jwt_analyze():
    from extensions.jwt_analyzer import analyze_jwt
    data = request.get_json(silent=True) or {}
    token = (data.get("token") or "").strip()
    if not token:
        return jsonify({"ok": False, "error": "JWT token is required"}), 400
    return jsonify({"ok": True, "result": analyze_jwt(token)})

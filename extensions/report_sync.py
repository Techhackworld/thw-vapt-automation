import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


def build_scan_summary(
    targets: List[str],
    findings: List[Dict[str, Any]],
    reports_dir: Path = Path("reports"),
) -> Dict[str, Any]:
    reports_dir.mkdir(parents=True, exist_ok=True)

    severity_counts: Dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    category_counts: Dict[str, int] = {}

    for item in (findings or []):
        sev = str(item.get("severity") or "info").lower().strip()
        if sev not in severity_counts:
            severity_counts[sev] = 0
        severity_counts[sev] += 1

        cat = str(item.get("category") or "Uncategorized").strip()
        category_counts[cat] = category_counts.get(cat, 0) + 1

    js_reports = sorted(str(p) for p in reports_dir.glob("js_secrets_*.json"))
    sitemap_reports = sorted(str(p) for p in reports_dir.glob("sitemap_*.json"))

    total_js_secrets = 0
    total_js_endpoints = 0
    for jp in js_reports:
        try:
            data = json.loads(Path(jp).read_text(encoding="utf-8"))
            total_js_secrets += int(data.get("total_secrets") or 0)
            total_js_endpoints += len(data.get("unique_endpoints") or [])
        except Exception:
            continue

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "targets": list(targets or []),
        "total_findings": len(findings or []),
        "severity_counts": severity_counts,
        "top_categories": dict(
            sorted(category_counts.items(), key=lambda kv: kv[1], reverse=True)[:10]
        ),
        "artifacts": {
            "js_secret_reports": js_reports,
            "sitemap_reports": sitemap_reports,
            "total_js_secrets": total_js_secrets,
            "total_js_endpoints": total_js_endpoints,
        },
    }


def write_scan_summary(
    targets: List[str],
    findings: List[Dict[str, Any]],
    reports_dir: Path = Path("reports"),
) -> Optional[Path]:
    summary = build_scan_summary(targets, findings, reports_dir=reports_dir)
    json_path = reports_dir / "scan_summary.json"
    md_path = reports_dir / "scan_summary.md"

    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    sev = summary["severity_counts"]
    lines = [
        "# THW-VAPT Automated Scan Summary",
        "",
        f"- **Generated (UTC):** {summary['generated_at_utc']}",
        f"- **Targets:** {', '.join(summary['targets']) or 'None'}",
        f"- **Total Findings:** {summary['total_findings']}",
        f"- **Severity Breakdown:** High={sev.get('high', 0)}, Medium={sev.get('medium', 0)}, Low={sev.get('low', 0)}, Info={sev.get('info', 0)}",
        f"- **JS Secrets / Endpoints:** {summary['artifacts']['total_js_secrets']} secrets, {summary['artifacts']['total_js_endpoints']} endpoints",
        "",
        "## Top Categories",
    ]
    if summary["top_categories"]:
        for cat, cnt in summary["top_categories"].items():
            lines.append(f"- **{cat}:** {cnt}")
    else:
        lines.append("- None")

    lines.extend(["", "## Generated Artifacts"])
    for art in summary["artifacts"]["js_secret_reports"] + summary["artifacts"]["sitemap_reports"]:
        lines.append(f"- `{art}`")

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path


if __name__ == "__main__":
    sample_f = [
        {"category": "JS Secret & API Exposure", "severity": "high", "url": "https://example.com/app.js"},
        {"category": "Defensive Header Posture", "severity": "low", "url": "https://example.com/"},
    ]
    out_p = write_scan_summary(["https://example.com"], sample_f, reports_dir=Path("/tmp/thw_test_reports"))
    print("Wrote summary:", out_p)

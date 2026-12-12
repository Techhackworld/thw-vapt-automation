import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple
from urllib.parse import urljoin, urlparse
import requests

DB_PATH = Path(__file__).resolve().parent.parent / "scans.db"
UA = {"User-Agent": "DefensivePostureAuditor/1.0"}


def send_slack_teams_alert(report: Dict) -> Dict[str, str]:
    """Dispatches rich notifications to Slack and/or MS Teams if webhook env vars are configured."""
    results: Dict[str, str] = {}
    scan_code = report.get("scan_code") or f"THW-{report.get('id', 0)}"
    s = report.get("summary") or {}
    summary_line = (
        f"Scan `{scan_code}` | Target: {report.get('target')} | "
        f"Grade: *{report.get('grade')}* ({report.get('score')}/100) | "
        f"Crit: {s.get('Critical', 0)} High: {s.get('High', 0)} Med: {s.get('Medium', 0)}"
    )

    slack_url = os.environ.get("SLACK_WEBHOOK_URL", "").strip()
    if slack_url:
        try:
            r = requests.post(slack_url, json={"text": f":shield: *Techhackworld VAPT Completed*\n{summary_line}"}, timeout=6)
            results["slack"] = "sent" if r.status_code < 300 else f"http_{r.status_code}"
        except requests.RequestException as exc:
            results["slack"] = f"error:{exc}"

    teams_url = os.environ.get("TEAMS_WEBHOOK_URL", "").strip()
    if teams_url:
        payload = {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": "0EA5E9",
            "summary": f"Techhackworld VAPT {scan_code}",
            "sections": [{
                "activityTitle": f"Techhackworld VAPT Completed — {scan_code}",
                "facts": [
                    {"name": "Target", "value": str(report.get("target", ""))},
                    {"name": "Workspace", "value": str(report.get("client_id", "default"))},
                    {"name": "Grade / Score", "value": f"{report.get('grade')} ({report.get('score')}/100)"},
                    {"name": "Critical / High / Medium", "value": f"{s.get('Critical', 0)} / {s.get('High', 0)} / {s.get('Medium', 0)}"},
                ],
            }],
        }
        try:
            r = requests.post(teams_url, json=payload, timeout=6)
            results["teams"] = "sent" if r.status_code < 300 else f"http_{r.status_code}"
        except requests.RequestException as exc:
            results["teams"] = f"error:{exc}"

    return results


def retest_single_finding(scan_id: int, finding_idx: int, report: Dict) -> Dict:
    """Performs a fast targeted passive re-verification of a single finding without re-running the full scan."""
    findings = report.get("findings") or []
    if finding_idx < 0 or finding_idx >= len(findings):
        raise ValueError("Finding index out of range.")

    f = findings[finding_idx]
    target = report.get("target") or ""
    title_low = str(f.get("title", "")).lower()
    evid = str(f.get("evidence", ""))
    parsed = urlparse(target)
    base = f"{parsed.scheme}://{parsed.netloc}/" if parsed.scheme and parsed.netloc else target

    fixed = False
    detail = "Manual re-check recommended for this finding type."

    try:
        # 1. Security header re-verification
        header_map = {
            "strict-transport-security": "strict-transport-security",
            "hsts": "strict-transport-security",
            "content-security-policy": "content-security-policy",
            "csp": "content-security-policy",
            "x-frame-options": "x-frame-options",
            "x-content-type-options": "x-content-type-options",
            "referrer-policy": "referrer-policy",
            "permissions-policy": "permissions-policy",
        }
        matched_hdr = next((hdr for k, hdr in header_map.items() if k in title_low), None)
        if matched_hdr:
            r = requests.get(target, headers=UA, timeout=6)
            hdrs_low = {k.lower(): v for k, v in r.headers.items()}
            if matched_hdr in hdrs_low:
                fixed = True
                detail = f"Verified FIXED: Header '{matched_hdr}' is now present ({hdrs_low[matched_hdr][:80]})."
            else:
                detail = f"Still OPEN: Header '{matched_hdr}' is still missing on {target}."
        elif "security.txt" in title_low:
            sec_url = urljoin(base, ".well-known/security.txt")
            r = requests.get(sec_url, headers=UA, timeout=5)
            if r.status_code == 200 and "contact:" in r.text.lower():
                fixed = True
                detail = f"Verified FIXED: Valid security.txt now live at {sec_url}."
            else:
                detail = f"Still OPEN: {sec_url} returned HTTP {r.status_code}."
        elif evid.startswith("[http"):
            probe_url = evid.split("]", 1)[0].lstrip("[")
            r = requests.get(probe_url, headers=UA, timeout=5, allow_redirects=False)
            if r.status_code in (401, 403, 404, 410):
                fixed = True
                detail = f"Verified FIXED: Previously exposed endpoint {probe_url} now returns HTTP {r.status_code}."
            else:
                detail = f"Still OPEN: Endpoint {probe_url} returned HTTP {r.status_code}."
    except requests.RequestException as exc:
        detail = f"Retest connection error: {exc}"

    # Auto-close SLA ticket if verified fixed
    if fixed:
        try:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute(
                    "UPDATE sla_tickets SET status = 'Verified Fixed', notes = ?, updated_at = ? WHERE scan_id = ? AND finding_idx = ?",
                    (detail[:400], time.time(), int(scan_id), int(finding_idx)),
                )
        except sqlite3.OperationalError:
            pass

    return {
        "scan_id": scan_id,
        "finding_idx": finding_idx,
        "title": f.get("title", ""),
        "verified_fixed": fixed,
        "retest_status": "Verified Fixed" if fixed else "Still Open",
        "detail": detail,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def compute_mttr_analytics(client_id: str) -> Dict:
    cid = (client_id or "").strip()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        if cid and cid.lower() != "all":
            scans = conn.execute(
                "SELECT id, scan_code, target, score, grade, timestamp FROM scans WHERE client_id = ? ORDER BY id ASC LIMIT 60",
                (cid,),
            ).fetchall()
        else:
            scans = conn.execute(
                "SELECT id, scan_code, target, score, grade, timestamp FROM scans ORDER BY id ASC LIMIT 60"
            ).fetchall()

        sla_rows = []
        try:
            if cid and cid.lower() != "all":
                sla_rows = conn.execute("SELECT * FROM sla_tickets WHERE client_id = ?", (cid,)).fetchall()
            else:
                sla_rows = conn.execute("SELECT * FROM sla_tickets").fetchall()
        except sqlite3.OperationalError:
            sla_rows = []

    trend = [
        {"scan_code": s["scan_code"] or f"THW-{s['id']}", "target": s["target"], "score": s["score"], "grade": s["grade"], "date": str(s["timestamp"])[:10]}
        for s in scans
    ]
    score_delta = (trend[-1]["score"] - trend[0]["score"]) if len(trend) >= 2 else 0

    total_tickets = len(sla_rows)
    fixed_tickets = [r for r in sla_rows if r["status"] == "Verified Fixed"]
    open_tickets = [r for r in sla_rows if r["status"] not in ("Verified Fixed", "Accepted Risk")]

    # Compute MTTR (days) for verified fixed tickets using scan timestamp vs ticket updated_at
    scan_ts_map = {}
    for s in scans:
        try:
            dt = datetime.fromisoformat(str(s["timestamp"]).replace("Z", "+00:00"))
            scan_ts_map[s["id"]] = dt.timestamp()
        except Exception:
            pass

    durations_days: List[float] = []
    for t in fixed_tickets:
        start_ts = scan_ts_map.get(t["scan_id"])
        if start_ts and t["updated_at"] >= start_ts:
            durations_days.append(round((t["updated_at"] - start_ts) / 86400.0, 2))

    mttr_days = round(sum(durations_days) / len(durations_days), 2) if durations_days else 0.0

    return {
        "client_id": cid or "all",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_scans": len(trend),
        "latest_score": trend[-1]["score"] if trend else 0,
        "score_improvement": score_delta,
        "sla_total": total_tickets,
        "sla_fixed": len(fixed_tickets),
        "sla_open": len(open_tickets),
        "mttr_days": mttr_days,
        "trend": trend[-15:],
    }

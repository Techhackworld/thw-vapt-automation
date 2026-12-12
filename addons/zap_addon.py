import os
import time
from typing import Dict, List, Optional
import requests

RISK_MAP = {
    "High": "High",
    "Medium": "Medium",
    "Low": "Low",
    "Informational": "Info",
}


def _zap_cfg():
    return (
        os.environ.get("ZAP_API_URL", "http://127.0.0.1:8090").strip(),
        os.environ.get("ZAP_API_KEY", "thwzapkey").strip(),
    )


def _zap_get(base_url: str, path: str, params: Optional[Dict] = None, timeout: int = 8) -> Optional[Dict]:
    try:
        r = requests.get(f"{base_url.rstrip('/')}{path}", params=params or {}, timeout=timeout)
        if r.status_code == 200:
            return r.json()
    except requests.RequestException:
        return None
    return None


def is_available() -> bool:
    zap_url, api_key = _zap_cfg()
    return _zap_get(zap_url, "/JSON/core/view/version/", {"apikey": api_key}, timeout=2) is not None


def run_zap_addon(target_url: str, scan_mode: str = "intermediate") -> List[Dict]:
    zap_url, api_key = _zap_cfg()
    if not _zap_get(zap_url, "/JSON/core/view/version/", {"apikey": api_key}, timeout=2):
        return []

    _zap_get(zap_url, "/JSON/core/action/accessUrl/", {"apikey": api_key, "url": target_url, "followRedirects": "true"})

    max_children = {"basic": "15", "intermediate": "40", "deep": "100"}.get(scan_mode, "40")
    spider_res = _zap_get(
        zap_url,
        "/JSON/spider/action/scan/",
        {"apikey": api_key, "url": target_url, "maxChildren": max_children, "recurse": "true"},
    )
    if spider_res and "scan" in spider_res:
        sid = spider_res["scan"]
        deadline = time.time() + (30 if scan_mode == "basic" else 60)
        while time.time() < deadline:
            st = _zap_get(zap_url, "/JSON/spider/view/status/", {"apikey": api_key, "scanId": sid})
            if not st or int(st.get("status", "100")) >= 100:
                break
            time.sleep(2)

    p_deadline = time.time() + 20
    while time.time() < p_deadline:
        ps = _zap_get(zap_url, "/JSON/pscan/view/recordsToScan/", {"apikey": api_key})
        if not ps or int(ps.get("recordsToScan", "0")) == 0:
            break
        time.sleep(1.5)

    if scan_mode == "deep":
        ascan_res = _zap_get(
            zap_url,
            "/JSON/ascan/action/scan/",
            {"apikey": api_key, "url": target_url, "recurse": "true", "inScopeOnly": "false"},
        )
        if ascan_res and "scan" in ascan_res:
            aid = ascan_res["scan"]
            a_deadline = time.time() + 180
            while time.time() < a_deadline:
                ast = _zap_get(zap_url, "/JSON/ascan/view/status/", {"apikey": api_key, "scanId": aid})
                if not ast or int(ast.get("status", "100")) >= 100:
                    break
                time.sleep(3)
            _zap_get(zap_url, "/JSON/ascan/action/stop/", {"apikey": api_key, "scanId": aid})

    alerts_data = _zap_get(
        zap_url,
        "/JSON/core/view/alerts/",
        {"apikey": api_key, "baseurl": target_url, "start": "0", "count": "200"},
        timeout=15,
    )
    alerts = (alerts_data or {}).get("alerts", [])

    findings: List[Dict] = []
    seen = set()
    for a in alerts:
        title = a.get("alert") or a.get("name") or "ZAP Alert"
        a_url = a.get("url") or target_url
        key = (title, a_url)
        if key in seen:
            continue
        seen.add(key)

        cwe_id = a.get("cweid")
        cwe = f"CWE-{cwe_id}" if cwe_id and str(cwe_id) != "-1" else "CWE-693"
        sev = RISK_MAP.get(a.get("risk", "Informational"), "Info")
        evid = a.get("evidence") or a.get("param") or "Detected by OWASP ZAP addon"

        findings.append({
            "module": "OWASP ZAP Addon",
            "title": title,
            "severity": sev,
            "owasp": "OWASP Top 10:2025",
            "cwe": cwe,
            "compliance": ["OWASP Top 10:2025", "ASVS V5", "CERT-In 2022", "DPDP Act Sec 8(5)"],
            "evidence": f"[{a_url}] {evid}",
            "description": a.get("description") or f"OWASP ZAP reported {title} on {a_url}.",
            "remediation": a.get("solution") or "Apply OWASP recommended remediation for this finding.",
        })

    return findings

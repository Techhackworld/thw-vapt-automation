from typing import Callable, Dict, List, Optional

try:
    from addons.defensive_hygiene_addon import run_defensive_hygiene_addon
    _hygiene_ok = True
except Exception:
    _hygiene_ok = False
    run_defensive_hygiene_addon = lambda *a, **kw: []


try:
    from addons.sbom_email_addon import run_sbom_email_addon
    _sbom_ok = True
except Exception:
    _sbom_ok = False
    run_sbom_email_addon = lambda *a, **kw: []

from addons.recon_infra_addon import run_recon_infra_addon

try:
    from addons.nuclei_addon import is_available as nuclei_ok, run_nuclei_addon
except Exception:
    nuclei_ok = lambda: False
    run_nuclei_addon = lambda *a, **kw: []

try:
    from addons.zap_addon import is_available as zap_ok, run_zap_addon
except Exception:
    zap_ok = lambda: False
    run_zap_addon = lambda *a, **kw: []


def get_addons_status() -> Dict:
    return {
        "recon_infra_cve": {"enabled": True, "mode": "Ports + Shodan InternetDB CVEs + CMS"},
        "fp_memory": {"enabled": True, "mode": "Self-Learning False-Positive Filter"},
        "defensive_hygiene": {"enabled": _hygiene_ok, "mode": "Source Map Exposure + Passive CT Inventory + JWT Hygiene"},
        "sbom_email_trust": {"enabled": _sbom_ok, "mode": "Frontend SBOM (OSV.dev) + SRI + SPF/DMARC/MTA-STS"},
        "nuclei": {"installed": bool(nuclei_ok()), "mode": "CLI Templates"},
        "owasp_zap": {"running": bool(zap_ok()), "endpoint": "http://127.0.0.1:8090"},
    }


def run_all_addons(
    target_url: str,
    scan_mode: str = "intermediate",
    extra_headers: Optional[Dict[str, str]] = None,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> List[Dict]:
    results: List[Dict] = []

    if _hygiene_ok:
        if progress_cb:
            progress_cb(94, f"[Addon] Checking Source Map exposure, CT Asset Inventory & JWT Hygiene...")
        try:
            results.extend(run_defensive_hygiene_addon(target_url, scan_mode=scan_mode, extra_headers=extra_headers))
        except Exception:
            pass


    if _sbom_ok:
        if progress_cb:
            progress_cb(93, f"[Addon] Running Frontend SBOM (OSV.dev), SRI & Email Anti-Spoofing checks...")
        try:
            results.extend(run_sbom_email_addon(target_url, scan_mode=scan_mode))
        except Exception:
            pass


    if progress_cb:
        progress_cb(95, f"[Addon] Running Infra Port, Passive CVE & CMS checks ({scan_mode})...")
    try:
        results.extend(run_recon_infra_addon(target_url, scan_mode=scan_mode))
    except Exception:
        pass

    if nuclei_ok():
        if progress_cb:
            progress_cb(97, f"[Addon] Running Nuclei templates ({scan_mode})...")
        try:
            results.extend(run_nuclei_addon(target_url, scan_mode=scan_mode, extra_headers=extra_headers))
        except Exception:
            pass

    if zap_ok():
        if progress_cb:
            progress_cb(98, f"[Addon] Running OWASP ZAP DAST ({scan_mode})...")
        try:
            results.extend(run_zap_addon(target_url, scan_mode=scan_mode))
        except Exception:
            pass

    return results

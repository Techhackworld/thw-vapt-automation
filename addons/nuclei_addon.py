import json
import shutil
import subprocess
from typing import Dict, List, Optional

SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}

MODE_SETTINGS = {
    "basic": {"severity": "critical,high", "rate_limit": "50", "timeout": 75},
    "intermediate": {"severity": "critical,high,medium", "rate_limit": "80", "timeout": 140},
    "deep": {"severity": "critical,high,medium,low", "rate_limit": "100", "timeout": 240},
}


def is_available() -> bool:
    return shutil.which("nuclei") is not None


def run_nuclei_addon(
    target_url: str,
    scan_mode: str = "intermediate",
    extra_headers: Optional[Dict[str, str]] = None,
) -> List[Dict]:
    nuclei_bin = shutil.which("nuclei")
    if not nuclei_bin:
        return []

    cfg = MODE_SETTINGS.get(scan_mode, MODE_SETTINGS["intermediate"])
    cmd = [
        nuclei_bin,
        "-u", target_url,
        "-jsonl",
        "-silent",
        "-no-color",
        "-severity", cfg["severity"],
        "-rate-limit", cfg["rate_limit"],
        "-timeout", "5",
        "-retries", "1",
    ]
    for k, v in (extra_headers or {}).items():
        cmd.extend(["-H", f"{k}: {v}"])

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=cfg["timeout"])
        raw_output = proc.stdout or ""
    except subprocess.TimeoutExpired as exc:
        raw_output = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
    except Exception:
        return []

    findings: List[Dict] = []
    seen = set()

    for line in raw_output.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue

        info = item.get("info") or {}
        template_id = item.get("template-id", "unknown-template")
        matched_at = item.get("matched-at") or target_url
        key = (template_id, matched_at)
        if key in seen:
            continue
        seen.add(key)

        sev = SEVERITY_MAP.get(str(info.get("severity", "info")).lower(), "Info")
        classification = info.get("classification") or {}
        cwe_list = classification.get("cwe-id") or []
        cwe = cwe_list[0].upper() if isinstance(cwe_list, list) and cwe_list else "CWE-16"
        cve_list = classification.get("cve-id") or []
        cve_note = f" ({', '.join(cve_list)})" if isinstance(cve_list, list) and cve_list else ""

        findings.append({
            "module": "Nuclei Addon",
            "title": f"{info.get('name', template_id)}{cve_note}",
            "severity": sev,
            "owasp": "A02:2025 - Security Misconfiguration" if not cve_list else "A06:2025 - Vulnerable and Outdated Components",
            "cwe": cwe,
            "compliance": ["OWASP Top 10:2025", "PCI-DSS 6.3.1", "ISO 27001 A.8.8", "CERT-In 2022"],
            "evidence": f"[{matched_at}] Template: {template_id}",
            "description": info.get("description") or f"Nuclei template '{template_id}' matched on {matched_at}.",
            "remediation": info.get("remediation") or "Patch the affected component or remediate the misconfiguration identified by this template.",
        })

    return findings

from typing import List
from urllib.parse import urlparse
import requests


def discover_subdomains(raw_domain: str, limit: int = 100) -> List[str]:
    """Passively discover subdomains via Certificate Transparency logs (crt.sh)."""
    host = urlparse(raw_domain if "://" in raw_domain else f"https://{raw_domain}").hostname or raw_domain.strip()
    domain = host[4:] if host.startswith("www.") else host

    try:
        resp = requests.get(
            f"https://crt.sh/?q=%25.{domain}&output=json",
            headers={"User-Agent": "DefensivePostureAuditor/1.0"},
            timeout=15,
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
    except Exception:
        return []

    found = set()
    for entry in data:
        for name in str(entry.get("name_value", "")).splitlines():
            clean = name.strip().lower().lstrip("*.")
            if clean.endswith(domain) and " " not in clean:
                found.add(clean)
            if len(found) >= limit:
                break
    return sorted(found)

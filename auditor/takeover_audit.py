from typing import Dict, List
import dns.resolver
import requests

TAKEOVER_FINGERPRINTS = [
    ("amazonaws.com", "NoSuchBucket", "AWS S3"),
    ("github.io", "There isn't a GitHub Pages site here", "GitHub Pages"),
    ("herokuapp.com", "No such app", "Heroku"),
    ("azurewebsites.net", "404 Web Site not found", "Azure App Service"),
    ("netlify.app", "Not Found - Request ID", "Netlify"),
    ("pantheonsite.io", "404 error unknown site", "Pantheon"),
    ("ghost.io", "The thing you were looking for is no longer here", "Ghost"),
    ("surge.sh", "project not found", "Surge.sh"),
]


def check_subdomain_takeover(subdomains: List[str], limit: int = 40) -> List[Dict]:
    results = []
    for sub in subdomains[:limit]:
        try:
            answers = dns.resolver.resolve(sub, "CNAME", lifetime=3)
            cname = str(answers[0].target).rstrip(".").lower()
        except Exception:
            continue

        matched_service = None
        expected_sig = None
        for suffix, sig, service in TAKEOVER_FINGERPRINTS:
            if cname.endswith(suffix):
                matched_service = service
                expected_sig = sig
                break

        if not matched_service:
            continue

        vulnerable = False
        status = 0
        try:
            r = requests.get(f"http://{sub}", headers={"User-Agent": "DefensivePostureAuditor/1.0"}, timeout=5)
            status = r.status_code
            if expected_sig.lower() in r.text.lower():
                vulnerable = True
        except requests.RequestException:
            pass

        if vulnerable:
            results.append({
                "subdomain": sub,
                "cname": cname,
                "service": matched_service,
                "status": status,
                "severity": "High",
                "remediation": f"Remove the dangling CNAME record for {sub} -> {cname} from your DNS provider immediately.",
            })
    return results

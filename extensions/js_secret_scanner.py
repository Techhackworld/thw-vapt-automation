import json
import math
import re
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError


SECRET_PATTERNS: Dict[str, re.Pattern] = {
    "AWS Access Key ID": re.compile(r"\b(?:AKIA|ASIA|A3T|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA)[A-Z0-9]{16}\b"),
    "GitHub Token": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    "GitLab Personal Token": re.compile(r"\bglpat-[A-Za-z0-9\-_]{20,}\b"),
    "Slack Token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "Stripe Live/Test Key": re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    "Google API Key": re.compile(r"\bAIza[0-9A-Za-z\-_]{30,45}\b"),
    "JWT Token": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b"),
    "Private Key Block": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    "Bearer Token Literal": re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/=]{20,}"),
    "Generic Secret Assignment": re.compile(
        r"(?i)(?:api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key)\s*[:=]\s*['\"]([A-Za-z0-9_\-./+=]{12,})['\"]"
    ),
}

ENDPOINT_PATTERN = re.compile(
    r"""(?:"|'|`)(/(?:api|v[1-9]|graphql|auth|login|admin|user|users|token|webhook|internal|config)[A-Za-z0-9_./?&=-]{1,120})(?:"|'|`)"""
)

EXACT_NOISE_VALUES = {
    "your_api_key",
    "your-api-key",
    "changeme",
    "secret",
    "undefined",
    "null",
    "dummy",
    "placeholder",
}


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq = {ch: value.count(ch) for ch in set(value)}
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _is_likely_noise(candidate: str) -> bool:
    low = candidate.lower().strip()
    if low in EXACT_NOISE_VALUES:
        return True
    if len(set(candidate)) <= 3 and len(candidate) >= 12:
        return True
    return False


def scan_js_content(content: str, source: str = "inline.js") -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    endpoints: List[str] = []

    lines = content.splitlines()
    for line_no, line in enumerate(lines, start=1):
        for label, pattern in SECRET_PATTERNS.items():
            for match in pattern.finditer(line):
                matched_val = match.group(1) if match.lastindex else match.group(0)
                if _is_likely_noise(matched_val):
                    continue
                redacted = (
                    f"{matched_val[:6]}...{matched_val[-4:]}"
                    if len(matched_val) > 12
                    else "***"
                )
                findings.append({
                    "type": label,
                    "source": source,
                    "line": line_no,
                    "redacted_match": redacted,
                    "entropy": round(shannon_entropy(matched_val), 2),
                })

        for ep_match in ENDPOINT_PATTERN.finditer(line):
            ep = ep_match.group(1)
            if ep not in endpoints:
                endpoints.append(ep)

    return {
        "source": source,
        "secrets_found": len(findings),
        "endpoints_found": len(endpoints),
        "findings": findings,
        "endpoints": endpoints[:100],
    }


def fetch_js_url(url: str, timeout: int = 10) -> Optional[str]:
    req = Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) THW-VAPT/1.0",
            "Accept": "*/*",
        },
    )
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read(2 * 1024 * 1024)
            return raw.decode("utf-8", errors="replace")
    except (URLError, HTTPError, TimeoutError, ValueError):
        return None


def extract_js_urls_from_html(html: str, base_url: str) -> List[str]:
    script_srcs = re.findall(r"""<script[^>]+src=["']([^"']+)["']""", html, flags=re.IGNORECASE)
    urls: List[str] = []
    for src in script_srcs:
        full_url = urljoin(base_url, src)
        parsed = urlparse(full_url)
        if parsed.scheme in ("http", "https") and full_url not in urls:
            urls.append(full_url)
    return urls


def scan_urls(urls: List[str], timeout: int = 10) -> Dict[str, Any]:
    results = []
    total_secrets = 0
    all_endpoints = set()

    for url in urls:
        js_text = fetch_js_url(url, timeout=timeout)
        if js_text is None:
            results.append({
                "source": url,
                "status": "fetch_failed",
                "secrets_found": 0,
                "endpoints_found": 0,
                "findings": [],
                "endpoints": [],
            })
            continue

        scanned = scan_js_content(js_text, source=url)
        scanned["status"] = "ok"
        total_secrets += scanned["secrets_found"]
        all_endpoints.update(scanned["endpoints"])
        results.append(scanned)

    return {
        "scanned_targets": len(urls),
        "total_secrets": total_secrets,
        "unique_endpoints": sorted(all_endpoints),
        "results": results,
    }


def save_scan_report(report: Dict[str, Any], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return output_path


if __name__ == "__main__":
    sample_js = """
    const config = {
        apiUrl: "/api/v1/auth/login",
        googleKey: "AIzaSyExampleFakeKeyForLocalSelfTest123456",
        githubToken: "ghp_ExampleFakeTokenStringForTesting1234567890"
    };
    """
    test_out = scan_js_content(sample_js, source="sample_test.js")
    print(json.dumps(test_out, indent=2))

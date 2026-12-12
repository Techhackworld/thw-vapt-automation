import re
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError


COMMON_PROBE_PARAMS = [
    "id", "page", "view", "tab", "q", "search", "query",
    "next", "url", "redirect", "return", "callback", "file",
]

SAFE_MARKER = "thwprobe9472"

ERROR_INDICATORS = [
    "sql syntax", "mysql_fetch", "ora-0", "postgresql",
    "sqlite3", "traceback (most recent call last)",
    "unhandled exception", "fatal error", "syntax error",
]


def _http_get(url: str, timeout: int = 8) -> Optional[Dict[str, Any]]:
    req = Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) THW-VAPT-ParamTester/1.0",
            "Accept": "text/html,application/xhtml+xml,application/json,*/*;q=0.8",
        },
    )
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read(512 * 1024)
            text = raw.decode("utf-8", errors="replace")
            return {
                "status": getattr(resp, "status", 200),
                "body": text,
                "length": len(raw),
            }
    except HTTPError as err:
        try:
            raw = err.read(256 * 1024)
            text = raw.decode("utf-8", errors="replace")
        except Exception:
            raw, text = b"", ""
        return {
            "status": err.code,
            "body": text,
            "length": len(raw),
        }
    except (URLError, TimeoutError, ValueError):
        return None


def _replace_param(url: str, param_name: str, new_value: str) -> str:
    parts = urlsplit(url)
    query_items = dict(parse_qsl(parts.query, keep_blank_values=True))
    query_items[param_name] = new_value
    new_query = urlencode(query_items)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, ""))


def test_url_parameters(
    url: str,
    extra_params: Optional[List[str]] = None,
    max_params: int = 8,
    timeout: int = 8,
) -> Dict[str, Any]:
    parts = urlsplit(url)
    existing_keys = [k for k, _ in parse_qsl(parts.query, keep_blank_values=True)]

    candidates: List[str] = []
    for k in existing_keys + list(extra_params or []) + COMMON_PROBE_PARAMS:
        if k and k not in candidates:
            candidates.append(k)
        if len(candidates) >= max_params:
            break

    baseline = _http_get(url, timeout=timeout)
    if baseline is None:
        return {"url": url, "status": "unreachable", "findings": []}

    findings: List[Dict[str, Any]] = []
    base_len = baseline["length"]
    base_status = baseline["status"]

    for param in candidates:
        probe_url = _replace_param(url, param, SAFE_MARKER)
        res = _http_get(probe_url, timeout=timeout)
        if res is None:
            continue

        body_low = res["body"].lower()
        reflected = SAFE_MARKER.lower() in body_low
        status_changed = res["status"] != base_status
        len_delta = abs(res["length"] - base_len)
        significant_delta = len_delta >= max(250, int(base_len * 0.25)) if base_len else res["length"] > 0

        matched_errors = [err for err in ERROR_INDICATORS if err in body_low]

        reasons: List[str] = []
        severity = "low"

        if matched_errors:
            reasons.append(f"error_indicators={','.join(matched_errors[:3])}")
            severity = "high"

        if reflected:
            reasons.append("safe_marker_reflected")
            if severity != "high":
                severity = "medium"

        if status_changed:
            reasons.append(f"status:{base_status}->{res['status']}")
            if severity == "low":
                severity = "medium"

        if significant_delta:
            reasons.append(f"body_len_delta={len_delta}")

        if reasons:
            findings.append({
                "param": param,
                "probe_url": probe_url,
                "severity": severity,
                "reasons": reasons,
            })

    return {
        "url": url,
        "status": "ok",
        "tested_params": candidates,
        "findings": findings,
    }


if __name__ == "__main__":
    sample_test = test_url_parameters("https://example.com/?page=1", max_params=3, timeout=5)
    print("Self-test status:", sample_test.get("status"), "| Tested:", sample_test.get("tested_params"))

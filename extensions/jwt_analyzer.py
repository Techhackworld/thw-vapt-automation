import base64
import json
import re
import time
from typing import Any, Dict, List


JWT_REGEX = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\b")


def _b64url_decode_json(segment: str) -> Dict[str, Any]:
    padded = segment + "=" * ((4 - len(segment) % 4) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    parsed = json.loads(raw.decode("utf-8", errors="replace"))
    if isinstance(parsed, dict):
        return parsed
    return {"_raw": parsed}


def analyze_jwt(token: str, now_ts: int | None = None) -> Dict[str, Any]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {"valid_format": False, "error": "JWT must contain 3 dot-separated segments"}

    header_b64, payload_b64, signature_b64 = parts
    try:
        header = _b64url_decode_json(header_b64)
        payload = _b64url_decode_json(payload_b64)
    except Exception as exc:
        return {"valid_format": False, "error": f"Failed to decode JWT segments: {exc}"}

    now = int(time.time()) if now_ts is None else int(now_ts)
    alg = str(header.get("alg", "")).strip()
    issues: List[str] = []

    if not alg or alg.lower() == "none":
        issues.append("CRITICAL: Algorithm is 'none' or missing (signature bypass risk)")
    elif alg.startswith("HS"):
        issues.append(f"INFO: Symmetric HMAC algorithm ({alg}) - verify secret strength")

    exp = payload.get("exp")
    expired = False
    if isinstance(exp, (int, float)):
        if int(exp) < now:
            expired = True
            issues.append("INFO: Token is expired (exp is in the past)")
    else:
        issues.append("LOW: Missing 'exp' claim (token does not declare expiration)")

    if "iat" not in payload:
        issues.append("LOW: Missing 'iat' (issued-at) claim")

    if not signature_b64:
        issues.append("HIGH: Empty signature segment")

    return {
        "valid_format": True,
        "alg": alg or "unknown",
        "typ": header.get("typ", "unknown"),
        "expired": expired,
        "header": header,
        "payload": payload,
        "signature_present": bool(signature_b64),
        "issues": issues,
    }


def scan_text_for_jwts(text: str) -> List[Dict[str, Any]]:
    seen = set()
    results: List[Dict[str, Any]] = []
    for match in JWT_REGEX.finditer(text or ""):
        tok = match.group(0)
        if tok in seen:
            continue
        seen.add(tok)
        info = analyze_jwt(tok)
        info["token_preview"] = f"{tok[:14]}...{tok[-10:]}" if len(tok) > 26 else tok
        results.append(info)
    return results


if __name__ == "__main__":
    # Sample unsigned JWT (header: {"alg":"none","typ":"JWT"}, payload: {"sub":"user1","role":"admin"})
    sample_none_jwt = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyMSIsInJvbGUiOiJhZG1pbiJ9."
    print(json.dumps(analyze_jwt(sample_none_jwt), indent=2))

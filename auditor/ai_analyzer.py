# [THW-LOG-REDACT-P12]
import re as _re_redact

def _redact_secret(msg) -> str:
    s = str(msg or '')
    s = _re_redact.sub(r'(key=)[^&\s"\'\']+', r'\1[REDACTED]', s, flags=_re_redact.I)
    s = _re_redact.sub(r'(Bearer\s+)[A-Za-z0-9._-]+', r'\1[REDACTED]', s, flags=_re_redact.I)
    return s

import json
import os
from typing import Dict, List
import requests


def _call_gemini_optional(prompt: str) -> str:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return ""
    try:
        r = requests.post(
            f"https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key={api_key}",
            json={"contents": [{"parts": [{"text": prompt}]}]},
            timeout=15,
        )
        if r.status_code == 200:
            data = r.json()
            return data["candidates"][0]["content"]["parts"][0]["text"].strip()
    except Exception:
        pass
    return ""


def analyze_attack_chains(report: Dict, business_type: str = "SaaS") -> Dict:
    findings = [f for f in report.get("findings", []) if f.get("status", "Confirmed") != "False Positive"]
    titles_blob = " | ".join(f"{f.get('module')}: {f.get('title')}" for f in findings).lower()

    chains: List[Dict] = []

    if ("cors" in titles_blob or "csp" in titles_blob) and ("cookie" in titles_blob or "httponly" in titles_blob or "samesite" in titles_blob):
        chains.append({
            "name": "Cross-Origin Session Hijacking Chain",
            "severity": "Critical",
            "steps": [
                "Weak CSP or permissive CORS allows untrusted script execution or cross-origin reads.",
                "Missing HttpOnly / SameSite cookie protections expose session identifiers.",
                "Attacker chains both to hijack authenticated user/admin sessions.",
            ],
            "impact": "Full account takeover without needing user passwords.",
        })

    if ("exposed" in titles_blob or "directory fuzzing" in titles_blob or "js secrets" in titles_blob) and ("waf" in titles_blob or "rate" in titles_blob):
        chains.append({
            "name": "Credential & Infrastructure Compromise Chain",
            "severity": "Critical",
            "steps": [
                "Exposed config files (.env/.git), sensitive paths, or JS secrets leak internal credentials.",
                "Lack of WAF or rate-limiting permits unrestricted automated exploitation.",
                "Attacker pivots directly into backend APIs or cloud infrastructure.",
            ],
            "impact": "Direct database breach, cloud billing abuse, and compliance violation.",
        })

    if ("tls" in titles_blob or "hsts" in titles_blob) and ("cookie" in titles_blob or "secure" in titles_blob):
        chains.append({
            "name": "Network Downgrade & Credential Interception (MITM)",
            "severity": "High",
            "steps": [
                "Missing HSTS or weak TLS permits protocol downgrade on untrusted Wi-Fi networks.",
                "Cookies without the Secure flag transmit over plaintext HTTP.",
                "Passive network attacker captures live login sessions.",
            ],
            "impact": "Customer credential theft on public/corporate networks.",
        })

    if ("dns" in titles_blob or "dmarc" in titles_blob or "spf" in titles_blob) and ("takeover" in titles_blob or "subdomain" in titles_blob or "clickjacking" in titles_blob or "x-frame" in titles_blob):
        chains.append({
            "name": "Brand Impersonation & Targeted Phishing Chain",
            "severity": "High",
            "steps": [
                "Missing DMARC/SPF allows spoofing official company emails.",
                "Missing X-Frame-Options or dangling subdomains host convincing phishing overlays.",
                "Customers or employees submit credentials or authorize fraudulent payments.",
            ],
            "impact": "Financial fraud and severe brand trust erosion.",
        })

    if not chains and findings:
        chains.append({
            "name": "Defense-in-Depth Hardening Gap",
            "severity": "Medium",
            "steps": [
                f"Detected {len(findings)} posture gap(s) across {report.get('target')}.",
                "While no multi-step critical chain was auto-correlated, missing headers and library hygiene lower attacker effort.",
            ],
            "impact": "Increased reconnaissance exposure and audit friction.",
        })

    biz_context = {
        "E-commerce": "protecting checkout pages, customer PII, payment gateway compliance (PCI-DSS), and preventing Magecart script skimming",
        "Fintech": "meeting strict CERT-In/RBI audit expectations, safeguarding transaction integrity, and preventing account takeover",
        "SaaS": "maintaining multi-tenant data isolation, passing enterprise vendor security reviews, and protecting API tokens",
        "Healthcare": "ensuring sensitive patient data confidentiality under DPDP Act 2023 and preventing unauthorized record exposure",
    }.get(business_type, "protecting customer trust, uptime, and regulatory compliance")

    s = report.get("summary", {})
    default_brief = (
        f"Executive Security Brief ({business_type}): The assessment of {report.get('target')} achieved a posture grade of "
        f"{report.get('grade')} ({report.get('score')}/100) with {s.get('Critical',0)} Critical and {s.get('High',0)} High issues. "
        f"For a {business_type} organization focused on {biz_context}, immediate priority should be closing the top correlated attack chains "
        f"and deploying the generated server hardening configuration before the next release cycle."
    )

    ai_brief = _call_gemini_optional(
        f"Write a concise 4-sentence executive security brief for a {business_type} CEO based on this VAPT summary: "
        f"Target={report.get('target')}, Grade={report.get('grade')}, Score={report.get('score')}/100, "
        f"Summary={json.dumps(s)}, Top Findings={[f['title'] for f in findings[:8]]}."
    )

    return {
        "business_type": business_type,
        "ai_powered": bool(ai_brief),
        "executive_brief": ai_brief or default_brief,
        "attack_chains": chains,
    }


def generate_framework_patch(stack: str, report: Dict) -> Dict:
    target = report.get("target", "your-app")
    stack_key = stack.strip().lower()

    patches = {
        "nextjs": {
            "filename": "next.config.mjs",
            "code": f"""// Auto-generated Techhackworld Security Patch for {target}
const securityHeaders = [
  {{ key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains; preload' }},
  {{ key: 'X-Frame-Options', value: 'DENY' }},
  {{ key: 'X-Content-Type-Options', value: 'nosniff' }},
  {{ key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' }},
  {{ key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' }},
  {{ key: 'Content-Security-Policy', value: "default-src 'self'; object-src 'none'; frame-ancestors 'none';" }},
];

export default {{
  poweredByHeader: false,
  async headers() {{
    return [{{ source: '/(.*)', headers: securityHeaders }}];
  }},
}};""",
        },
        "express": {
            "filename": "middleware/security.js",
            "code": f"""// Auto-generated Techhackworld Security Patch for {target}
// npm install helmet cors express-rate-limit
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

module.exports = function applySecurity(app) {{
  app.disable('x-powered-by');
  app.use(helmet({{
    hsts: {{ maxAge: 31536000, includeSubDomains: true, preload: true }},
    frameguard: {{ action: 'deny' }},
    contentSecurityPolicy: {{
      directives: {{ defaultSrc: ["'self'"], objectSrc: ["'none'"], frameAncestors: ["'none'"] }},
    }},
  }}));
  app.use('/api/', rateLimit({{ windowMs: 15 * 60 * 1000, max: 100 }}));
}};""",
        },
        "django": {
            "filename": "settings_security.py",
            "code": f"""# Auto-generated Techhackworld Security Patch for {target}
DEBUG = False
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = 'DENY'
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'
CSRF_COOKIE_SECURE = True
CSRF_COOKIE_HTTPONLY = True""",
        },
        "laravel": {
            "filename": "app/Http/Middleware/SecurityHeaders.php",
            "code": f"""<?php
// Auto-generated Techhackworld Security Patch for {target}
namespace App\\Http\\Middleware;
use Closure;

class SecurityHeaders {{
    public function handle($request, Closure$next) {{
        $response =$next($request);$response->headers->set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
        $response->headers->set('X-Frame-Options', 'DENY');$response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('Referrer-Policy', 'strict-origin-when-cross-origin');$response->headers->remove('X-Powered-By');
        return $response;
    }}
}}""",
        },
    }

    chosen = patches.get(stack_key, patches["express"])
    return {"stack": stack_key, **chosen}


# [THW-LIVE-GEMINI-WRAPPER]
_orig_analyze_attack_chains = analyze_attack_chains

def analyze_attack_chains(report: dict, business_type: str = "SaaS") -> dict:
    import json, os, re
    import requests

    api_key = (os.getenv("GEMINI_API_KEY") or "").strip()
    if not api_key or api_key == "YOUR_GEMINI_API_KEY_HERE":
        return _orig_analyze_attack_chains(report, business_type=business_type)

    model = (os.getenv("GEMINI_MODEL") or "gemini-3.5-flash-lite").strip()
    target = report.get("target") or report.get("url") or "target-app"
    findings = [
        f for f in (report.get("findings") or [])
        if isinstance(f, dict) and f.get("status", "Confirmed") != "False Positive"
    ]
    compact = [
        {
            "severity": f.get("severity", "Info"),
            "module": f.get("module", ""),
            "title": f.get("title", ""),
            "url": f.get("url", target),
            "cwe": f.get("cwe", ""),
            "evidence": str(f.get("evidence") or "")[:220],
        }
        for f in findings[:25]
    ]

    prompt = (
        f"You are a senior VAPT security analyst auditing {target} (Industry: {business_type}).\n"
        f"Analyze these confirmed findings and return ONLY valid JSON with this exact schema:\n"
        f'{{"executive_brief": "3-4 sentence CISO/client-ready risk summary tailored to {business_type}", '
        f'"attack_chains": [{{"name": "Chain title", "severity": "Critical|High|Medium|Low", '
        f'"steps": ["Step 1 with exact URL/finding", "Step 2", "Step 3"], '
        f'"impact": "Concrete business impact"}}]}}'
        f"\nFindings JSON:\n{json.dumps(compact, ensure_ascii=False)}"
    )

    try:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
        payload = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {
                "temperature": 0.2,
                "responseMimeType": "application/json",
            },
        }
        r = requests.post(url, json=payload, timeout=25)
        r.raise_for_status()
        data = r.json()
        raw_text = (
            data.get("candidates", [{}])[0]
            .get("content", {})
            .get("parts", [{}])[0]
            .get("text", "")
            .strip()
        )
        raw_text = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text).strip()
        parsed = json.loads(raw_text)

        brief = str(parsed.get("executive_brief") or "").strip()
        chains = parsed.get("attack_chains") if isinstance(parsed.get("attack_chains"), list) else []
        if brief:
            return {
                "business_type": business_type,
                "ai_powered": True,
                "model": model,
                "executive_brief": brief,
                "attack_chains": chains,
            }
    except Exception as exc:
        print(f"[THW-GEMINI] Fallback to Smart Correlator: {_redact_secret(exc)}", flush=True)

    return _orig_analyze_attack_chains(report, business_type=business_type)


# [THW-GEMINI-5-FEATURES]
def _thw_gemini_json(prompt: str, timeout: int = 20):
    import json, os, re, requests
    api_key = (os.getenv("GEMINI_API_KEY") or "").strip()
    if not api_key or api_key == "YOUR_GEMINI_API_KEY_HERE":
        return None
    model = (os.getenv("GEMINI_MODEL") or "gemini-3.5-flash-lite").strip()
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
    }
    try:
        r = requests.post(url, json=payload, timeout=timeout)
        r.raise_for_status()
        txt = (
            r.json().get("candidates", [{}])[0]
            .get("content", {}).get("parts", [{}])[0]
            .get("text", "").strip()
        )
        txt = re.sub(r"^```(?:json)?\s*|\s*```$", "", txt).strip()
        return json.loads(txt)
    except Exception as exc:
        print(f"[THW-GEMINI-5] Fallback: {_redact_secret(exc)}", flush=True)
        return None


def ai_triage_findings(findings: list) -> dict:
    import json
    compact = [
        {"idx": i, "title": f.get("title", ""), "severity": f.get("severity", ""), "url": f.get("url", ""), "evidence": str(f.get("evidence") or "")[:200]}
        for i, f in enumerate(findings[:20]) if isinstance(f, dict)
    ]
    prompt = (
        "You are a defensive security auditor. Review these scan findings for likely false positives.\n"
        'Return ONLY JSON: {"triaged": [{"idx": 0, "verdict": "Confirmed|Likely False Positive", "reason": "short reason"}]}\n'
        f"Findings: {json.dumps(compact, ensure_ascii=False)}"
    )
    res = _thw_gemini_json(prompt)
    if isinstance(res, dict) and isinstance(res.get("triaged"), list):
        return {"ai_powered": True, "triaged": res["triaged"]}
    return {"ai_powered": False, "triaged": [{"idx": c["idx"], "verdict": "Confirmed", "reason": "Offline mode (no Gemini key)"} for c in compact]}


def ai_suggest_posture_paths(headers_text: str, html_snippet: str = "") -> dict:
    prompt = (
        "Based on these HTTP response headers and HTML snippet, identify the web tech stack and list up to 15 standard configuration/posture paths "
        "an administrator should verify are NOT publicly exposed (e.g., /.env, /robots.txt, /health).\n"
        'Return ONLY JSON: {"stack": "detected stack", "paths": ["/path1", "/path2"]}\n'
        f"Headers: {headers_text[:1000]}\nHTML: {html_snippet[:800]}"
    )
    res = _thw_gemini_json(prompt)
    if isinstance(res, dict) and isinstance(res.get("paths"), list):
        clean_paths = [str(x).strip() for x in res["paths"][:20] if str(x).strip().startswith("/")]
        return {"ai_powered": True, "stack": str(res.get("stack") or "Unknown"), "paths": clean_paths}
    return {"ai_powered": False, "stack": "Generic Web", "paths": ["/.env", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/health"]}


def ai_analyze_http_response(url: str, status: int, headers_text: str, body_text: str) -> dict:
    prompt = (
        f"You are a web security auditor reviewing an HTTP response from {url} (HTTP {status}).\n"
        "Identify missing security headers, server version/info leaks, cookie flags, or misconfigurations.\n"
        'Return ONLY JSON: {"summary": "2-sentence overview", "issues": ["issue 1", "issue 2"], "recommendations": ["fix 1", "fix 2"]}\n'
        f"Headers:\n{headers_text[:1500]}\nBody snippet:\n{body_text[:1500]}"
    )
    res = _thw_gemini_json(prompt)
    if isinstance(res, dict) and res.get("summary"):
        return {"ai_powered": True, **res}
    return {
        "ai_powered": False,
        "summary": "Offline check: configure Gemini API Key in the top bar for deep AI response inspection.",
        "issues": ["Check X-Powered-By / Server version headers", "Verify Content-Security-Policy & HSTS"],
        "recommendations": ["Hide server version banners", "Add strict security headers at reverse proxy"],
    }


def ai_generate_patch(title: str, url: str, evidence: str, stack: str = "Nginx / Linux") -> dict:
    prompt = (
        f"Generate a concise, copy-paste defensive remediation config/code fix for this web security finding.\n"
        f"Finding: {title}\nURL: {url}\nStack: {stack}\nEvidence: {evidence[:300]}\n"
        'Return ONLY JSON: {"stack": "...", "explanation": "short fix summary", "patch_code": "exact config or code snippet"}'
    )
    res = _thw_gemini_json(prompt)
    if isinstance(res, dict) and res.get("patch_code"):
        return {"ai_powered": True, **res}
    return {
        "ai_powered": False,
        "stack": stack,
        "explanation": "Add Gemini API Key to generate stack-specific remediation patches.",
        "patch_code": "# Example Nginx security headers\nadd_header X-Frame-Options SAMEORIGIN always;\nadd_header X-Content-Type-Options nosniff always;",
    }


def ai_pdf_executive_summary(report: dict) -> dict:
    import json
    target = report.get("target") or report.get("url") or "Target Application"
    summary = report.get("summary") or {}
    prompt = (
        f"Write a client-ready executive summary and 30-day remediation roadmap for {target}.\n"
        f"Severity counts: {json.dumps(summary)}\n"
        'Return ONLY JSON: {"executive_summary": "3 sentences", "roadmap_30d": ["Week 1: ...", "Week 2: ...", "Week 3-4: ..."]}'
    )
    res = _thw_gemini_json(prompt)
    if isinstance(res, dict) and res.get("executive_summary"):
        return {"ai_powered": True, **res}
    return {
        "ai_powered": False,
        "executive_summary": f"Security posture audit completed for {target}. Prioritize High/Critical findings first, followed by security header hardening.",
        "roadmap_30d": ["Week 1: Patch Critical/High issues & exposed configs", "Week 2: Harden headers, cookies & CSRF controls", "Week 3-4: Re-scan and schedule recurring audits"],
    }


# [THW-UNIVERSAL-AI-ENGINE]
def _thw_universal_ai_json(prompt: str, timeout: int = 25):
    """Calls Gemini, OpenAI, Anthropic, Groq, OpenRouter, or any Custom OpenAI-compatible API and returns parsed JSON."""
    import json, os, re, requests

    provider = (os.getenv("AI_PROVIDER") or "gemini").strip().lower()
    api_key = (os.getenv("AI_API_KEY") or os.getenv("GEMINI_API_KEY") or "").strip()
    if not api_key or api_key == "YOUR_GEMINI_API_KEY_HERE":
        return None

    defaults = {
        "gemini": ("gemini-3.5-flash-lite", ""),
        "openai": ("gpt-4o-mini", "https://api.openai.com/v1/chat/completions"),
        "groq": ("llama-3.3-70b-versatile", "https://api.groq.com/openai/v1/chat/completions"),
        "openrouter": ("openai/gpt-4o-mini", "https://openrouter.ai/api/v1/chat/completions"),
        "anthropic": ("claude-3-5-sonnet-latest", "https://api.anthropic.com/v1/messages"),
        "custom": ("gpt-4o-mini", ""),
    }
    def_model, def_url = defaults.get(provider, defaults["openai"])
    model = (os.getenv("AI_MODEL") or os.getenv("GEMINI_MODEL") or def_model).strip()
    base_url = (os.getenv("AI_BASE_URL") or def_url).strip()

    try:
        raw_text = ""
        if provider == "gemini":
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
            payload = {
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
            }
            r = requests.post(url, json=payload, timeout=timeout)
            r.raise_for_status()
            raw_text = (
                r.json().get("candidates", [{}])[0]
                .get("content", {}).get("parts", [{}])[0]
                .get("text", "").strip()
            )
        elif provider == "anthropic":
            url = base_url or "https://api.anthropic.com/v1/messages"
            headers = {
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            }
            payload = {
                "model": model,
                "max_tokens": 1500,
                "temperature": 0.2,
                "messages": [{"role": "user", "content": prompt + "\nReturn ONLY valid JSON."}],
            }
            r = requests.post(url, headers=headers, json=payload, timeout=timeout)
            r.raise_for_status()
            parts = r.json().get("content") or []
            raw_text = "".join(p.get("text", "") for p in parts if isinstance(p, dict)).strip()
        else:
            # OpenAI, Groq, OpenRouter, or Custom OpenAI-compatible endpoint
            url = base_url or "https://api.openai.com/v1/chat/completions"
            if url.endswith("/v1"):
                url = url + "/chat/completions"
            headers = {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            }
            payload = {
                "model": model,
                "temperature": 0.2,
                "messages": [
                    {"role": "system", "content": "You are a security auditor. Always respond with valid JSON only."},
                    {"role": "user", "content": prompt},
                ],
            }
            r = requests.post(url, headers=headers, json=payload, timeout=timeout)
            r.raise_for_status()
            raw_text = (
                r.json().get("choices", [{}])[0]
                .get("message", {}).get("content", "").strip()
            )

        raw_text = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text).strip()
        return json.loads(raw_text)
    except Exception as exc:
        print(f"[THW-UNIVERSAL-AI] ({provider}) Fallback: {_redact_secret(exc)}", flush=True)
        return None


# Override _thw_gemini_json and analyze_attack_chains to use universal AI engine
_thw_gemini_json = _thw_universal_ai_json
_prev_analyze_attack_chains = analyze_attack_chains

def analyze_attack_chains(report: dict, business_type: str = "SaaS") -> dict:
    import json, os
    api_key = (os.getenv("AI_API_KEY") or os.getenv("GEMINI_API_KEY") or "").strip()
    if not api_key or api_key == "YOUR_GEMINI_API_KEY_HERE":
        return _orig_analyze_attack_chains(report, business_type=business_type)

    provider = (os.getenv("AI_PROVIDER") or "gemini").strip().lower()
    model = (os.getenv("AI_MODEL") or os.getenv("GEMINI_MODEL") or "gemini-3.5-flash-lite").strip()
    target = report.get("target") or report.get("url") or "target-app"
    findings = [
        f for f in (report.get("findings") or [])
        if isinstance(f, dict) and f.get("status", "Confirmed") != "False Positive"
    ]
    compact = [
        {
            "severity": f.get("severity", "Info"),
            "module": f.get("module", ""),
            "title": f.get("title", ""),
            "url": f.get("url", target),
            "cwe": f.get("cwe", ""),
            "evidence": str(f.get("evidence") or "")[:220],
        }
        for f in findings[:25]
    ]
    prompt = (
        f"You are a senior VAPT security analyst auditing {target} (Industry: {business_type}).\n"
        f"Analyze these confirmed findings and return ONLY valid JSON with this exact schema:\n"
        f'{{"executive_brief": "3-4 sentence CISO/client-ready risk summary tailored to {business_type}", '
        f'"attack_chains": [{{"name": "Chain title", "severity": "Critical|High|Medium|Low", '
        f'"steps": ["Step 1 with exact URL/finding", "Step 2", "Step 3"], '
        f'"impact": "Concrete business impact"}}]}}'
        f"\nFindings JSON:\n{json.dumps(compact, ensure_ascii=False)}"
    )
    parsed = _thw_universal_ai_json(prompt, timeout=25)
    if isinstance(parsed, dict) and str(parsed.get("executive_brief") or "").strip():
        return {
            "business_type": business_type,
            "ai_powered": True,
            "provider": provider,
            "model": model,
            "executive_brief": str(parsed.get("executive_brief")).strip(),
            "attack_chains": parsed.get("attack_chains") if isinstance(parsed.get("attack_chains"), list) else [],
        }
    return _orig_analyze_attack_chains(report, business_type=business_type)


# [THW-PER-USER-AI-ISOLATION]
from contextvars import ContextVar as _ContextVar

_THW_REQ_AI_CFG = _ContextVar("_thw_req_ai_cfg", default=None)

def set_request_ai_config(cfg):
    """Sets per-request (per-user) AI config so keys never leak across users."""
    _THW_REQ_AI_CFG.set(cfg if isinstance(cfg, dict) else None)

def get_request_ai_config():
    cfg = _THW_REQ_AI_CFG.get()
    return cfg if isinstance(cfg, dict) else {}

def _thw_universal_ai_json(prompt: str, timeout: int = 25):
    """Calls the current user's configured AI provider only (strict per-user isolation)."""
    import json, re, requests

    cfg = get_request_ai_config()
    api_key = str(cfg.get("api_key") or "").strip()
    if not api_key:
        return None

    provider = str(cfg.get("provider") or "gemini").strip().lower()
    defaults = {
        "gemini": ("gemini-3.5-flash-lite", ""),
        "openai": ("gpt-4o-mini", "https://api.openai.com/v1/chat/completions"),
        "groq": ("llama-3.3-70b-versatile", "https://api.groq.com/openai/v1/chat/completions"),
        "openrouter": ("openai/gpt-4o-mini", "https://openrouter.ai/api/v1/chat/completions"),
        "anthropic": ("claude-3-5-sonnet-latest", "https://api.anthropic.com/v1/messages"),
        "custom": ("gpt-4o-mini", ""),
    }
    def_model, def_url = defaults.get(provider, defaults["openai"])
    model = str(cfg.get("model") or def_model).strip()
    base_url = str(cfg.get("base_url") or def_url).strip()

    try:
        raw_text = ""
        if provider == "gemini":
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
            payload = {
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
            }
            r = requests.post(url, json=payload, timeout=timeout)
            r.raise_for_status()
            raw_text = (
                r.json().get("candidates", [{}])[0]
                .get("content", {}).get("parts", [{}])[0]
                .get("text", "").strip()
            )
        elif provider == "anthropic":
            url = base_url or "https://api.anthropic.com/v1/messages"
            headers = {
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            }
            payload = {
                "model": model,
                "max_tokens": 1500,
                "temperature": 0.2,
                "messages": [{"role": "user", "content": prompt + "\nReturn ONLY valid JSON."}],
            }
            r = requests.post(url, headers=headers, json=payload, timeout=timeout)
            r.raise_for_status()
            parts = r.json().get("content") or []
            raw_text = "".join(p.get("text", "") for p in parts if isinstance(p, dict)).strip()
        else:
            url = base_url or "https://api.openai.com/v1/chat/completions"
            if url.endswith("/v1"):
                url = url + "/chat/completions"
            headers = {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            }
            payload = {
                "model": model,
                "temperature": 0.2,
                "messages": [
                    {"role": "system", "content": "You are a security auditor. Always respond with valid JSON only."},
                    {"role": "user", "content": prompt},
                ],
            }
            r = requests.post(url, headers=headers, json=payload, timeout=timeout)
            r.raise_for_status()
            raw_text = (
                r.json().get("choices", [{}])[0]
                .get("message", {}).get("content", "").strip()
            )

        raw_text = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text).strip()
        return json.loads(raw_text)
    except Exception as exc:
        print(f"[THW-PER-USER-AI] ({provider}) Fallback: {_redact_secret(exc)}", flush=True)
        return None

_thw_gemini_json = _thw_universal_ai_json

def analyze_attack_chains(report: dict, business_type: str = "SaaS") -> dict:
    import json
    cfg = get_request_ai_config()
    api_key = str(cfg.get("api_key") or "").strip()
    if not api_key:
        return _orig_analyze_attack_chains(report, business_type=business_type)

    provider = str(cfg.get("provider") or "gemini").strip().lower()
    model = str(cfg.get("model") or "gemini-3.5-flash-lite").strip()
    target = report.get("target") or report.get("url") or "target-app"
    findings = [
        f for f in (report.get("findings") or [])
        if isinstance(f, dict) and f.get("status", "Confirmed") != "False Positive"
    ]
    compact = [
        {
            "severity": f.get("severity", "Info"),
            "module": f.get("module", ""),
            "title": f.get("title", ""),
            "url": f.get("url", target),
            "cwe": f.get("cwe", ""),
            "evidence": str(f.get("evidence") or "")[:220],
        }
        for f in findings[:25]
    ]
    prompt = (
        f"You are a senior VAPT security analyst auditing {target} (Industry: {business_type}).\n"
        f"Analyze these confirmed findings and return ONLY valid JSON with this exact schema:\n"
        f'{{"executive_brief": "3-4 sentence CISO/client-ready risk summary tailored to {business_type}", '
        f'"attack_chains": [{{"name": "Chain title", "severity": "Critical|High|Medium|Low", '
        f'"steps": ["Step 1 with exact URL/finding", "Step 2", "Step 3"], '
        f'"impact": "Concrete business impact"}}]}}'
        f"\nFindings JSON:\n{json.dumps(compact, ensure_ascii=False)}"
    )
    parsed = _thw_universal_ai_json(prompt, timeout=25)
    if isinstance(parsed, dict) and str(parsed.get("executive_brief") or "").strip():
        return {
            "business_type": business_type,
            "ai_powered": True,
            "provider": provider,
            "model": model,
            "executive_brief": str(parsed.get("executive_brief")).strip(),
            "attack_chains": parsed.get("attack_chains") if isinstance(parsed.get("attack_chains"), list) else [],
        }
    return _orig_analyze_attack_chains(report, business_type=business_type)

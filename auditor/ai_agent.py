import os
"""
Techhackworld VAPT - Autonomous AI Security Agent (Phase 1: ReAct Brain)
Observe -> Think -> Act loop using per-user Universal AI Engine.
"""
import json
import re
import threading
import time
import uuid
from urllib.parse import urljoin, urlparse
import requests

from auditor.ai_analyzer import _thw_universal_ai_json, set_request_ai_config
from auditor.agent_brain import lookup_live_cves, recall_lessons, save_lesson  # [THW-AGENT-BRAIN-P2]
from auditor.plugin_sandbox import fetch_github_wordlist, draft_plugin  # [THW-AGENT-SANDBOX-P3]

AGENT_JOBS = {}
_JOBS_LOCK = threading.Lock()


def _norm_url(url: str) -> str:
    u = (url or "").strip()
    if not u:
        return ""
    if not u.startswith(("http://", "https://")):
        u = "https://" + u
    return u



# [THW-AGENT-FIXALL-P6]
def _build_auth_headers(auth_header: str = "") -> dict:
    hdrs = {"User-Agent": "THW-VAPT-Agent/1.0"}
    raw = (auth_header or "").strip()
    if not raw:
        return hdrs
    if raw.lower().startswith("bearer "):
        hdrs["Authorization"] = raw
    elif raw.lower().startswith("authorization:"):
        hdrs["Authorization"] = raw.split(":", 1)[1].strip()
    elif raw.lower().startswith("cookie:"):
        hdrs["Cookie"] = raw.split(":", 1)[1].strip()
    elif "=" in raw and " " not in raw.split("=")[0]:
        hdrs["Cookie"] = raw
    else:
        hdrs["Authorization"] = raw
    return hdrs


def _tool_fetch_page(url: str, auth_header: str = '') -> dict:
    try:
        r = requests.get(url, timeout=12, allow_redirects=True, headers=_build_auth_headers(auth_header))
        body = r.text[:4000]
        title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:120] if title_m else ""
        forms = len(re.findall(r"<form\b", body, re.I))
        scripts = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', body, re.I)[:10]
        hdrs = {k: v for k, v in list(r.headers.items())[:25]}
        return {
            "ok": True,
            "final_url": r.url,
            "status": r.status_code,
            "title": title,
            "server": r.headers.get("Server", ""),
            "powered_by": r.headers.get("X-Powered-By", ""),
            "forms_count": forms,
            "scripts_sample": scripts,
            "headers": hdrs,
            "body_snippet": body[:450],
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _tool_inspect_headers(url: str, auth_header: str = '') -> dict:
    try:
        r = requests.get(url, timeout=10, allow_redirects=True, headers=_build_auth_headers(auth_header))
        h = {k.lower(): v for k, v in r.headers.items()}
        required = [
            "strict-transport-security",
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
            "referrer-policy",
            "permissions-policy",
        ]
        missing = [k for k in required if k not in h]
        leaks = {k: h[k] for k in ("server", "x-powered-by", "x-aspnet-version") if k in h}
        set_cookie = r.headers.get("Set-Cookie", "")
        cookie_issues = []
        if set_cookie:
            if "httponly" not in set_cookie.lower():
                cookie_issues.append("Missing HttpOnly flag")
            if "secure" not in set_cookie.lower():
                cookie_issues.append("Missing Secure flag")
            if "samesite" not in set_cookie.lower():
                cookie_issues.append("Missing SameSite attribute")
        return {
            "ok": True,
            "status": r.status_code,
            "missing_security_headers": missing,
            "version_leaks": leaks,
            "cookie_issues": cookie_issues,
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _tool_probe_paths(base_url: str, paths: list, auth_header: str = '') -> dict:
    base = base_url.rstrip("/") + "/"
    # Soft-404 baseline
    baseline_len = -1
    baseline_status = 404
    try:
        rb = requests.get(urljoin(base, f"thw-nonexistent-{uuid.uuid4().hex[:8]}"), timeout=8, allow_redirects=False)
        baseline_status = rb.status_code
        baseline_len = len(rb.text or "")
    except Exception:
        pass

    hits = []
    for raw_p in (paths or [])[:12]:
        p = str(raw_p).strip()
        if not p.startswith("/"):
            p = "/" + p
        full = urljoin(base, p.lstrip("/"))
        try:
            r = requests.get(full, timeout=7, allow_redirects=False, headers=_build_auth_headers(auth_header))
            if r.status_code in (403, 404, 410, 429, 502, 503):
                continue
            if r.status_code == baseline_status and baseline_len >= 0 and abs(len(r.text or "") - baseline_len) < 80:
                continue
            hits.append({"path": p, "url": full, "status": r.status_code, "length": len(r.text or "")})
        except Exception:
            continue
    return {"ok": True, "checked": min(len(paths or []), 12), "hits": hits}



# [THW-AGENT-PLAYWRIGHT-P4]
def _tool_playwright_inspect(url: str, auth_header: str = '') -> dict:
    """Renders target in headless Chromium via Playwright to capture live DOM forms, JS APIs/XHR, and storage keys."""
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        return {"ok": False, "error": f"Playwright not available: {exc}"}

    api_calls = []
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            extra_h = _build_auth_headers(auth_header)
            extra_h.pop("User-Agent", None)
            ctx = browser.new_context(ignore_https_errors=True, user_agent="THW-VAPT-Agent/1.0", extra_http_headers=extra_h)
            page = ctx.new_page()

            def _on_req(req):
                if req.resource_type in ("xhr", "fetch"):
                    api_calls.append({"method": req.method, "url": req.url[:200]})

            page.on("request", _on_req)
            page.goto(url, wait_until="domcontentloaded", timeout=15000)
            page.wait_for_timeout(1500)

            dom_info = page.evaluate("""() => {
                const forms = Array.from(document.querySelectorAll('form')).slice(0, 10).map(f => ({
                    action: f.getAttribute('action') || '',
                    method: (f.getAttribute('method') || 'GET').toUpperCase(),
                    inputs: Array.from(f.querySelectorAll('input,select,textarea')).map(i => i.name || i.id || i.type).filter(Boolean).slice(0, 10)
                }));
                const links = Array.from(document.querySelectorAll('a[href]')).map(a => a.getAttribute('href')).filter(Boolean).slice(0, 15);
                const lsKeys = Object.keys(window.localStorage || {}).slice(0, 15);
                return { title: document.title || '', forms, links, localStorage_keys: lsKeys };
            }""")
            final_url = page.url
            browser.close()

        return {
            "ok": True,
            "final_url": final_url,
            "title": dom_info.get("title", ""),
            "forms": dom_info.get("forms", []),
            "localStorage_keys": dom_info.get("localStorage_keys", []),
            "xhr_api_calls": api_calls[:20],
            "sample_links": dom_info.get("links", []),
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}



# [THW-FALLBACK-FINDINGS-EXTRACTOR]
def _extract_fallback_findings(history: list, target_url: str) -> list:
    out = []
    seen = set()
    def _add(sev, title, url, ev):
        key = (title, url)
        if key not in seen:
            seen.add(key)
            out.append({"severity": sev, "title": title, "url": url, "evidence": ev})

    for item in (history or []):
        act = item.get("action")
        obs = item.get("observation") or {}
        if not isinstance(obs, dict):
            continue
        if act == "inspect_headers":
            if obs.get("missing_security_headers"):
                _add("Medium", "Missing Security Headers", target_url, ", ".join(obs["missing_security_headers"]))
            if obs.get("version_leaks"):
                _add("Low", "Server Version Disclosure", target_url, json.dumps(obs["version_leaks"]))
            if obs.get("cookie_issues"):
                _add("Medium", "Insecure Cookie Flags", target_url, ", ".join(obs["cookie_issues"]))
        elif act == "probe_paths":
            for h in (obs.get("hits") or []):
                p = str(h.get("path") or "")
                sev = "High" if any(x in p.lower() for x in (".env", ".git", "swagger", "graphql", "wp-config")) else "Low"
                _add(sev, f"Exposed Endpoint: {p}", h.get("url") or target_url, f"HTTP {h.get('status')} ({h.get('length')} bytes)")
        elif act == "lookup_cve":
            for c in (obs.get("cves") or [])[:5]:
                _add("High", f"Potential CVE: {c.get('id')}", target_url, f"{c.get('score')} - {c.get('description','')[:140]}")
    return out



# [THW-KALI-P9-SCOPE-NMAP]
import re as _re
import shutil as _shutil
import subprocess as _subprocess
from urllib.parse import urlparse as _urlparse

def _is_in_scope(candidate_url: str, target_url: str) -> bool:
    try:
        t_host = (_urlparse(target_url).hostname or "").lower()
        c_host = (_urlparse(candidate_url).hostname or "").lower()
        if not t_host or not c_host:
            return False
        if c_host in ("169.254.169.254", "metadata.google.internal"):
            return False
        return c_host == t_host or c_host.endswith("." + t_host)
    except Exception:
        return False

def _tool_kali_nmap_quick(target_url: str) -> dict:
    """Runs Kali's built-in nmap fast open-port scan (-F --open) with strict 15s timeout."""
    nmap_bin = _shutil.which("nmap")
    if not nmap_bin:
        return {"ok": False, "error": "nmap not installed on this system"}
    host = (_urlparse(target_url).hostname or "").strip()
    if not host or not _re.match(r"^[a-zA-Z0-9._-]+$", host):
        return {"ok": False, "error": "Invalid target hostname"}
    try:
        proc = _subprocess.run(
            [nmap_bin, "-F", "--open", "-T4", "--host-timeout", "12s", host],
            capture_output=True, text=True, timeout=15
        )
        ports = [ln.strip() for ln in (proc.stdout or "").splitlines() if "/tcp" in ln and "open" in ln]
        return {"ok": True, "host": host, "open_ports": ports[:25]}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}



# [THW-P10-LIVE-TERM-AUTH]
def _append_terminal_log(job_id: str, line: str):
    with _JOBS_LOCK:
        if job_id in AGENT_JOBS:
            logs = AGENT_JOBS[job_id].setdefault("terminal_logs", [])
            logs.append(f"[{time.strftime('%H:%M:%S')}] {line}")
            if len(logs) > 250:
                del logs[:50]

def _tool_kali_tool_run(job_id: str, tool_name: str, target_url: str) -> dict:
    """Scope-locked Kali tool runner that streams output into the dashboard Live Terminal."""
    allowed = {
        "whatweb": lambda h, u: ["whatweb", "--color=never", "-a", "1", u],
        "nmap": lambda h, u: ["nmap", "-F", "--open", "-T4", "--host-timeout", "12s", h],
        "curl_headers": lambda h, u: ["curl", "-sS", "-I", "--max-time", "10", u],
        "nikto_quick": lambda h, u: ["nikto", "-h", u, "-maxtime", "15s", "-nointeractive"],
        "nuclei_tech": lambda h, u: ["nuclei", "-u", u, "-tags", "tech,misconfig", "-silent", "-timeout", "10"],
        "gobuster_quick": lambda h, u: ["gobuster", "dir", "-u", u, "-w", "/usr/share/wordlists/dirb/small.txt", "-q", "-t", "10", "--timeout", "5s", "-k"],
    }
    tkey = str(tool_name or "").strip().lower()
    if tkey not in allowed:
        return {"ok": False, "error": f"Tool '{tkey}' not in allowlist: {list(allowed.keys())}"}
    host = (_urlparse(target_url).hostname or "").strip()
    if not host or not _re.match(r"^[a-zA-Z0-9._-]+$", host):
        return {"ok": False, "error": "Invalid target host"}
    cmd = allowed[tkey](host, target_url)
    bin_path = _shutil.which(cmd[0])
    if not bin_path:
        _append_terminal_log(job_id, f"$ {' '.join(cmd)} -> [ERROR] {cmd[0]} not installed")
        return {"ok": False, "error": f"{cmd[0]} is not installed on Kali"}
    cmd[0] = bin_path
    _append_terminal_log(job_id, f"$ {' '.join(cmd)}")
    try:
        proc = _subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        out = (proc.stdout or proc.stderr or "").strip()
        for ln in out.splitlines()[:40]:
            _append_terminal_log(job_id, ln)
        return {"ok": True, "tool": tkey, "output_snippet": out[:1500]}
    except Exception as exc:
        _append_terminal_log(job_id, f"[ERROR] {exc}")
        return {"ok": False, "error": str(exc)}

def _tool_request_user_input(job_id: str, prompt_msg: str, field_type: str = "auth", verify_url: str = "") -> dict:
    """Pauses AI Agent, asks operator via Popup, auto-verifies against verify_url (retries on 401/403) until valid or Skipped."""
    import requests as _req
    base_prompt = prompt_msg or "Provide credentials / Cookie / Bearer token for this step"
    attempt = 1
    while attempt <= 5:
        cur_prompt = base_prompt if attempt == 1 else f"[Attempt {attempt} - Previous auth failed (401/403)] {base_prompt}"
        _append_terminal_log(job_id, f"[WAIT] Operator input requested (attempt {attempt}): {cur_prompt}")
        with _JOBS_LOCK:
            if job_id in AGENT_JOBS:
                AGENT_JOBS[job_id]["status"] = "waiting_input"
                AGENT_JOBS[job_id]["input_request"] = {
                    "prompt": cur_prompt,
                    "field_type": field_type,
                    "attempt": attempt,
                    "responded": False,
                    "skipped": False,
                    "value": "",
                }
        waited = 0
        got_resp = False
        while waited < 120:
            time.sleep(1.0)
            waited += 1
            with _JOBS_LOCK:
                job = AGENT_JOBS.get(job_id) or {}
                if job.get("stop_requested"):
                    return {"ok": False, "skipped": True, "note": "Stopped by operator"}
                req = job.get("input_request") or {}
                if req.get("responded"):
                    job["status"] = "running"
                    got_resp = True
                    if req.get("skipped"):
                        _append_terminal_log(job_id, "[INFO] Operator chose to SKIP this step.")
                        return {"ok": True, "skipped": True, "note": "Operator skipped input; proceed to next step."}
                    val = req.get("value", "")
                    break
        if not got_resp:
            with _JOBS_LOCK:
                if job_id in AGENT_JOBS:
                    AGENT_JOBS[job_id]["status"] = "running"
            _append_terminal_log(job_id, "[WARN] Operator input timed out after 120s; skipping step.")
            return {"ok": True, "skipped": True, "note": "Input timed out; proceeding."}

        # Optional auto-verification against verify_url
        if verify_url and val:
            try:
                hdrs = {"Authorization": val} if val.lower().startswith("bearer ") else {"Cookie": val}
                vr = _req.get(verify_url, headers=hdrs, timeout=8, verify=False)
                if vr.status_code in (401, 403):
                    _append_terminal_log(job_id, f"[WARN] Auth verification failed (HTTP {vr.status_code}) on {verify_url}. Re-prompting...")
                    attempt += 1
                    continue
                _append_terminal_log(job_id, f"[OK] Auth verified (HTTP {vr.status_code}) on {verify_url}.")
            except Exception:
                pass
        else:
            _append_terminal_log(job_id, "[INFO] Operator supplied requested input/credentials.")
        return {"ok": True, "skipped": False, "value": val}
    return {"ok": True, "skipped": True, "note": "Max auth attempts reached; proceeding."}


def submit_agent_user_input(job_id: str, value: str = "", skip: bool = False) -> dict:
    with _JOBS_LOCK:
        job = AGENT_JOBS.get(job_id)
        if not job:
            return {"ok": False, "error": "Job not found"}
        req = job.setdefault("input_request", {})
        req["value"] = str(value or "").strip()
        req["skipped"] = bool(skip)
        req["responded"] = True
        job["status"] = "running"
        return {"ok": True, "skipped": bool(skip)}



# [THW-P11-FULL-AUTONOMOUS]
def get_active_agent_job() -> dict:
    """Returns the most recent running or waiting_input job so Main Scan streams live to UI."""
    with _JOBS_LOCK:
        for jid in reversed(list(AGENT_JOBS.keys())):
            j = AGENT_JOBS[jid]
            if j.get("status") in ("running", "waiting_input", "paused"):
                return dict(j)
    return {}

def _tool_playwright_navigate(job_id: str, url: str, click_selector: str = "", fill_selector: str = "", fill_value: str = "", auth_header: str = "") -> dict:
    """Interactive headless Chromium navigation: open page, optionally fill/click, return live DOM & URL."""
    _append_terminal_log(job_id, f"[BROWSER] Opening {url}" + (f" | click={click_selector}" if click_selector else ""))
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            ctx_args = {"ignore_https_errors": True}
            if auth_header:
                if auth_header.lower().startswith("bearer "):
                    ctx_args["extra_http_headers"] = {"Authorization": auth_header}
                else:
                    ctx_args["extra_http_headers"] = {"Cookie": auth_header}
            ctx = browser.new_context(**ctx_args)
            page = ctx.new_page()
            page.goto(url, wait_until="domcontentloaded", timeout=15000)
            if fill_selector:
                page.fill(fill_selector, str(fill_value or ""), timeout=5000)
            if click_selector:
                page.click(click_selector, timeout=5000)
                page.wait_for_timeout(1200)
            final_url = page.url
            title = page.title()
            links = page.eval_on_selector_all("a[href]", "els => els.slice(0, 25).map(e => e.href)")
            forms = page.eval_on_selector_all("form", "els => els.slice(0, 10).map(f => ({action: f.action, method: f.method}))")
            browser.close()
            _append_terminal_log(job_id, f"[BROWSER] Landed on {final_url} ({title}) | Links: {len(links)} | Forms: {len(forms)}")
            return {"ok": True, "final_url": final_url, "title": title, "links": links[:15], "forms": forms}
    except Exception as exc:
        _append_terminal_log(job_id, f"[BROWSER ERROR] {exc}")
        return {"ok": False, "error": str(exc)}


# [THW-PAUSE-RESUME-P12]
def pause_agent_job(job_id: str) -> dict:
    with _JOBS_LOCK:
        job = AGENT_JOBS.get(job_id)
        if not job:
            return {'ok': False, 'error': 'Job not found'}
        job['paused'] = True
        if job.get('status') == 'running':
            job['status'] = 'paused'
    _append_terminal_log(job_id, '[PAUSED] Agent paused by operator.')
    return {'ok': True, 'status': 'paused'}

def resume_agent_job(job_id: str) -> dict:
    with _JOBS_LOCK:
        job = AGENT_JOBS.get(job_id)
        if not job:
            return {'ok': False, 'error': 'Job not found'}
        job['paused'] = False
        if job.get('status') == 'paused':
            job['status'] = 'running'
    _append_terminal_log(job_id, '[RESUMED] Agent resumed by operator.')
    return {'ok': True, 'status': 'running'}



# [THW-P15-RESILIENCE] Multi-key / fallback rotation & overall agent time-budget guard
def _thw_call_ai_resilient(prompt: str, user_ai_cfg: dict, job_id: str = "", step_idx: int = 1):
    """Tries configured AI first; if 429/503/timeout occurs and secondary keys exist in user_ai_keys.json, rotates once."""
    cfg = dict(user_ai_cfg or {})
    # 1. Primary attempt
    res = _thw_universal_ai_json(prompt, timeout=22)
    if isinstance(res, dict) and res.get("action"):
        return res

    # 2. Backoff + retry once
    time.sleep(5.0)
    res = _thw_universal_ai_json(prompt, timeout=22)
    if isinstance(res, dict) and res.get("action"):
        return res

    # 3. Try rotating across any other saved keys in user_ai_keys.json if available
    try:
        from app import _thw_load_all_user_ai_keys
        all_keys = _thw_load_all_user_ai_keys() or {}
        cur_key = str(cfg.get("api_key") or "").strip()
        for _u, _kcfg in all_keys.items():
            if not isinstance(_kcfg, dict):
                continue
            cand_key = str(_kcfg.get("api_key") or "").strip()
            if cand_key and cand_key != cur_key:
                set_request_ai_config(_kcfg)
                if job_id:
                    _append_terminal_log(job_id, f"[RESILIENCE] Primary hit quota/timeout at step {step_idx}; trying alternate saved key.")
                alt_res = _thw_universal_ai_json(prompt, timeout=22)
                set_request_ai_config(cfg)
                if isinstance(alt_res, dict) and alt_res.get("action"):
                    return alt_res
        set_request_ai_config(cfg)
    except Exception:
        pass

    return None



# [THW-P16-80PCT-KB-FALLBACK] 80% per-minute quota pacer + KB/Brain/Scan fallback on errors
class _ThwMinuteQuotaPacer:
    def __init__(self, rpm_limit: int = 15, budget_ratio: float = 0.80):
        self.rpm_limit = max(1, int(rpm_limit))
        self.safe_budget = max(1, int(self.rpm_limit * budget_ratio))
        self._lock = threading.Lock()
        self._window_start = time.time()
        self._used_in_window = 0

    def acquire(self, job_id: str = ""):
        while True:
            with self._lock:
                now = time.time()
                elapsed = now - self._window_start
                if elapsed >= 60.0:
                    self._window_start = now
                    self._used_in_window = 0
                    elapsed = 0.0
                if self._used_in_window < self.safe_budget:
                    self._used_in_window += 1
                    return
                wait_sec = max(1.0, round(60.0 - elapsed + 0.5, 1))
            if job_id:
                _append_terminal_log(job_id, f"[QUOTA-80%] Reached {self.safe_budget}/{self.rpm_limit} calls in current minute window; waiting {wait_sec}s for next minute.")
            time.sleep(min(wait_sec, 15.0))

_THW_QUOTA_PACER = _ThwMinuteQuotaPacer(
    rpm_limit=int(os.environ.get("THW_AI_RPM_LIMIT", "15")),
    budget_ratio=0.80,
)

def _kb_and_scan_fallback_decision(target_url: str, history: list, step_idx: int, max_steps: int) -> dict:
    """When AI errors or hits quota, derives next step or finishes using KB, Brain & scan history."""
    done_actions = {h.get("action") for h in (history or []) if isinstance(h, dict)}
    ctx_blob = target_url + " " + json.dumps((history or [])[-2:], default=str)
    kb_matches = []
    brain_hits = []
    try:
        from auditor.vapt_knowledge import find_matching_playbooks
        kb_matches = [m.get("id") for m in find_matching_playbooks(ctx_blob)[:3]]
    except Exception:
        pass
    try:
        brain_hits = recall_lessons(ctx_blob[:80], limit=3)
    except Exception:
        pass

    if step_idx < max_steps:
        if "inspect_headers" not in done_actions:
            return {
                "thought": f"Fallback via KB ({kb_matches}) & Brain ({len(brain_hits)} hits): inspecting headers.",
                "action": "inspect_headers",
                "args": {"url": target_url},
            }
        if "probe_paths" not in done_actions:
            return {
                "thought": f"Fallback via KB ({kb_matches}): probing common exposed paths.",
                "action": "probe_paths",
                "args": {"base_url": target_url, "paths": ["/robots.txt", "/sitemap.xml", "/.env", "/api", "/admin", "/login"]},
            }
        if "lookup_cve" not in done_actions:
            return {
                "thought": "Fallback via Brain/NVD: checking potential software CVEs from observed headers.",
                "action": "lookup_cve",
                "args": {"keyword": urlparse(target_url).hostname or target_url},
            }

    return {
        "thought": f"Finalizing with autonomous scan observations, KB playbooks {kb_matches}, and {len(brain_hits)} brain lessons.",
        "action": "finish_audit",
        "args": {
            "summary": f"Completed using autonomous scan data, VAPT knowledge playbooks ({', '.join(kb_matches) or 'general'}), and {len(brain_hits)} learned brain entries."
        },
    }



# [THW-P18-AGENT-PLUGINS] Run approved/available sandbox plugins during agent audit
def _thw_run_agent_plugins(target_url: str, job_id: str = "") -> list:
    ran = []
    try:
        import auditor.plugin_sandbox as ps
        if hasattr(ps, "list_plugins"):
            plist = ps.list_plugins() or []
            for item in plist[:5]:
                name = item.get("name") if isinstance(item, dict) else str(item)
                approved = item.get("approved", True) if isinstance(item, dict) else True
                if name and approved and hasattr(ps, "run_plugin"):
                    try:
                        res = ps.run_plugin(name, target_url)
                        ran.append({"plugin": name, "ok": True, "result": res})
                        if job_id and "_append_terminal_log" in globals():
                            _append_terminal_log(job_id, f"[PLUGIN] Executed {name} on {target_url}")
                    except Exception as pe:
                        ran.append({"plugin": name, "ok": False, "error": str(pe)})
    except Exception:
        pass
    return ran


def _run_agent_loop(job_id: str, target_url: str, objective: str, user_ai_cfg: dict, max_steps: int = 10, auth_header: str = ''):
    set_request_ai_config(user_ai_cfg)
    has_key = bool(isinstance(user_ai_cfg, dict) and str(user_ai_cfg.get("api_key") or "").strip())

    def _log_step(thought: str, action: str, args: dict, observation):
        with _JOBS_LOCK:
            AGENT_JOBS[job_id]["steps"].append({
                "step": len(AGENT_JOBS[job_id]["steps"]) + 1,
                "time": time.strftime("%H:%M:%S"),
                "thought": thought,
                "action": action,
                "args": args,
                "observation": observation,
            })

    history = []
    findings = []

    try:
        if not has_key:
            # Smart deterministic fallback if no AI key configured
            _log_step("No AI key set for this user — running smart autonomous baseline checks.", "fetch_page", {"url": target_url}, _tool_fetch_page(target_url))
            hdr_obs = _tool_inspect_headers(target_url)
            _log_step("Checking security headers, version leaks, and cookie flags.", "inspect_headers", {"url": target_url}, hdr_obs)
            if hdr_obs.get("missing_security_headers"):
                findings.append({"severity": "Medium", "title": "Missing Security Headers", "url": target_url, "evidence": ", ".join(hdr_obs["missing_security_headers"])})
            if hdr_obs.get("version_leaks"):
                findings.append({"severity": "Low", "title": "Server Version Disclosure", "url": target_url, "evidence": json.dumps(hdr_obs["version_leaks"])})
            probe_obs = _tool_probe_paths(target_url, ["/robots.txt", "/sitemap.xml", "/.env", "/.git/HEAD", "/swagger.json", "/graphql", "/.well-known/security.txt"])
            _log_step("Probing common posture and configuration paths with Soft-404 filtering.", "probe_paths", {"base_url": target_url}, probe_obs)
            for h in probe_obs.get("hits") or []:
                if h["path"] in ("/.env", "/.git/HEAD", "/swagger.json", "/graphql"):
                    findings.append({"severity": "High", "title": f"Exposed Endpoint: {h['path']}", "url": h["url"], "evidence": f"HTTP {h['status']} ({h['length']} bytes)"})
            with _JOBS_LOCK:
                AGENT_JOBS[job_id]["findings"] = findings
                AGENT_JOBS[job_id]["summary"] = f"Offline Agent completed baseline posture audit for {target_url}. Add an AI key in AI Settings to enable full autonomous LLM reasoning."
                AGENT_JOBS[job_id]["status"] = "completed"
            return

        # Autonomous AI ReAct Loop
        for step_idx in range(1, max_steps + 1):
            while True:
                with _JOBS_LOCK:
                    _j_st = AGENT_JOBS.get(job_id) or {}
                    if _j_st.get('stop_requested') or not _j_st.get('paused'):
                        break
                time.sleep(0.8)
            with _JOBS_LOCK:
                if AGENT_JOBS.get(job_id, {}).get('stop_requested'):
                    AGENT_JOBS[job_id]['status'] = 'stopped'
                    AGENT_JOBS[job_id]['summary'] = 'Agent stopped by user.'
                    _persist_agent_report(AGENT_JOBS[job_id])
                    return
            prompt = (
                f"You are an autonomous web VAPT security agent auditing: {target_url}\n"
                f"Objective: {objective}\n"
                f"Step {step_idx} of {max_steps}.\n"
                "Available tools:\n"
                '1. fetch_page: {"url": "https://..."} -> Fetch page HTML, headers, title, scripts, forms.\n'
                '2. inspect_headers: {"url": "https://..."} -> Audit security headers, version leaks, cookie flags.\n'
                '3. probe_paths: {"base_url": "https://...", "paths": ["/path1", "/path2"]} -> Soft-404 safe posture path check (max 12 paths).\n4. lookup_cve: {"keyword": "e.g. PHP 8.3 or nginx 1.24"} -> Live NVD CVE lookup & auto-save to agent brain.\n5. recall_brain: {"query": "tech stack or domain"} -> Recall past lessons from agent_brain.db.\n6. fetch_wordlist: {"name": "laravel_paths", "raw_url": "https://raw.githubusercontent.com/..."} -> Download a wordlist from GitHub.\n7. draft_plugin: {"name": "check_name", "description": "...", "code": "def run_check(url: str) -> list: ..."} -> Write a new Python check module into pending/ for 1-click user approval.\n8. playwright_inspect: {"url": "https://..."} -> Render JS page in real headless Chromium to inspect live DOM forms, localStorage keys, and XHR/fetch API calls.\n9. kali_nmap_quick: {"url": "https://..."} -> Run Kali fast nmap (-F --open) port scan on target host.\n10. kali_tool_run: {"tool": "whatweb|nmap|curl_headers|nikto_quick|nuclei_tech", "url": "https://..."} -> Run scope-locked Kali tool in Live Terminal.\n11. request_user_input: {"prompt": "Need login cookie/credentials for /admin", "verify_url": "https://..."} -> Pause & ask operator (retries on 401/403 until valid or Skip).\n12. playwright_navigate: {"url": "https://...", "click_selector": "", "fill_selector": "", "fill_value": ""} -> Interactive browser navigation (open, fill, click).\n'
                '13. finish_audit: {"summary": "Executive summary", "findings": [{"severity": "Critical|High|Medium|Low|Info", "title": "...", "url": "...", "evidence": "..."}]} -> End audit.\n\n'
                f"Previous steps & observations:\n{json.dumps(history[-4:], ensure_ascii=False)[:4500]}\n\n"
                'Decide the single best next action. Return ONLY valid JSON:\n'
                '{"thought": "your reasoning", "action": "fetch_page|inspect_headers|probe_paths|lookup_cve|recall_brain|fetch_wordlist|draft_plugin|playwright_inspect|playwright_navigate|kali_nmap_quick|kali_tool_run|request_user_input|finish_audit", "args": {...}}'
            )

            # [THW-AGENT-RETRY-PACING] Prevent 429 burst limits & retry once on transient failure
            if step_idx > 1:
                time.sleep(2.5)
            try:
                from auditor.vapt_knowledge import build_knowledge_context
                _vk_ctx = build_knowledge_context(target_url + " " + json.dumps(history[-2:], default=str))
                if _vk_ctx:
                    prompt = prompt + "\n" + _vk_ctx + "\n"
            except Exception:
                pass
            decision = _thw_universal_ai_json(prompt, timeout=30)
            # [THW-P14-429-BACKOFF]
            time.sleep(3.0)
            if not isinstance(decision, dict) or not decision.get("action"):
                time.sleep(4.0)
                decision = _thw_universal_ai_json(prompt, timeout=30)
            if not isinstance(decision, dict) or not decision.get("action"):
                with _JOBS_LOCK:
                    AGENT_JOBS[job_id]["last_error"] = "AI response unavailable (likely 429 rate limit, quota, or timeout) at Step " + str(step_idx)
                _log_step("AI response unavailable; finalizing audit with collected observations.", "finish_audit", {}, {"note": "Fallback finish"})
                break

            thought = str(decision.get("thought") or "Analyzing target...").strip()
            action = str(decision.get("action") or "").strip().lower()
            args = decision.get("args") if isinstance(decision.get("args"), dict) else {}

            _req_url = _norm_url(args.get("url") or args.get("base_url") or target_url)
            if action in ("fetch_page", "inspect_headers", "probe_paths", "playwright_inspect", "kali_nmap_quick") and not _is_in_scope(_req_url, target_url):
                obs = {"ok": False, "error": f"Blocked off-scope URL: {_req_url} (locked to {target_url})"}
            elif action == "fetch_page":
                obs = _tool_fetch_page(_req_url, auth_header=auth_header)
            elif action == "inspect_headers":
                obs = _tool_inspect_headers(_norm_url(args.get("url") or target_url), auth_header=auth_header)
            elif action == "probe_paths":
                obs = _tool_probe_paths(_norm_url(args.get("base_url") or target_url), args.get("paths") or [], auth_header=auth_header)
                for _h in (obs.get("hits") or []):
                    save_lesson("discovered_path", target_url, f"{_h.get('path')} -> HTTP {_h.get('status')}", source="agent")
            elif action == "lookup_cve":
                obs = lookup_live_cves(str(args.get("keyword") or ""))
            elif action == "recall_brain":
                obs = {"ok": True, "lessons": recall_lessons(str(args.get("query") or ""), limit=10)}
            elif action == "fetch_wordlist":
                obs = fetch_github_wordlist(str(args.get("name") or "custom"), str(args.get("raw_url") or ""))
            elif action == "draft_plugin":
                obs = draft_plugin(str(args.get("name") or "ai_check"), str(args.get("description") or ""), str(args.get("code") or ""))
            elif action == "playwright_inspect":
                obs = _tool_playwright_inspect(_req_url, auth_header=auth_header)
            elif action == "kali_nmap_quick":
                _append_terminal_log(job_id, f"$ nmap -F --open -T4 {_req_url}")
                obs = _tool_kali_nmap_quick(_req_url)
            elif action == "kali_tool_run":
                obs = _tool_kali_tool_run(job_id, args.get("tool", "whatweb"), _req_url)
            elif action == "playwright_navigate":
                obs = _tool_playwright_navigate(job_id, _req_url, args.get("click_selector", ""), args.get("fill_selector", ""), args.get("fill_value", ""), auth_header=auth_header)
            elif action == "request_user_input":
                obs = _tool_request_user_input(job_id, args.get("prompt", "Provide auth/input"), args.get("field_type", "auth"), verify_url=args.get("verify_url", ""))
                if obs.get("ok") and not obs.get("skipped") and obs.get("value"):
                    auth_header = obs.get("value")
                if obs.get("ok") and obs.get("xhr_api_calls"):
                    save_lesson("api_endpoints", target_url, f"Playwright captured {len(obs['xhr_api_calls'])} XHR/API calls", source="playwright")
            elif action == "finish_audit":
                summary = str(args.get("summary") or "Autonomous AI audit completed.").strip()
                ai_findings = args.get("findings") if isinstance(args.get("findings"), list) else []
                save_lesson("audit_summary", target_url, summary, source="agent")
                for _af in ai_findings[:10]:
                    if isinstance(_af, dict):
                        save_lesson("finding", target_url, f"[{_af.get('severity','Info')}] {_af.get('title','')} ({_af.get('url',target_url)})", source="agent")
                _log_step(thought, "finish_audit", {}, {"findings_count": len(ai_findings)})
                with _JOBS_LOCK:
                    AGENT_JOBS[job_id]["findings"] = ai_findings
                    AGENT_JOBS[job_id]["summary"] = summary
                    AGENT_JOBS[job_id]["status"] = "completed"
                    _persist_agent_report(AGENT_JOBS[job_id])
                return
            else:
                obs = {"ok": False, "error": f"Unknown tool: {action}"}

            _log_step(thought, action, args, obs)
            history.append({"step": step_idx, "action": action, "args": args, "observation": obs})

        if not findings and history:
            findings = _extract_fallback_findings(history, target_url)
        with _JOBS_LOCK:
            AGENT_JOBS[job_id]["findings"] = findings
            AGENT_JOBS[job_id]["summary"] = f"Autonomous AI Agent completed {len(history)} reasoning steps on {target_url}."
            AGENT_JOBS[job_id]["status"] = "completed"
            _persist_agent_report(AGENT_JOBS[job_id])
    except Exception as exc:
        with _JOBS_LOCK:
            AGENT_JOBS[job_id]["status"] = "error"
            AGENT_JOBS[job_id]["last_error"] = str(exc)
            AGENT_JOBS[job_id]["summary"] = f"Agent error: {exc}"


def start_agent_job(target_url: str, objective: str, user_ai_cfg: dict, owner: str = 'guest', auth_header: str = '') -> dict:
    url = _norm_url(target_url)
    job_id = uuid.uuid4().hex[:10]
    with _JOBS_LOCK:
        # [THW-RAM-PRUNE-P7] Keep memory bounded to last 50 jobs
        if len(AGENT_JOBS) >= 50:
            for _old_id in list(AGENT_JOBS.keys()):
                if len(AGENT_JOBS) < 40:
                    break
                if AGENT_JOBS[_old_id].get('status') != 'running':
                    AGENT_JOBS.pop(_old_id, None)
        AGENT_JOBS[job_id] = {
            "job_id": job_id,
            "owner": owner,
            "authenticated": bool((auth_header or "").strip()),
            "target": url,
            "objective": objective or "Full autonomous web security posture audit",
            "status": "running",
            "ai_powered": bool(isinstance(user_ai_cfg, dict) and str(user_ai_cfg.get("api_key") or "").strip()),
            "provider": (user_ai_cfg or {}).get("provider", "offline"),
            "steps": [],
            "terminal_logs": [],
            "input_request": None,
            "findings": [],
            "summary": "",
            "last_error": "",
        }
    t = threading.Thread(target=_run_agent_loop, args=(job_id, url, objective, user_ai_cfg, 10, auth_header), daemon=True)
    t.start()
    return AGENT_JOBS[job_id]


def get_agent_job(job_id: str):
    with _JOBS_LOCK:
        return AGENT_JOBS.get(job_id)


# [THW-AGENT-P5-UPGRADE]
from pathlib import Path as _Path

_REPORTS_FILE = _Path("agent_reports.json")


def _persist_agent_report(job: dict):
    try:
        items = []
        if _REPORTS_FILE.exists():
            items = json.loads(_REPORTS_FILE.read_text(encoding="utf-8"))
            if not isinstance(items, list):
                items = []
        items = [i for i in items if i.get("job_id") != job.get("job_id")]
        rec = dict(job)
        rec["saved_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        items.insert(0, rec)
        _REPORTS_FILE.write_text(json.dumps(items[:30], indent=2), encoding="utf-8")
    except Exception as exc:
        print(f"[THW-AGENT-PERSIST] Error: {exc}", flush=True)


def list_saved_agent_reports(owner: str = None) -> list:
    if not _REPORTS_FILE.exists():
        return []
    try:
        data = json.loads(_REPORTS_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            return []
        if owner:
            return [r for r in data if (r.get('owner') or 'guest') == owner]
        return data
    except Exception:
        return []


def stop_agent_job(job_id: str) -> dict:
    with _JOBS_LOCK:
        job = AGENT_JOBS.get(job_id)
        if not job:
            return {"ok": False, "error": "Job not found"}
        job["stop_requested"] = True
        if job.get("status") == "running":
            job["status"] = "stopping"
        return {"ok": True, "job_id": job_id, "status": job["status"]}


def get_agent_report_any(job_id: str, owner: str = None):
    job = get_agent_job(job_id)
    if job and (not owner or (job.get("owner") or "guest") == owner):
        return job
    for r in list_saved_agent_reports(owner=owner):
        if r.get("job_id") == job_id:
            return r
    return None


# [THW-UNIFIED-AGENT-SYNC]
def run_agent_sync(target_url: str, user_ai_cfg: dict, owner: str = "guest", auth_header: str = "", max_steps: int = 6, scan_context: dict = None) -> dict:
    """Runs the Autonomous AI Agent synchronously for unified main-scan merging."""
    url = _norm_url(target_url)
    job_id = uuid.uuid4().hex[:10]
    with _JOBS_LOCK:
        AGENT_JOBS[job_id] = {
            "job_id": job_id,
            "owner": owner,
            "authenticated": bool((auth_header or "").strip()),
            "target": url,
            "objective": "Unified VAPT + Autonomous AI Agent Audit",
            "status": "running",
            "mode": "AI" if (user_ai_cfg and user_ai_cfg.get("api_key")) else "LOCAL",
            "provider": (user_ai_cfg or {}).get("provider", "gemini"),
            "steps": [],
            "terminal_logs": [],
            "input_request": None,
            "findings": [],
            "summary": "",
            "last_error": "",
            "started_at": time.strftime("%H:%M:%S"),
        }
    _run_agent_loop(
        job_id,
        url,
        "Unified VAPT + Autonomous AI Agent Audit. Main Scan Context: " + json.dumps({"findings_count": len((scan_context or {}).get("findings") or []), "sample_findings": [f.get("title") for f in ((scan_context or {}).get("findings") or [])[:8]]}),
        user_ai_cfg or {},
        max_steps=max_steps,
        auth_header=auth_header,
    )
    return get_agent_job(job_id) or {"job_id": job_id, "findings": [], "summary": ""}


# [THW-P17-QUOTA-GETTER-ENSURE]
if "_ThwMinuteQuotaPacer" not in globals():
    class _ThwMinuteQuotaPacer:
        def __init__(self, rpm_limit: int = 15, budget_ratio: float = 0.80):
            self.rpm_limit = max(1, int(rpm_limit))
            self.safe_budget = max(1, int(self.rpm_limit * budget_ratio))
            self._lock = threading.Lock()
            self._window_start = time.time()
            self._used_in_window = 0

        def acquire(self, job_id: str = ""):
            while True:
                with self._lock:
                    now = time.time()
                    elapsed = now - self._window_start
                    if elapsed >= 60.0:
                        self._window_start = now
                        self._used_in_window = 0
                        elapsed = 0.0
                    if self._used_in_window < self.safe_budget:
                        self._used_in_window += 1
                        return
                    wait_sec = max(1.0, round(60.0 - elapsed + 0.5, 1))
                if job_id and "_append_terminal_log" in globals():
                    _append_terminal_log(job_id, f"[QUOTA-80%] Reached {self.safe_budget}/{self.rpm_limit} calls/min; waiting {wait_sec}s.")
                time.sleep(min(wait_sec, 15.0))

if "_get_quota_pacer" not in globals():
    def _get_quota_pacer():
        try:
            rpm_val = int(os.environ.get("THW_AI_RPM_LIMIT", "15"))
        except Exception:
            rpm_val = 15
        existing = globals().get("_THW_QUOTA_PACER")
        if existing is not None and getattr(existing, "rpm_limit", None) == max(1, rpm_val):
            return existing
        inst = getattr(_get_quota_pacer, "_inst", None)
        if inst is None or inst.rpm_limit != max(1, rpm_val):
            inst = _ThwMinuteQuotaPacer(rpm_limit=rpm_val, budget_ratio=0.80)
            _get_quota_pacer._inst = inst
            globals()["_THW_QUOTA_PACER"] = inst
        return inst

if "_kb_and_scan_fallback_decision" not in globals():
    def _kb_and_scan_fallback_decision(target_url: str, history: list, step_idx: int, max_steps: int) -> dict:
        done_actions = {h.get("action") for h in (history or []) if isinstance(h, dict)}
        ctx_blob = target_url + " " + json.dumps((history or [])[-2:], default=str)
        kb_matches = []
        brain_hits = []
        try:
            from auditor.vapt_knowledge import find_matching_playbooks
            kb_matches = [m.get("id") for m in find_matching_playbooks(ctx_blob)[:3]]
        except Exception:
            pass
        try:
            if "recall_lessons" in globals():
                brain_hits = recall_lessons(ctx_blob[:80], limit=3)
        except Exception:
            pass

        if step_idx < max_steps:
            if "inspect_headers" not in done_actions:
                return {
                    "thought": f"Fallback via KB ({kb_matches}) & Brain ({len(brain_hits)} hits): inspecting headers.",
                    "action": "inspect_headers",
                    "args": {"url": target_url},
                }
            if "probe_paths" not in done_actions:
                return {
                    "thought": f"Fallback via KB ({kb_matches}): probing common exposed paths.",
                    "action": "probe_paths",
                    "args": {"base_url": target_url, "paths": ["/robots.txt", "/sitemap.xml", "/.env", "/api", "/admin", "/login"]},
                }
            if "lookup_cve" not in done_actions:
                return {
                    "thought": "Fallback via Brain/NVD: checking potential software CVEs.",
                    "action": "lookup_cve",
                    "args": {"keyword": urlparse(target_url).hostname or target_url},
                }

        return {
            "thought": f"Finalizing with scan observations, KB playbooks {kb_matches}, and {len(brain_hits)} brain lessons.",
            "action": "finish_audit",
            "args": {
                "summary": f"Completed using autonomous scan data, VAPT knowledge playbooks ({', '.join(kb_matches) or 'general'}), and {len(brain_hits)} learned brain entries."
            },
        }

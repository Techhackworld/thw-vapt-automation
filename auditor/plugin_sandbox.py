
# [THW-PLUGIN-TIMEOUT-P12]
def _run_plugin_with_timeout(fn, target_url: str, timeout_sec: int = 15):
    import threading as _th
    box = {"res": None, "err": None}
    def _worker():
        try:
            box["res"] = fn(target_url)
        except Exception as e:
            box["err"] = str(e)
    t = _th.Thread(target=_worker, daemon=True)
    t.start()
    t.join(timeout=timeout_sec)
    if t.is_alive():
        raise TimeoutError(f"Plugin timed out after {timeout_sec}s")
    if box["err"]:
        raise RuntimeError(box["err"])
    return box["res"]

"""
Techhackworld VAPT - Phase 3: GitHub Wordlist Auto-Fetcher & Self-Coding Plugin Sandbox
"""
import ast
import importlib.util
import json
import re
import time
from pathlib import Path
import requests

WORDLIST_DIR = Path("wordlists")
PLUGIN_BASE = Path("auditor/plugins")
PENDING_DIR = PLUGIN_BASE / "pending"
ACTIVE_DIR = PLUGIN_BASE / "active"

for _d in (WORDLIST_DIR, PENDING_DIR, ACTIVE_DIR):
    _d.mkdir(parents=True, exist_ok=True)


def _safe_slug(name: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9_-]+", "_", (name or "").strip()).strip("_").lower()
    return s[:50] or f"item_{int(time.time())}"


def list_wordlists() -> list:
    items = []
    for f in sorted(WORDLIST_DIR.glob("*.txt")):
        try:
            lines = sum(1 for _ in f.open("r", encoding="utf-8", errors="ignore"))
            items.append({"name": f.name, "lines": lines, "size_kb": round(f.stat().st_size / 1024, 1)})
        except Exception:
            continue
    return items


def fetch_github_wordlist(name: str, raw_url: str, max_lines: int = 5000) -> dict:
    url = (raw_url or "").strip()
    if not url.startswith(("https://raw.githubusercontent.com/", "https://gist.githubusercontent.com/")):
        return {"ok": False, "error": "Only raw.githubusercontent.com or gist.githubusercontent.com URLs are allowed."}
    slug = _safe_slug(name)
    out_file = WORDLIST_DIR / f"{slug}.txt"
    try:
        r = requests.get(url, timeout=15, headers={"User-Agent": "THW-VAPT-Agent/1.0"})
        r.raise_for_status()
        raw_lines = [ln.strip() for ln in r.text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        kept = raw_lines[:max_lines]
        out_file.write_text("\n".join(kept) + "\n", encoding="utf-8")
        return {"ok": True, "file": str(out_file), "name": out_file.name, "lines": len(kept)}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def draft_plugin(name: str, description: str, code: str) -> dict:
    """Validates Python syntax and saves an AI-coded plugin into pending/ for 1-click user approval."""
    slug = _safe_slug(name)
    code_clean = (code or "").strip()
    if not code_clean:
        return {"ok": False, "error": "Empty plugin code."}
    try:
        ast.parse(code_clean, filename=f"{slug}.py")
    except SyntaxError as exc:
        return {"ok": False, "error": f"SyntaxError in drafted plugin: {exc}"}

    if "def run_check(" not in code_clean:
        return {"ok": False, "error": "Plugin must define `def run_check(url: str) -> list:`."}

    py_file = PENDING_DIR / f"{slug}.py"
    meta_file = PENDING_DIR / f"{slug}.json"
    py_file.write_text(code_clean + "\n", encoding="utf-8")
    meta_file.write_text(json.dumps({
        "name": slug,
        "description": (description or "AI-generated security check").strip()[:300],
        "status": "pending",
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }, indent=2), encoding="utf-8")
    return {"ok": True, "name": slug, "status": "pending", "path": str(py_file)}


def list_plugins() -> dict:
    def _read_dir(d: Path, status: str):
        out = []
        for f in sorted(d.glob("*.py")):
            slug = f.stem
            meta_p = d / f"{slug}.json"
            meta = {}
            if meta_p.exists():
                try:
                    meta = json.loads(meta_p.read_text(encoding="utf-8"))
                except Exception:
                    pass
            out.append({
                "name": slug,
                "status": status,
                "description": meta.get("description", ""),
                "created_at": meta.get("created_at", ""),
                "code": f.read_text(encoding="utf-8")[:4000],
            })
        return out
    return {"pending": _read_dir(PENDING_DIR, "pending"), "active": _read_dir(ACTIVE_DIR, "active")}


def approve_plugin(name: str) -> dict:
    slug = _safe_slug(name)
    src_py = PENDING_DIR / f"{slug}.py"
    if not src_py.exists():
        return {"ok": False, "error": f"Pending plugin '{slug}' not found."}
    code = src_py.read_text(encoding="utf-8")
    try:
        ast.parse(code, filename=f"{slug}.py")
    except SyntaxError as exc:
        return {"ok": False, "error": f"SyntaxError: {exc}"}

    dst_py = ACTIVE_DIR / f"{slug}.py"
    dst_py.write_text(code, encoding="utf-8")
    src_py.unlink(missing_ok=True)

    src_meta = PENDING_DIR / f"{slug}.json"
    dst_meta = ACTIVE_DIR / f"{slug}.json"
    if src_meta.exists():
        meta = json.loads(src_meta.read_text(encoding="utf-8"))
        meta["status"] = "active"
        dst_meta.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        src_meta.unlink(missing_ok=True)
    return {"ok": True, "name": slug, "status": "active"}


def run_active_plugins(url: str) -> dict:
    findings = []
    executed = []
    for f in sorted(ACTIVE_DIR.glob("*.py")):
        try:
            spec = importlib.util.spec_from_file_location(f"thw_plugin_{f.stem}", str(f))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            if hasattr(mod, "run_check"):
                res = _run_plugin_with_timeout(mod.run_check, url, timeout_sec=15)
                executed.append(f.stem)
                if isinstance(res, list):
                    for item in res:
                        if isinstance(item, dict):
                            item.setdefault("module", f"plugin:{f.stem}")
                            findings.append(item)
        except Exception as exc:
            findings.append({"severity": "Info", "module": f"plugin:{f.stem}", "title": f"Plugin Error ({f.stem})", "url": url, "evidence": str(exc)})
    return {"ok": True, "executed": executed, "findings": findings}


def delete_plugin(name: str) -> dict:
    slug = _safe_slug(name)
    removed = False
    for d in (PENDING_DIR, ACTIVE_DIR):
        for ext in (".py", ".json"):
            fp = d / f"{slug}{ext}"
            if fp.exists():
                fp.unlink(missing_ok=True)
                removed = True
    if not removed:
        return {"ok": False, "error": f"Plugin '{slug}' not found."}
    return {"ok": True, "name": slug, "message": "Plugin deleted."}

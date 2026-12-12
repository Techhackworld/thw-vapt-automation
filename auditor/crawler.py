import xml.etree.ElementTree as ET
from collections import deque
from html.parser import HTMLParser
from typing import Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse
import requests

try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False

BASE_HEADERS = {"User-Agent": "DefensivePostureAuditor/1.0"}


class _LinkExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: List[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            for k, v in attrs:
                if k.lower() == "href" and v:
                    self.links.append(v)


def _merge_headers(extra_headers: Optional[Dict[str, str]]) -> Dict[str, str]:
    merged = dict(BASE_HEADERS)
    if extra_headers:
        for k, v in extra_headers.items():
            if v:
                merged[k] = v
    return merged


def _normalize_in_scope(base_url: str, href: str, allowed_host: str) -> str:
    if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
        return ""
    joined = urljoin(base_url, href).split("#")[0].rstrip("/")
    parsed = urlparse(joined)
    if parsed.scheme not in ("http", "https") or parsed.hostname != allowed_host:
        return ""
    skip_ext = (".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".pdf", ".zip", ".mp4", ".css", ".js", ".ico", ".woff", ".woff2")
    if parsed.path.lower().endswith(skip_ext):
        return ""
    return joined


def _extract_sitemap_urls(start_url: str, allowed_host: str, max_pages: int, headers: Dict[str, str]) -> List[str]:
    found: List[str] = []
    try:
        resp = requests.get(urljoin(start_url, "/sitemap.xml"), headers=headers, timeout=8)
        if resp.status_code != 200 or "<" not in resp.text:
            return found
        root = ET.fromstring(resp.text)
        for elem in root.iter():
            if elem.tag.endswith("loc") and elem.text:
                norm = _normalize_in_scope(start_url, elem.text.strip(), allowed_host)
                if norm and norm not in found:
                    found.append(norm)
                    if len(found) >= max_pages:
                        break
    except Exception:
        pass
    return found


def discover_site_pages(start_url: str, max_pages: int = 200, extra_headers: Optional[Dict[str, str]] = None) -> Dict:
    max_pages = max(1, min(int(max_pages), 500))
    allowed_host = urlparse(start_url).hostname
    start_clean = start_url.rstrip("/")
    headers = _merge_headers(extra_headers)

    discovered: List[str] = []
    seen: Set[str] = set()
    queue = deque([start_clean])

    for sm_url in _extract_sitemap_urls(start_clean, allowed_host, max_pages, headers):
        if sm_url not in seen:
            queue.append(sm_url)

    mode = "http_fallback"

    if PLAYWRIGHT_AVAILABLE:
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                context = browser.new_context(
                    user_agent=headers["User-Agent"],
                    extra_http_headers={k: v for k, v in headers.items() if k.lower() != "user-agent"},
                )
                page = context.new_page()
                mode = "playwright"

                while queue and len(discovered) < max_pages:
                    current = queue.popleft()
                    if current in seen:
                        continue
                    seen.add(current)
                    try:
                        resp = page.goto(current, wait_until="domcontentloaded", timeout=8000)
                        if not resp or resp.status >= 400:
                            continue
                        final_url = page.url.rstrip("/")
                        if urlparse(final_url).hostname != allowed_host:
                            continue
                        if final_url not in discovered:
                            discovered.append(final_url)

                        hrefs = page.eval_on_selector_all("a[href]", "els => els.map(e => e.getAttribute('href'))")
                        for href in hrefs:
                            nxt = _normalize_in_scope(final_url, href, allowed_host)
                            if nxt and nxt not in seen and len(discovered) + len(queue) < max_pages * 2:
                                queue.append(nxt)
                    except Exception:
                        continue
                browser.close()
        except Exception:
            mode = "http_fallback"

    if not discovered:
        seen.clear()
        queue = deque([start_clean])
        for sm_url in _extract_sitemap_urls(start_clean, allowed_host, max_pages, headers):
            queue.append(sm_url)

        while queue and len(discovered) < max_pages:
            current = queue.popleft()
            if current in seen:
                continue
            seen.add(current)
            try:
                resp = requests.get(current, headers=headers, timeout=6, allow_redirects=True)
                if resp.status_code >= 400:
                    continue
                final_url = resp.url.rstrip("/")
                if urlparse(final_url).hostname != allowed_host:
                    continue
                if final_url not in discovered:
                    discovered.append(final_url)

                if "html" in resp.headers.get("Content-Type", "").lower():
                    parser = _LinkExtractor()
                    parser.feed(resp.text)
                    for href in parser.links:
                        nxt = _normalize_in_scope(final_url, href, allowed_host)
                        if nxt and nxt not in seen and len(discovered) + len(queue) < max_pages * 2:
                            queue.append(nxt)
            except requests.RequestException:
                continue

    return {"mode": mode, "total_pages": len(discovered), "urls": discovered}


def fetch_page(url: str, allowed_host: str, extra_headers: Optional[Dict[str, str]] = None, timeout: int = 8) -> Optional[Dict]:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or parsed.hostname != allowed_host:
        return None
    try:
        resp = requests.get(url, headers=_merge_headers(extra_headers), timeout=timeout, allow_redirects=True)
        ct = resp.headers.get("Content-Type", "")
        return {
            "url": resp.url,
            "status": resp.status_code,
            "headers": dict(resp.headers),
            "content_type": ct,
            "html": resp.text if "html" in ct.lower() else "",
        }
    except requests.RequestException:
        return None

"""
TechHackWorld VAPT Knowledge Engine
Structured defensive playbooks based on OWASP Top 10, PortSwigger Web Security Academy,
and standard Kali Linux / Burp Suite testing workflows.
"""
import re

PLAYBOOKS = [
    {
        "id": "ps-sqli-01",
        "topic": "SQL Injection (Detection & Validation)",
        "category": "Injection",
        "level": "Basic to Advanced",
        "triggers": ["?id=", "search=", "cat=", "user=", "order=", "sort=", "sql", "select", "union"],
        "methodology": [
            "Identify query parameters, form inputs, and JSON fields interacting with backend databases.",
            "Test safe syntax probes (single quote, boolean true/false differential, time-delay observation) to detect anomalous responses.",
            "Check for database error messages, response length differences, or HTTP 500 status codes.",
            "Remediation: Enforce parameterized queries (prepared statements) and strict input type validation."
        ],
        "tools": ["burp_repeater", "sqlmap_safe_check"]
    },
    {
        "id": "ps-xss-02",
        "topic": "Cross-Site Scripting (Reflected, Stored, DOM XSS)",
        "category": "Client-Side",
        "level": "Basic to Advanced",
        "triggers": ["search=", "q=", "query=", "msg=", "comment", "redirect", "innerhtml", "document.write"],
        "methodology": [
            "Trace user-controlled input reflected in HTML body, attributes, or JavaScript sinks.",
            "Inspect Content-Security-Policy (CSP) and HttpOnly cookie flags.",
            "Use Playwright DOM inspection to verify whether untrusted strings reach dangerous sinks.",
            "Remediation: Context-aware output encoding and strict CSP headers."
        ],
        "tools": ["playwright_inspect", "burp_dom_invader"]
    },
    {
        "id": "ps-auth-03",
        "topic": "Authentication, Session & JWT Security",
        "category": "Authentication",
        "level": "Intermediate to Advanced",
        "triggers": ["login", "signin", "auth", "token", "jwt", "session", "cookie", "password", "401", "403"],
        "methodology": [
            "Check login endpoints for rate-limiting, account lockout, and verbose username enumeration.",
            "Inspect JWT headers/payloads for weak algorithms (alg:none), missing expiry, or sensitive claims.",
            "Verify session cookies have Secure, HttpOnly, and SameSite attributes.",
            "If authentication is required to test deeper endpoints, pause and request authorized credentials from the operator."
        ],
        "tools": ["jwt_analyzer", "request_user_input"]
    },
    {
        "id": "ps-ssrf-04",
        "topic": "Server-Side Request Forgery (SSRF)",
        "category": "Server-Side",
        "level": "Intermediate to Advanced",
        "triggers": ["url=", "uri=", "fetch=", "proxy=", "webhook", "callback=", "dest=", "redirect="],
        "methodology": [
            "Identify parameters that accept URLs, hostnames, or file paths fetched by the server.",
            "Verify allowlisting of schemes (http/https only) and blocking of internal/metadata IP ranges.",
            "Remediation: Strict domain allowlist, disable HTTP redirects on server-side fetchers."
        ],
        "tools": ["burp_collaborator", "inspect_headers"]
    },
    {
        "id": "ps-idor-05",
        "topic": "Access Control & IDOR (Broken Object Level Authorization)",
        "category": "Access Control",
        "level": "Basic to Advanced",
        "triggers": ["user_id=", "account=", "profile", "invoice", "order_id=", "/api/v1/", "/wp-json/"],
        "methodology": [
            "Identify numeric or predictable object references in URLs, headers, or API bodies.",
            "Verify server-side authorization checks ensure the authenticated user owns the requested resource.",
            "Check exposed REST/GraphQL endpoints for unauthenticated data leakage."
        ],
        "tools": ["probe_paths", "burp_autorize"]
    },
    {
        "id": "ps-csrf-06",
        "topic": "Cross-Site Request Forgery (CSRF)",
        "category": "Client-Side",
        "level": "Basic to Intermediate",
        "triggers": ["form", "post", "update", "delete", "email", "settings", "csrf", "samesite"],
        "methodology": [
            "Inspect state-changing HTML forms and API endpoints for anti-CSRF tokens.",
            "Check SameSite cookie attributes and Origin/Referer header validation."
        ],
        "tools": ["fetch_page", "inspect_headers"]
    },
    {
        "id": "ps-ssti-xxe-07",
        "topic": "SSTI, XXE & Deserialization",
        "category": "Server-Side",
        "level": "Advanced",
        "triggers": ["xml", "soap", "template", "render", "jinja", "twig", "serialized", "rO0AB"],
        "methodology": [
            "Check XML parsers for disabled external entities (DTDs).",
            "Identify template rendering inputs and verify sandboxed/logic-less templates.",
            "Remediation: Disable DTD/external entities in XML parsers; avoid native object deserialization of untrusted data."
        ],
        "tools": ["fetch_page", "kali_tool_run"]
    },
    {
        "id": "ps-recon-08",
        "topic": "Reconnaissance, Fingerprinting & Kali Tool Workflow",
        "category": "Recon",
        "level": "Basic to Intermediate",
        "triggers": ["wordpress", "wp-", "nginx", "apache", "server", "port", "robots.txt", "sitemap"],
        "methodology": [
            "Fingerprint web stack, CMS versions, and open ports using WhatWeb and Nmap.",
            "Enumerate common paths, API specs, and misconfigurations using Gobuster/Nuclei.",
            "Cross-reference detected software versions against known CVEs."
        ],
        "tools": ["kali_nmap_quick", "kali_tool_run", "lookup_cve"]
    },
    {
        "id": "ps-oauth-09",
        "topic": "OAuth 2.0 & OIDC Misconfigurations",
        "category": "Authentication",
        "level": "Intermediate to Advanced",
        "triggers": ["oauth", "authorize", "redirect_uri", "client_id", "state=", "callback", "oidc"],
        "methodology": [
            "Check if state parameter is enforced to prevent OAuth CSRF.",
            "Verify redirect_uri uses strict exact-match allowlisting rather than prefix/substring matching.",
            "Ensure authorization codes are single-use and bound to client_id/PKCE."
        ],
        "tools": ["burp_repeater", "playwright_navigate"]
    },
    {
        "id": "ps-graphql-10",
        "topic": "GraphQL API Security & Introspection",
        "category": "API Security",
        "level": "Intermediate to Advanced",
        "triggers": ["graphql", "/gql", "introspection", "__schema", "mutation", "query{"],
        "methodology": [
            "Check if GraphQL introspection is disabled in production.",
            "Test query depth/complexity limits and alias batching rate limits.",
            "Verify object-level authorization on mutations and sensitive query fields."
        ],
        "tools": ["probe_paths", "burp_inql"]
    },
    {
        "id": "ps-cors-11",
        "topic": "CORS Misconfiguration & Origin Reflection",
        "category": "Client-Side",
        "level": "Basic to Intermediate",
        "triggers": ["access-control-allow-origin", "cors", "origin", "credentials"],
        "methodology": [
            "Inspect Access-Control-Allow-Origin and Access-Control-Allow-Credentials headers.",
            "Verify untrusted origins and null origin are not reflected with credentials enabled."
        ],
        "tools": ["inspect_headers", "kali_tool_run"]
    },
    {
        "id": "ps-pathtrav-12",
        "topic": "Path Traversal & Arbitrary File Read",
        "category": "Server-Side",
        "level": "Basic to Advanced",
        "triggers": ["file=", "filename=", "path=", "doc=", "download", "template=", "include="],
        "methodology": [
            "Identify file-fetching parameters and verify canonical path validation against a strict base directory.",
            "Remediation: Map user inputs to fixed file IDs instead of raw filesystem paths."
        ],
        "tools": ["burp_repeater", "fetch_page"]
    },
    {
        "id": "ps-cmdi-13",
        "topic": "OS Command Injection",
        "category": "Injection",
        "level": "Basic to Advanced",
        "triggers": ["ping", "host=", "ip=", "cmd=", "exec", "lookup", "nslookup", "dns="],
        "methodology": [
            "Identify endpoints invoking system utilities or shell commands.",
            "Remediation: Avoid shell=True; use parameterized subprocess arrays and strict regex allowlists."
        ],
        "tools": ["burp_repeater", "kali_tool_run"]
    },
    {
        "id": "ps-bizlogic-14",
        "topic": "Business Logic & Workflow Flaws",
        "category": "Logic",
        "level": "Intermediate to Advanced",
        "triggers": ["cart", "checkout", "price=", "quantity=", "coupon", "discount", "transfer", "step="],
        "methodology": [
            "Verify server-side enforcement of prices, quantities, and multi-step workflow states.",
            "Check for race conditions on single-use coupons or balance transfers."
        ],
        "tools": ["playwright_navigate", "burp_turbo_intruder"]
    },
    {
        "id": "ps-proto-15",
        "topic": "Prototype Pollution & Client-Side Gadgets",
        "category": "Client-Side",
        "level": "Advanced",
        "triggers": ["__proto__", "constructor", "prototype", "merge", "lodash", "jquery"],
        "methodology": [
            "Inspect client-side query/hash parsers and deep-merge utilities for unsafe key assignment.",
            "Use Playwright DOM inspection to check for polluted Object.prototype properties."
        ],
        "tools": ["playwright_inspect", "burp_dom_invader"]
    },
    {
        "id": "ps-llm-mcp-16",
        "topic": "Web LLM, Prompt Injection & MCP Server Security",
        "category": "AI Security",
        "level": "Advanced",
        "triggers": ["chat", "assistant", "llm", "prompt", "mcp", "agent", "/api/ai", "completion"],
        "methodology": [
            "Verify strict separation between system instructions and untrusted user/web content.",
            "Check that LLM tool calls enforce least-privilege authorization and require human confirmation for sensitive actions."
        ],
        "tools": ["fetch_page", "inspect_headers"]
    }

]


def list_playbooks() -> list:
    return list(PLAYBOOKS)


def find_matching_playbooks(sample_text: str) -> list:
    txt = str(sample_text or "").lower()
    if not txt:
        return []
    matches = []
    for pb in PLAYBOOKS:
        if any(t.lower() in txt for t in pb.get("triggers", [])):
            matches.append(pb)
    return matches


def build_knowledge_context(sample_text: str, max_items: int = 3) -> str:
    matched = find_matching_playbooks(sample_text)[:max_items]
    if not matched:
        return ""
    lines = ["[VAPT PLAYBOOK CONTEXT]"]
    for pb in matched:
        steps = " | ".join(pb.get("methodology", [])[:3])
        lines.append(f"- {pb['id']} ({pb['topic']}): {steps}")
    return "\n".join(lines)


def get_knowledge_statistics() -> dict:
    cats = {}
    for pb in PLAYBOOKS:
        c = pb.get("category", "General")
        cats[c] = cats.get(c, 0) + 1
    return {
        "total_playbooks": len(PLAYBOOKS),
        "categories": cats,
        "tools_indexed": sorted({t for pb in PLAYBOOKS for t in pb.get("tools", [])}),
    }

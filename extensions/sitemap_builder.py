import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import parse_qsl, urlsplit


def build_sitemap_tree(
    target_url: str,
    urls: Iterable[str],
    findings: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    root_parts = urlsplit(target_url)
    root_label = root_parts.netloc or target_url

    root: Dict[str, Any] = {
        "name": root_label,
        "path": "/",
        "type": "host",
        "urls_count": 0,
        "findings_count": 0,
        "params": [],
        "children": {},
    }

    finding_map: Dict[str, int] = {}
    for f in (findings or []):
        f_url = str(f.get("url") or "")
        if not f_url:
            continue
        p = urlsplit(f_url).path or "/"
        finding_map[p] = finding_map.get(p, 0) + 1

    seen_urls = set()
    for raw_u in (urls or []):
        u = str(raw_u or "").strip()
        if not u.startswith(("http://", "https://")) or u in seen_urls:
            continue
        seen_urls.add(u)

        sp = urlsplit(u)
        segments = [seg for seg in sp.path.split("/") if seg]
        q_keys = sorted({k for k, _ in parse_qsl(sp.query, keep_blank_values=True)})

        node = root
        node["urls_count"] += 1
        current_path = ""

        if not segments:
            for k in q_keys:
                if k not in node["params"]:
                    node["params"].append(k)
            node["findings_count"] = finding_map.get("/", 0)
            continue

        for idx, seg in enumerate(segments):
            current_path += f"/{seg}"
            is_leaf = idx == len(segments) - 1
            children_dict = node["children"]
            if seg not in children_dict:
                children_dict[seg] = {
                    "name": seg,
                    "path": current_path,
                    "type": "endpoint" if is_leaf else "folder",
                    "urls_count": 0,
                    "findings_count": 0,
                    "params": [],
                    "children": {},
                }
            node = children_dict[seg]
            node["urls_count"] += 1
            node["findings_count"] = finding_map.get(current_path, 0)
            if is_leaf:
                for k in q_keys:
                    if k not in node["params"]:
                        node["params"].append(k)

    def _finalize(n: Dict[str, Any]) -> Dict[str, Any]:
        raw_children = n.get("children") or {}
        sorted_children = [
            _finalize(raw_children[key])
            for key in sorted(raw_children.keys())
        ]
        n["children"] = sorted_children
        return n

    return _finalize(root)


def render_tree_text(node: Dict[str, Any], prefix: str = "", is_root: bool = True, is_last: bool = True) -> str:
    params_tag = f" ?[{','.join(node.get('params') or [])}]" if node.get("params") else ""
    findings_tag = f" [findings:{node.get('findings_count', 0)}]" if node.get("findings_count", 0) > 0 else ""
    if is_root:
        line = f"{node.get('name', '')}{params_tag}{findings_tag}\n"
        next_prefix = ""
    else:
        connector = "└── " if is_last else "├── "
        line = f"{prefix}{connector}{node.get('name', '')}{params_tag}{findings_tag}\n"
        next_prefix = prefix + ("    " if is_last else "│   ")

    children = node.get("children") or []
    for idx, child in enumerate(children):
        line += render_tree_text(child, next_prefix, is_root=False, is_last=(idx == len(children) - 1))
    return line


def save_sitemap(tree: Dict[str, Any], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(tree, indent=2), encoding="utf-8")
    return output_path


if __name__ == "__main__":
    sample_urls = [
        "https://example.com/",
        "https://example.com/api/v1/users?page=1&role=admin",
        "https://example.com/api/v1/auth/login",
        "https://example.com/assets/app.js",
    ]
    sample_findings = [
        {"url": "https://example.com/api/v1/users?page=1&role=admin", "severity": "medium"}
    ]
    tree_data = build_sitemap_tree("https://example.com", sample_urls, sample_findings)
    print(render_tree_text(tree_data))

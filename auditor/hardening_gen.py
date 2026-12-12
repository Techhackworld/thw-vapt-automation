from typing import Dict


def generate_hardening_config(report: Dict, platform: str = "nginx") -> str:
    titles = " ".join(f.get("title", "").lower() for f in report.get("findings", []))
    target = report.get("target", "your-site")

    if platform == "apache":
        lines = [
            f"# Hardening .htaccess generated for {target}",
            "<IfModule mod_headers.c>",
            '    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"',
            '    Header always set X-Content-Type-Options "nosniff"',
            '    Header always set X-Frame-Options "DENY"',
            '    Header always set Referrer-Policy "strict-origin-when-cross-origin"',
            '    Header always set Permissions-Policy "geolocation=(), microphone=(), camera=()"',
            '    Header always set Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'none\';"',
            "    Header always unset X-Powered-By",
            "    Header always unset Server",
            "</IfModule>",
            "",
            "# Block sensitive dotfiles (.env, .git, .DS_Store)",
            '<FilesMatch "^\\.(env|git|htaccess|DS_Store)">',
            "    Require all denied",
            "</FilesMatch>",
            "",
            "# Disable risky HTTP methods",
            "<LimitExcept GET POST HEAD OPTIONS>",
            "    Require all denied",
            "</LimitExcept>",
        ]
        if "cache-control" in titles:
            lines.append('\n# Prevent caching of sensitive pages\nHeader set Cache-Control "no-store, no-cache, must-revalidate"')
        return "\n".join(lines) + "\n"

    # Default: Nginx
    lines = [
        f"# Nginx Security Hardening Config generated for {target}",
        "# Include this file inside your server {} block",
        "",
        "server_tokens off;",
        'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;',
        'add_header X-Content-Type-Options "nosniff" always;',
        'add_header X-Frame-Options "DENY" always;',
        'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
        'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;',
        'add_header Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'none\';" always;',
        "",
        "# Block hidden/sensitive files (.env, .git, .DS_Store)",
        "location ~ /\\. {",
        "    deny all;",
        "    return 404;",
        "}",
        "",
        "# Allow only safe HTTP methods",
        "if ($request_method !~ ^(GET\vert{}POST\vert{}HEAD\vert{}OPTIONS)$) {",
        "    return 405;",
        "}",
    ]
    if "cache-control" in titles:
        lines.append('\n# Restrictive Cache-Control for sensitive routes\nadd_header Cache-Control "no-store, no-cache, must-revalidate" always;')
    return "\n".join(lines) + "\n"

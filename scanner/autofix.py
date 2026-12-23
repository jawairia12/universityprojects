"""
Auto-Fix Code Generator (Python Edition)
Generates tailored Apache (.htaccess), Nginx, Python (Flask), and HTML/SRI
Library Upgrade remediation snippets based on detected scan findings.
"""


def generate_autofix_pack(findings: list, library_upgrades: dict = None) -> dict:
    library_upgrades = library_upgrades or {}
    ids = {f.get("id", "") for f in findings}
    has_cookie_issue = any(fid.startswith("COOKIE-FLAGS-") for fid in ids)

    htaccess_lines = []
    nginx_lines = []
    flask_headers = []
    covered = []

    if "TLS-NO-HTTPS" in ids or "TLS-NO-HTTP-REDIRECT" in ids:
        covered.append("Enforce HTTPS Redirect (301)")
        htaccess_lines.extend([
            "# Force HTTPS redirect",
            "RewriteEngine On",
            "RewriteCond %{HTTPS} !=on",
            "RewriteRule ^(.*)$ https://%{HTTP_HOST}/$1 [R=301,L]",
            "",
        ])
        nginx_lines.extend([
            "# Force HTTPS redirect (port 80 server block)",
            "return 301 https://$host$request_uri;",
            "",
        ])

    ht_headers = []
    ng_headers = []

    if "HDR-HSTS-MISSING" in ids or "HDR-HSTS-WEAK" in ids:
        covered.append("Strict-Transport-Security (HSTS)")
        ht_headers.append('  Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"')
        ng_headers.append('add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;')
        flask_headers.append('    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"')

    if "HDR-CSP-MISSING" in ids or "HDR-CSP-UNSAFE" in ids:
        covered.append("Content-Security-Policy (CSP)")
        ht_headers.append("  Header always set Content-Security-Policy \"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'self';\"")
        ng_headers.append("add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'self';\" always;")
        flask_headers.append("    response.headers[\"Content-Security-Policy\"] = \"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'self';\"")

    if "HDR-XFO-MISSING" in ids:
        covered.append("Clickjacking Protection (X-Frame-Options)")
        ht_headers.append('  Header always set X-Frame-Options "SAMEORIGIN"')
        ng_headers.append('add_header X-Frame-Options "SAMEORIGIN" always;')
        flask_headers.append('    response.headers["X-Frame-Options"] = "SAMEORIGIN"')

    if "HDR-XCTO-MISSING" in ids:
        covered.append("MIME-Sniffing Protection (X-Content-Type-Options)")
        ht_headers.append('  Header always set X-Content-Type-Options "nosniff"')
        ng_headers.append('add_header X-Content-Type-Options "nosniff" always;')
        flask_headers.append('    response.headers["X-Content-Type-Options"] = "nosniff"')

    if "HDR-REFERRER-MISSING" in ids:
        covered.append("Referrer-Policy")
        ht_headers.append('  Header always set Referrer-Policy "strict-origin-when-cross-origin"')
        ng_headers.append('add_header Referrer-Policy "strict-origin-when-cross-origin" always;')
        flask_headers.append('    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"')

    if "HDR-PERMISSIONS-MISSING" in ids:
        covered.append("Permissions-Policy")
        ht_headers.append('  Header always set Permissions-Policy "geolocation=(), microphone=(), camera=()"')
        ng_headers.append('add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;')
        flask_headers.append('    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"')

    if "HDR-COOP-MISSING" in ids:
        covered.append("Cross-Origin-Opener-Policy (COOP)")
        ht_headers.append('  Header always set Cross-Origin-Opener-Policy "same-origin"')
        ng_headers.append('add_header Cross-Origin-Opener-Policy "same-origin" always;')
        flask_headers.append('    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"')

    if "INFO-SERVER-BANNER" in ids:
        covered.append("Hide Server / Technology Version Banners")
        ht_headers.append("  Header always unset X-Powered-By")
        ht_headers.append("  Header always unset Server")
        ng_headers.append("server_tokens off;")
        ng_headers.append("proxy_hide_header X-Powered-By;")
        flask_headers.append('    response.headers.pop("X-Powered-By", None)')

    if "CORS-WILDCARD-CREDS" in ids or "CORS-WILDCARD" in ids:
        covered.append("Restrict Permissive CORS Policy")
        ht_headers.append('  Header always set Access-Control-Allow-Origin "https://yourdomain.com"')
        ng_headers.append('add_header Access-Control-Allow-Origin "https://yourdomain.com" always;')
        flask_headers.append('    response.headers["Access-Control-Allow-Origin"] = "https://yourdomain.com"')

    if has_cookie_issue:
        covered.append("Harden Cookie Flags (HttpOnly, Secure, SameSite)")
        ht_headers.append('  Header edit Set-Cookie ^(.*)$ "$1; HttpOnly; Secure; SameSite=Lax"')
        ng_headers.append('proxy_cookie_path / "/; HttpOnly; Secure; SameSite=Lax";')
        flask_headers.append('# In Flask config: app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE="Lax")')

    if ht_headers:
        htaccess_lines.append("# DAST Shield — Auto-Generated Security Headers (.htaccess)")
        htaccess_lines.append("<IfModule mod_headers.c>")
        htaccess_lines.extend(ht_headers)
        htaccess_lines.append("</IfModule>")

    if ng_headers:
        nginx_lines.append("# DAST Shield — Auto-Generated Security Config (server {} block)")
        nginx_lines.extend(ng_headers)

    flask_lines = []
    if flask_headers:
        flask_lines.append("# DAST Shield — Auto-Generated Python (Flask) Security Headers")
        flask_lines.append("@app.after_request")
        flask_lines.append("def apply_security_headers(response):")
        for line in flask_headers:
            flask_lines.append(line)
        flask_lines.append("    return response")

    library_lines = []
    if library_upgrades:
        covered.append(f"Upgrade Outdated Frontend Libraries ({len(library_upgrades)})")
        library_lines.append("<!-- DAST Shield — Auto-Generated Library Upgrades (with SRI) -->")
        for snippet in library_upgrades.values():
            library_lines.append("")
            library_lines.append(snippet)

    return {
        "hasFixes": bool(covered),
        "coveredCount": len(covered),
        "coveredItems": covered,
        "snippets": {
            "htaccess": "\n".join(htaccess_lines).strip() if htaccess_lines else "# All audited Apache/.htaccess security controls are already configured!",
            "nginx": "\n".join(nginx_lines).strip() if nginx_lines else "# All audited Nginx security controls are already configured!",
            "python": "\n".join(flask_lines).strip() if flask_lines else "# All audited Python (Flask) security controls are already configured!",
            "libraries": "\n".join(library_lines).strip() if library_lines else "<!-- No outdated frontend libraries or CMS version leaks were detected across crawled pages! -->",
        },
    }

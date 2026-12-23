"""
DAST Shield — Core Defensive Security Scanner Engine (Python)
Audits: HTTP Security Headers, SSL/TLS Certificates, Cookies, CORS/Disclosure,
Passive HTML Posture, Multi-Page Crawling, Outdated Libraries (OWASP A06),
and OWASP Top 10 (2021) Weighted Scoring.
"""
import datetime
import re
import secrets
import socket
import ssl
import time
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse

from scanner.autofix import generate_autofix_pack
from scanner.crawler import extract_internal_links
from scanner.http_client import fetch_once, safe_fetch
from scanner.tech_detector import detect_outdated_components
from scanner.url_validator import validate_target_url


def analyze_headers(headers: dict, final_url: str) -> dict:
    findings = []
    passed = []
    is_https = final_url.lower().startswith("https://")

    # 1. HSTS
    hsts = headers.get("strict-transport-security", "")
    if not hsts:
        findings.append({
            "id": "HDR-HSTS-MISSING",
            "title": "Missing Strict-Transport-Security (HSTS) Header",
            "severity": "High" if is_https else "Medium",
            "category": "HTTP Security Headers",
            "owasp": "A05:2021 - Security Misconfiguration",
            "description": "The application does not enforce HTTPS via HSTS, leaving users exposed to protocol downgrade and SSL-stripping attacks.",
            "evidence": 'Header "Strict-Transport-Security" was not present in the HTTP response.',
            "remediation": "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
        })
    else:
        m = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
        max_age = int(m.group(1)) if m else 0
        if max_age < 15552000:
            findings.append({
                "id": "HDR-HSTS-WEAK",
                "title": "Weak HSTS max-age Duration",
                "severity": "Low",
                "category": "HTTP Security Headers",
                "owasp": "A05:2021 - Security Misconfiguration",
                "description": f"HSTS max-age is {max_age}s, shorter than the recommended 6–12 months.",
                "evidence": f"Strict-Transport-Security: {hsts}",
                "remediation": "Increase max-age to at least 31536000 (1 year) with includeSubDomains.",
            })
        else:
            passed.append({
                "id": "HDR-HSTS-PASS",
                "title": "Strict-Transport-Security (HSTS) Properly Configured",
                "category": "HTTP Security Headers",
                "evidence": f"Strict-Transport-Security: {hsts}",
            })

    # 2. CSP
    csp = headers.get("content-security-policy", "")
    if not csp:
        findings.append({
            "id": "HDR-CSP-MISSING",
            "title": "Missing Content-Security-Policy (CSP) Header",
            "severity": "High",
            "category": "HTTP Security Headers",
            "owasp": "A05:2021 - Security Misconfiguration",
            "description": "Without CSP, browsers cannot restrict unauthorized scripts or resources, increasing XSS exposure.",
            "evidence": 'Header "Content-Security-Policy" was not present.',
            "remediation": "Define a strict CSP: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'self';",
        })
    else:
        unsafe_flags = []
        if "'unsafe-inline'" in csp and "script-src 'self'" not in csp:
            unsafe_flags.append("'unsafe-inline'")
        if "'unsafe-eval'" in csp:
            unsafe_flags.append("'unsafe-eval'")
        if unsafe_flags:
            findings.append({
                "id": "HDR-CSP-UNSAFE",
                "title": "Content-Security-Policy Contains Unsafe Directives",
                "severity": "Medium",
                "category": "HTTP Security Headers",
                "owasp": "A05:2021 - Security Misconfiguration",
                "description": f"The CSP header allows {' and '.join(unsafe_flags)}, weakening XSS mitigation.",
                "evidence": f"Content-Security-Policy: {csp[:220]}",
                "remediation": "Replace unsafe-inline / unsafe-eval with nonces or SHA-256 hashes.",
            })
        else:
            passed.append({
                "id": "HDR-CSP-PASS",
                "title": "Content-Security-Policy (CSP) Present & Hardened",
                "category": "HTTP Security Headers",
                "evidence": f"Content-Security-Policy: {csp[:140]}",
            })

    # 3. X-Frame-Options
    xfo = headers.get("x-frame-options", "")
    has_frame_ancestors = "frame-ancestors" in csp.lower()
    if not xfo and not has_frame_ancestors:
        findings.append({
            "id": "HDR-XFO-MISSING",
            "title": "Missing Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)",
            "severity": "Medium",
            "category": "HTTP Security Headers",
            "owasp": "A05:2021 - Security Misconfiguration",
            "description": "The page may be embedded in an external <iframe>, risking Clickjacking attacks.",
            "evidence": 'Neither "X-Frame-Options" nor CSP "frame-ancestors" was detected.',
            "remediation": "Add header: X-Frame-Options: DENY (or SAMEORIGIN).",
        })
    else:
        passed.append({
            "id": "HDR-XFO-PASS",
            "title": "Clickjacking Protection Enabled",
            "category": "HTTP Security Headers",
            "evidence": f"X-Frame-Options: {xfo}" if xfo else "Protected via CSP frame-ancestors",
        })

    # 4. X-Content-Type-Options
    xcto = headers.get("x-content-type-options", "")
    if xcto.strip().lower() != "nosniff":
        findings.append({
            "id": "HDR-XCTO-MISSING",
            "title": "Missing or Misconfigured X-Content-Type-Options Header",
            "severity": "Medium",
            "category": "HTTP Security Headers",
            "owasp": "A05:2021 - Security Misconfiguration",
            "description": "Browsers may MIME-sniff responses away from declared Content-Type.",
            "evidence": f"X-Content-Type-Options: {xcto}" if xcto else 'Header "X-Content-Type-Options" is missing.',
            "remediation": "Add header: X-Content-Type-Options: nosniff",
        })
    else:
        passed.append({
            "id": "HDR-XCTO-PASS",
            "title": "X-Content-Type-Options Set to nosniff",
            "category": "HTTP Security Headers",
            "evidence": f"X-Content-Type-Options: {xcto}",
        })

    # 5. Referrer-Policy
    ref_policy = headers.get("referrer-policy", "")
    if not ref_policy:
        findings.append({
            "id": "HDR-REFERRER-MISSING",
            "title": "Missing Referrer-Policy Header",
            "severity": "Low",
            "category": "HTTP Security Headers",
            "owasp": "A05:2021 - Security Misconfiguration",
            "description": "Sensitive URL paths or query parameters may leak to external sites.",
            "evidence": 'Header "Referrer-Policy" was not present.',
            "remediation": "Add header: Referrer-Policy: strict-origin-when-cross-origin",
        })
    else:
        passed.append({
            "id": "HDR-REFERRER-PASS",
            "title": "Referrer-Policy Configured",
            "category": "HTTP Security Headers",
            "evidence": f"Referrer-Policy: {ref_policy}",
        })

    # 6. Permissions-Policy
    perm_policy = headers.get("permissions-policy", "")
    if not perm_policy:
        findings.append({
            "id": "HDR-PERMISSIONS-MISSING",
            "title": "Missing Permissions-Policy Header",
            "severity": "Low",
            "category": "HTTP Security Headers",
            "owasp": "A05:2021 - Security Misconfiguration",
            "description": "Permissions-Policy restricts access to browser APIs (camera, microphone, geolocation).",
            "evidence": 'Header "Permissions-Policy" was not present.',
            "remediation": "Add header: Permissions-Policy: geolocation=(), microphone=(), camera=()",
        })
    else:
        passed.append({
            "id": "HDR-PERMISSIONS-PASS",
            "title": "Permissions-Policy Configured",
            "category": "HTTP Security Headers",
            "evidence": f"Permissions-Policy: {perm_policy[:120]}",
        })

    # 7. COOP
    coop = headers.get("cross-origin-opener-policy", "")
    if not coop:
        findings.append({
            "id": "HDR-COOP-MISSING",
            "title": "Missing Cross-Origin-Opener-Policy (COOP) Header",
            "severity": "Info",
            "category": "HTTP Security Headers",
            "owasp": "A05:2021 - Security Misconfiguration",
            "description": "COOP isolates the browsing context group against cross-origin side-channel attacks.",
            "evidence": 'Header "Cross-Origin-Opener-Policy" was not present.',
            "remediation": "Add header: Cross-Origin-Opener-Policy: same-origin",
        })
    else:
        passed.append({
            "id": "HDR-COOP-PASS",
            "title": "Cross-Origin-Opener-Policy (COOP) Configured",
            "category": "HTTP Security Headers",
            "evidence": f"Cross-Origin-Opener-Policy: {coop}",
        })

    return {"findings": findings, "passed": passed}


def analyze_tls(final_url: str) -> dict:
    findings = []
    passed = []
    is_https = final_url.lower().startswith("https://")
    tls_info = {
        "httpsEnabled": is_https,
        "protocol": None,
        "issuer": None,
        "validFrom": None,
        "validTo": None,
        "daysRemaining": None,
        "authorized": None,
    }

    if not is_https:
        findings.append({
            "id": "TLS-NO-HTTPS",
            "title": "Application Served Over Unencrypted HTTP",
            "severity": "Critical",
            "category": "Transport Security (TLS/HTTPS)",
            "owasp": "A02:2021 - Cryptographic Failures",
            "description": "Traffic is served over plain HTTP and can be intercepted in transit.",
            "evidence": f"Final URL: {final_url}",
            "remediation": "Enable HTTPS with a valid TLS certificate and redirect HTTP to HTTPS.",
        })
        return {"findings": findings, "passed": passed, "tlsInfo": tls_info}

    passed.append({
        "id": "TLS-HTTPS-ENABLED",
        "title": "HTTPS Transport Enabled",
        "category": "Transport Security (TLS/HTTPS)",
        "evidence": f"Final URL uses HTTPS: {final_url}",
    })

    parts = urlparse(final_url)
    host = parts.hostname or ""
    port = parts.port or 443

    trusted = True
    cert = None
    protocol = None
    err_msg = ""

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                protocol = ssock.version()
                cert = ssock.getpeercert()
    except Exception as e:
        trusted = False
        err_msg = str(e)

    tls_info["protocol"] = protocol or "TLS"
    tls_info["authorized"] = trusted

    if not trusted:
        findings.append({
            "id": "TLS-CERT-UNTRUSTED",
            "title": "Untrusted or Invalid SSL/TLS Certificate",
            "severity": "Critical",
            "category": "Transport Security (TLS/HTTPS)",
            "owasp": "A02:2021 - Cryptographic Failures",
            "description": "The SSL/TLS certificate failed standard CA trust validation.",
            "evidence": err_msg or "Certificate validation failed.",
            "remediation": "Install a valid certificate issued by a trusted CA with complete chain.",
        })
    else:
        passed.append({
            "id": "TLS-CERT-TRUSTED",
            "title": "Valid & Trusted SSL/TLS Certificate",
            "category": "Transport Security (TLS/HTTPS)",
            "evidence": f"Certificate chain passed trusted CA validation ({tls_info['protocol']}).",
        })

    if isinstance(cert, dict):
        issuer_dict = dict(x[0] for x in cert.get("issuer", []))
        tls_info["issuer"] = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Unknown"
        not_after = cert.get("notAfter")
        if not_after:
            try:
                exp_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
                now_dt = datetime.datetime.now(datetime.timezone.utc)
                days_rem = (exp_dt - now_dt).days
                tls_info["validTo"] = exp_dt.strftime("%Y-%m-%d")
                tls_info["daysRemaining"] = days_rem
                if days_rem < 0:
                    findings.append({
                        "id": "TLS-CERT-EXPIRED",
                        "title": "SSL/TLS Certificate Has Expired",
                        "severity": "Critical",
                        "category": "Transport Security (TLS/HTTPS)",
                        "owasp": "A02:2021 - Cryptographic Failures",
                        "description": f"The SSL/TLS certificate expired {abs(days_rem)} days ago.",
                        "evidence": f"Valid To: {tls_info['validTo']}",
                        "remediation": "Renew the SSL/TLS certificate immediately.",
                    })
                elif days_rem <= 21:
                    findings.append({
                        "id": "TLS-CERT-EXPIRING-SOON",
                        "title": "SSL/TLS Certificate Expiring Soon",
                        "severity": "Medium",
                        "category": "Transport Security (TLS/HTTPS)",
                        "owasp": "A02:2021 - Cryptographic Failures",
                        "description": f"The SSL/TLS certificate expires in {days_rem} days.",
                        "evidence": f"Valid To: {tls_info['validTo']}",
                        "remediation": "Renew the certificate before expiration.",
                    })
            except Exception:
                pass

    # Check HTTP -> HTTPS redirect
    if port == 443:
        try:
            http_url = f"http://{host}{parts.path or '/'}"
            http_res = fetch_once(http_url, timeout_sec=4)
            loc = http_res["headers"].get("location", "")
            if 300 <= http_res["statusCode"] < 400 and loc.lower().startswith("https://"):
                passed.append({
                    "id": "TLS-HTTP-REDIRECT",
                    "title": "HTTP Automatically Redirects to HTTPS",
                    "category": "Transport Security (TLS/HTTPS)",
                    "evidence": f"HTTP {http_res['statusCode']} -> {loc}",
                })
            elif 200 <= http_res["statusCode"] < 300:
                findings.append({
                    "id": "TLS-NO-HTTP-REDIRECT",
                    "title": "HTTP Version Does Not Redirect to HTTPS",
                    "severity": "Medium",
                    "category": "Transport Security (TLS/HTTPS)",
                    "owasp": "A02:2021 - Cryptographic Failures",
                    "description": "Plain HTTP served content directly instead of redirecting to HTTPS.",
                    "evidence": f"GET {http_url} returned HTTP {http_res['statusCode']}",
                    "remediation": "Configure a permanent 301 redirect from HTTP to HTTPS.",
                })
        except Exception:
            pass

    return {"findings": findings, "passed": passed, "tlsInfo": tls_info}


def analyze_cookies(set_cookies: list, final_url: str) -> dict:
    findings = []
    passed = []
    is_https = final_url.lower().startswith("https://")

    if not set_cookies:
        passed.append({
            "id": "COOKIE-NONE-SET",
            "title": "No Unauthenticated Session Cookies Exposed on Landing Page",
            "category": "Cookie & Session Security",
            "evidence": "No Set-Cookie headers returned on initial request.",
        })
        return {"findings": findings, "passed": passed, "cookiesAnalyzed": 0}

    for idx, cookie_str in enumerate(set_cookies, start=1):
        parts = [p.strip() for p in cookie_str.split(";")]
        cookie_name = (parts[0].split("=", 1)[0] or f"cookie_{idx}") if parts else f"cookie_{idx}"
        attrs = [a.lower() for a in parts[1:]]

        has_httponly = "httponly" in attrs
        has_secure = "secure" in attrs
        same_site = next((a for a in attrs if a.startswith("samesite=")), "")

        missing = []
        if not has_httponly:
            missing.append("HttpOnly")
        if not has_secure:
            missing.append("Secure")
        if not same_site:
            missing.append("SameSite")

        if missing:
            sev = "Medium" if (not has_httponly or (not has_secure and is_https)) else "Low"
            findings.append({
                "id": f"COOKIE-FLAGS-{idx}",
                "title": f'Cookie "{cookie_name}" Missing Security Attributes ({", ".join(missing)})',
                "severity": sev,
                "category": "Cookie & Session Security",
                "owasp": "A07:2021 - Identification and Authentication Failures",
                "description": "Missing HttpOnly risks XSS cookie theft; missing Secure permits HTTP transmission; missing SameSite increases CSRF risk.",
                "evidence": f"Set-Cookie: {cookie_name}=***; {'; '.join(parts[1:]) or '(no attributes)'}",
                "remediation": f'Add HttpOnly; Secure; SameSite=Lax (or Strict) to cookie "{cookie_name}".',
            })
        else:
            passed.append({
                "id": f"COOKIE-PASS-{idx}",
                "title": f'Cookie "{cookie_name}" Properly Hardened',
                "category": "Cookie & Session Security",
                "evidence": f"Attributes verified: HttpOnly, Secure, {same_site}",
            })

    return {"findings": findings, "passed": passed, "cookiesAnalyzed": len(set_cookies)}


def analyze_disclosure_cors(headers: dict, final_url: str) -> dict:
    findings = []
    passed = []

    exposed = []
    for key in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        val = headers.get(key, "")
        if val:
            if key != "server" or re.search(r"\d+\.\d+|php|apache/|nginx/|express|werkzeug", val, re.IGNORECASE):
                exposed.append(f"{key}: {val}")

    if exposed:
        findings.append({
            "id": "INFO-SERVER-BANNER",
            "title": "Server / Technology Version Disclosure via HTTP Headers",
            "severity": "Low",
            "category": "Information Disclosure & CORS",
            "owasp": "A05:2021 - Security Misconfiguration",
            "description": "Backend technology or version details are disclosed in HTTP response headers.",
            "evidence": " | ".join(exposed),
            "remediation": "Disable version banners (ServerTokens Prod, server_tokens off, remove X-Powered-By).",
        })
    else:
        passed.append({
            "id": "INFO-SERVER-BANNER-PASS",
            "title": "No Detailed Technology Versions Disclosed in Headers",
            "category": "Information Disclosure & CORS",
            "evidence": "No X-Powered-By or detailed Server version strings detected.",
        })

    acao = headers.get("access-control-allow-origin", "")
    acac = headers.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        findings.append({
            "id": "CORS-WILDCARD-CREDS",
            "title": "Dangerous CORS Configuration (Wildcard Origin with Credentials)",
            "severity": "High",
            "category": "Information Disclosure & CORS",
            "owasp": "A01:2021 - Broken Access Control",
            "description": "Combining Access-Control-Allow-Origin: * with credentials is insecure.",
            "evidence": f"Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: {acac}",
            "remediation": "Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
        })
    elif acao == "*":
        findings.append({
            "id": "CORS-WILDCARD",
            "title": "Overly Permissive CORS Policy (Access-Control-Allow-Origin: *)",
            "severity": "Info",
            "category": "Information Disclosure & CORS",
            "owasp": "A05:2021 - Security Misconfiguration",
            "description": "Any external origin can read responses via CORS. Ensure no private data is served.",
            "evidence": "Access-Control-Allow-Origin: *",
            "remediation": "Restrict CORS to trusted origins unless this is a public API.",
        })
    else:
        passed.append({
            "id": "CORS-PASS",
            "title": "No Overly Permissive Wildcard CORS Policy Detected",
            "category": "Information Disclosure & CORS",
            "evidence": f"Access-Control-Allow-Origin: {acao}" if acao else "Default same-origin policy in effect.",
        })

    parts = urlparse(final_url)
    origin = f"{parts.scheme}://{parts.hostname}{f':{parts.port}' if parts.port else ''}"

    try:
        sec_res = fetch_once(f"{origin}/.well-known/security.txt", timeout_sec=3)
        if sec_res["statusCode"] == 200 and "contact:" in sec_res["body"].lower():
            passed.append({
                "id": "META-SECURITY-TXT-PASS",
                "title": "RFC 9116 security.txt Policy Found",
                "category": "Information Disclosure & CORS",
                "evidence": f"{origin}/.well-known/security.txt is present.",
            })
        else:
            findings.append({
                "id": "META-SECURITY-TXT-MISSING",
                "title": "Missing /.well-known/security.txt Disclosure Policy",
                "severity": "Info",
                "category": "Information Disclosure & CORS",
                "owasp": "A05:2021 - Security Misconfiguration",
                "description": "Publishing security.txt (RFC 9116) gives ethical researchers a clear disclosure contact.",
                "evidence": f"GET {origin}/.well-known/security.txt returned HTTP {sec_res['statusCode']}",
                "remediation": "Create /.well-known/security.txt with Contact and Expires fields.",
            })
    except Exception:
        pass

    return {"findings": findings, "passed": passed}


def analyze_html(html_body: str, final_url: str, content_type: str) -> dict:
    findings = []
    passed = []
    meta = {"title": None, "formsCount": 0, "externalScriptsCount": 0}

    if not html_body or (content_type and "html" not in content_type.lower()):
        return {"findings": findings, "passed": passed, "meta": meta}

    is_https = final_url.lower().startswith("https://")
    target_host = (urlparse(final_url).hostname or "").lower()

    tm = re.search(r"<title[^>]*>([\s\S]*?)</title>", html_body, re.IGNORECASE)
    if tm:
        meta["title"] = re.sub(r"\s+", " ", tm.group(1)).strip()[:120]

    # Mixed content
    if is_https:
        mixed = re.findall(r'<(?:script|link|img|iframe)\b[^>]*(?:src|href)=["\'](http://[^"\']+)["\']', html_body, re.IGNORECASE)
        if mixed:
            findings.append({
                "id": "HTML-MIXED-CONTENT",
                "title": "Mixed Content Detected (Insecure HTTP Resources on HTTPS Page)",
                "severity": "Medium",
                "category": "HTML & Client-Side Posture",
                "owasp": "A02:2021 - Cryptographic Failures",
                "description": "The HTTPS page loads assets over unencrypted HTTP.",
                "evidence": " | ".join(mixed[:5]),
                "remediation": "Update all resource URLs to use HTTPS.",
            })
        else:
            passed.append({
                "id": "HTML-MIXED-CONTENT-PASS",
                "title": "No Mixed HTTP Content Detected",
                "category": "HTML & Client-Side Posture",
                "evidence": "All inspected resource references use HTTPS or relative paths.",
            })

    # External scripts missing SRI
    missing_sri = []
    for attrs in re.findall(r"<script\b([^>]*)>", html_body, re.IGNORECASE):
        src_m = re.search(r'\bsrc=["\'](https?://[^"\']+)["\']', attrs, re.IGNORECASE)
        if src_m:
            src_url = src_m.group(1)
            src_host = (urlparse(src_url).hostname or "").lower()
            if src_host and src_host != target_host:
                meta["externalScriptsCount"] += 1
                if not re.search(r'\bintegrity=["\'][^"\']+["\']', attrs, re.IGNORECASE):
                    if len(missing_sri) < 5:
                        missing_sri.append(src_url)

    if missing_sri:
        findings.append({
            "id": "HTML-MISSING-SRI",
            "title": "Third-Party Scripts Missing Subresource Integrity (SRI)",
            "severity": "Low",
            "category": "HTML & Client-Side Posture",
            "owasp": "A08:2021 - Software and Data Integrity Failures",
            "description": "External JavaScript files are loaded without an integrity hash attribute.",
            "evidence": " | ".join(missing_sri),
            "remediation": 'Add integrity="sha384-..." and crossorigin="anonymous" to third-party <script> tags.',
        })
    elif meta["externalScriptsCount"] > 0:
        passed.append({
            "id": "HTML-SRI-PASS",
            "title": "All Third-Party Scripts Use Subresource Integrity (SRI)",
            "category": "HTML & Client-Side Posture",
            "evidence": f"{meta['externalScriptsCount']} external script(s) verified.",
        })

    # Insecure HTTP form actions
    insecure_forms = []
    form_attrs_list = re.findall(r"<form\b([^>]*)>", html_body, re.IGNORECASE)
    meta["formsCount"] = len(form_attrs_list)
    for attrs in form_attrs_list:
        act_m = re.search(r'\baction=["\'](http://[^"\']+)["\']', attrs, re.IGNORECASE)
        if act_m and len(insecure_forms) < 5:
            insecure_forms.append(act_m.group(1))

    if insecure_forms:
        findings.append({
            "id": "HTML-INSECURE-FORM",
            "title": "HTML Form Submits Data Over Unencrypted HTTP",
            "severity": "High",
            "category": "HTML & Client-Side Posture",
            "owasp": "A02:2021 - Cryptographic Failures",
            "description": "One or more HTML forms submit user data to an unencrypted http:// endpoint.",
            "evidence": " | ".join(insecure_forms),
            "remediation": "Change form action URLs to HTTPS or relative paths served over HTTPS.",
        })
    elif meta["formsCount"] > 0:
        passed.append({
            "id": "HTML-FORMS-HTTPS-PASS",
            "title": "All Detected HTML Forms Use Secure Submission Targets",
            "category": "HTML & Client-Side Posture",
            "evidence": f"{meta['formsCount']} form(s) inspected; none submit over plain HTTP.",
        })

    # Reverse tabnabbing
    unsafe_blank = 0
    for attrs in re.findall(r'<a\b([^>]*target=["\']_blank["\'][^>]*)>', html_body, re.IGNORECASE):
        if not re.search(r'\brel=["\'][^"\']*(?:noopener|noreferrer)[^"\']*["\']', attrs, re.IGNORECASE):
            unsafe_blank += 1

    if unsafe_blank > 0:
        findings.append({
            "id": "HTML-TARGET-BLANK",
            "title": 'External Links Using target="_blank" Without rel="noopener"',
            "severity": "Info",
            "category": "HTML & Client-Side Posture",
            "owasp": "A05:2021 - Security Misconfiguration",
            "description": f'Found {unsafe_blank} link(s) opening in a new tab without rel="noopener noreferrer".',
            "evidence": f'{unsafe_blank} anchor tag(s) missing rel="noopener"',
            "remediation": 'Add rel="noopener noreferrer" to all links using target="_blank".',
        })

    return {"findings": findings, "passed": passed, "meta": meta}


def calculate_score(findings: list, passed: list) -> dict:
    weights = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3, "Info": 0}
    order = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4, "Info": 5}
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0, "Passed": len(passed)}

    penalty = 0
    owasp_map = {}

    for f in findings:
        sev = f.get("severity", "Info")
        if sev in counts:
            counts[sev] += 1
        penalty += weights.get(sev, 0)
        owasp = f.get("owasp")
        if owasp:
            owasp_map[owasp] = owasp_map.get(owasp, 0) + 1

    score = max(0, min(100, 100 - penalty))

    if score >= 95 and counts["Critical"] == 0 and counts["High"] == 0:
        grade = "A+"
    elif score >= 85 and counts["Critical"] == 0:
        grade = "A"
    elif score >= 70 and counts["Critical"] == 0:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    if counts["Critical"] > 0 or score < 45:
        risk_level = "Critical"
    elif counts["High"] > 0 or score < 65:
        risk_level = "High"
    elif counts["Medium"] > 0 or score < 85:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    sorted_findings = sorted(findings, key=lambda x: order.get(x.get("severity", "Info"), 99))
    owasp_breakdown = [
        {"category": k, "count": v}
        for k, v in sorted(owasp_map.items(), key=lambda kv: kv[1], reverse=True)
    ]

    return {
        "score": score,
        "grade": grade,
        "riskLevel": risk_level,
        "counts": counts,
        "owaspBreakdown": owasp_breakdown,
        "sortedFindings": sorted_findings,
    }


def _tag_page_url(findings: list, page_url: str) -> list:
    for f in findings:
        if not f.get("pageUrl"):
            f["pageUrl"] = page_url
    return findings


def run_security_scan(raw_url: str, crawl_site: bool = True, max_pages: int = 6) -> dict:
    start_time = time.time()
    scan_id = secrets.token_hex(6)
    max_pages = max(1, min(8, int(max_pages)))

    validated = validate_target_url(raw_url)
    response = safe_fetch(validated["url"], timeout_sec=8)
    final_url = response["finalUrl"]

    headers_audit = analyze_headers(response["headers"], final_url)
    tls_audit = analyze_tls(final_url)
    cookies_audit = analyze_cookies(response["setCookies"], final_url)
    disclosure_audit = analyze_disclosure_cors(response["headers"], final_url)
    html_audit = analyze_html(response["body"], final_url, response["headers"].get("content-type", ""))
    tech_audit = detect_outdated_components(response["body"], final_url)

    primary_findings = (
        _tag_page_url(tls_audit["findings"], final_url)
        + _tag_page_url(headers_audit["findings"], final_url)
        + _tag_page_url(cookies_audit["findings"], final_url)
        + _tag_page_url(disclosure_audit["findings"], final_url)
        + _tag_page_url(html_audit["findings"], final_url)
        + tech_audit["findings"]
    )

    all_findings = list(primary_findings)
    all_passed = (
        tls_audit["passed"]
        + headers_audit["passed"]
        + cookies_audit["passed"]
        + disclosure_audit["passed"]
        + html_audit["passed"]
    )

    all_upgrades = dict(tech_audit["upgrades"])
    all_detected_libs = list(tech_audit["detected"])
    crawled_pages = [{
        "url": final_url,
        "statusCode": response["statusCode"],
        "title": html_audit["meta"]["title"] or "(No Title)",
        "issuesCount": len(primary_findings),
        "outdatedLibs": sum(1 for d in tech_audit["detected"] if d.get("outdated")),
    }]

    # Multi-page same-origin crawl (capped at 5s budget for fast serverless response)
    if crawl_site and "html" in response["headers"].get("content-type", "text/html").lower():
        visited = {final_url.rstrip("/")}
        candidates = extract_internal_links(response["body"], final_url, limit=15)
        deadline = time.time() + 5.0

        seen_keys = set()
        for f in all_findings:
            seen_keys.add(f"{f.get('id', '')}|{f.get('pageUrl', '')}")
            if f.get("id", "").startswith("HDR-"):
                seen_keys.add(f"SITE_HDR|{f.get('id', '')}")

        for link_url in candidates:
            if len(crawled_pages) >= max_pages or time.time() > deadline:
                break
            norm = link_url.rstrip("/")
            if norm in visited:
                continue
            visited.add(norm)

            try:
                sub_res = safe_fetch(link_url, timeout_sec=3)
                sub_url = sub_res["finalUrl"]
                sub_ct = sub_res["headers"].get("content-type", "")

                sub_headers = analyze_headers(sub_res["headers"], sub_url)
                sub_cookies = analyze_cookies(sub_res["setCookies"], sub_url)
                sub_html = analyze_html(sub_res["body"], sub_url, sub_ct)
                sub_tech = detect_outdated_components(sub_res["body"], sub_url)

                page_findings = (
                    _tag_page_url(sub_headers["findings"], sub_url)
                    + _tag_page_url(sub_cookies["findings"], sub_url)
                    + _tag_page_url(sub_html["findings"], sub_url)
                    + sub_tech["findings"]
                )

                for pf in page_findings:
                    fid = pf.get("id", "")
                    if fid.startswith("HDR-") and f"SITE_HDR|{fid}" in seen_keys:
                        continue
                    dedup_key = f"{fid}|{pf.get('pageUrl', sub_url)}"
                    if dedup_key not in seen_keys:
                        seen_keys.add(dedup_key)
                        all_findings.append(pf)

                for uk, uv in sub_tech["upgrades"].items():
                    all_upgrades.setdefault(uk, uv)
                all_detected_libs.extend(sub_tech["detected"])

                crawled_pages.append({
                    "url": sub_url,
                    "statusCode": sub_res["statusCode"],
                    "title": sub_html["meta"]["title"] or "(No Title)",
                    "issuesCount": len(page_findings),
                    "outdatedLibs": sum(1 for d in sub_tech["detected"] if d.get("outdated")),
                })
            except Exception:
                continue

    summary = calculate_score(all_findings, all_passed)
    autofix = generate_autofix_pack(summary["sortedFindings"], all_upgrades)
    duration_ms = int(round((time.time() - start_time) * 1000))

    inspected_headers = dict(response["headers"])
    if response["setCookies"]:
        inspected_headers["set-cookie"] = f"{len(response['setCookies'])} cookie(s) redacted"

    return {
        "id": scan_id,
        "scannedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "durationMs": duration_ms,
        "crawlEnabled": crawl_site,
        "pagesScanned": len(crawled_pages),
        "crawledPages": crawled_pages,
        "detectedLibraries": all_detected_libs,
        "target": {
            "inputUrl": validated["url"],
            "finalUrl": final_url,
            "hostname": urlparse(final_url).hostname or validated["host"],
            "resolvedIp": validated["resolvedIp"],
            "httpStatus": response["statusCode"],
            "pageTitle": html_audit["meta"]["title"],
            "redirects": len(response["redirectChain"]),
        },
        "tls": tls_audit["tlsInfo"],
        "stats": {
            "score": summary["score"],
            "grade": summary["grade"],
            "riskLevel": summary["riskLevel"],
            "counts": summary["counts"],
            "formsCount": html_audit["meta"]["formsCount"],
            "externalScriptsCount": html_audit["meta"]["externalScriptsCount"],
            "cookiesAnalyzed": cookies_audit["cookiesAnalyzed"],
        },
        "owaspBreakdown": summary["owaspBreakdown"],
        "findings": summary["sortedFindings"],
        "passed": all_passed,
        "autofix": autofix,
        "responseHeaders": inspected_headers,
    }

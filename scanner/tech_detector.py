"""
Outdated Frontend Library & CMS Component Detector (OWASP A06:2021)
Passively inspects HTML <script>, <link>, and <meta name="generator"> tags
to detect outdated libraries and generate modern upgrade snippets with SRI.
"""
import re


def _ver_tuple(ver_str: str) -> tuple:
    parts = re.findall(r"\d+", ver_str)
    return tuple(int(p) for p in parts[:3]) + (0,) * max(0, 3 - len(parts))


def detect_outdated_components(html_body: str, page_url: str) -> dict:
    findings = []
    detected = []
    upgrades = {}

    if not html_body:
        return {"findings": findings, "detected": detected, "upgrades": upgrades}

    # 1. jQuery
    m = re.search(r"jquery[-.](\d+\.\d+\.\d+)(?:\.min)?\.js", html_body, re.IGNORECASE) or re.search(
        r"jquery/(\d+\.\d+\.\d+)/jquery", html_body, re.IGNORECASE
    )
    if m:
        ver = m.group(1)
        is_old = _ver_tuple(ver) < (3, 7, 0)
        detected.append({"name": "jQuery", "version": ver, "outdated": is_old, "pageUrl": page_url})
        if is_old:
            sev = "High" if _ver_tuple(ver) < (3, 5, 0) else "Medium"
            findings.append({
                "id": "LIB-JQUERY-OUTDATED",
                "title": f"Outdated jQuery Library Detected (v{ver})",
                "severity": sev,
                "category": "Outdated Components (OWASP A06)",
                "owasp": "A06:2021 - Vulnerable and Outdated Components",
                "pageUrl": page_url,
                "description": f"jQuery v{ver} is outdated. Versions prior to 3.5.0 contain known DOM XSS vulnerabilities (CVE-2020-11022 / CVE-2020-11023).",
                "evidence": f'Matched "{m.group(0)}" on {page_url}',
                "remediation": "Upgrade to jQuery 3.7.1 with Subresource Integrity (SRI). See the Auto-Fix Library Upgrades tab.",
            })
            upgrades["jquery"] = (
                f"<!-- Upgrade jQuery {ver} -> 3.7.1 (with SRI) -->\n"
                '<script src="https://code.jquery.com/jquery-3.7.1.min.js" '
                'integrity="sha256-/JqT3SQfawRcv/BIHPThkBvs0OEvtFFmqPF/lYI/Cxo=" '
                'crossorigin="anonymous"></script>'
            )

    # 2. Bootstrap
    m = re.search(r"bootstrap/(\d+\.\d+\.\d+)/", html_body, re.IGNORECASE) or re.search(
        r"bootstrap[-.@](\d+\.\d+\.\d+)(?:\.min)?\.(?:js|css)", html_body, re.IGNORECASE
    ) or re.search(r"bootstrap@(\d+\.\d+\.\d+)", html_body, re.IGNORECASE)
    if m:
        ver = m.group(1)
        is_old = _ver_tuple(ver) < (5, 3, 0)
        detected.append({"name": "Bootstrap", "version": ver, "outdated": is_old, "pageUrl": page_url})
        if is_old:
            sev = "Medium" if _ver_tuple(ver) < (4, 0, 0) else "Low"
            findings.append({
                "id": "LIB-BOOTSTRAP-OUTDATED",
                "title": f"Outdated Bootstrap Framework Detected (v{ver})",
                "severity": sev,
                "category": "Outdated Components (OWASP A06)",
                "owasp": "A06:2021 - Vulnerable and Outdated Components",
                "pageUrl": page_url,
                "description": f"Bootstrap v{ver} is outdated or End-of-Life (Bootstrap 3.x & 4.x no longer receive security patches).",
                "evidence": f'Matched "{m.group(0)}" on {page_url}',
                "remediation": "Upgrade to Bootstrap 5.3.3 with SRI attributes. See the Auto-Fix Library Upgrades tab.",
            })
            upgrades["bootstrap"] = (
                f"<!-- Upgrade Bootstrap {ver} -> 5.3.3 (CSS + JS Bundle with SRI) -->\n"
                '<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" '
                'integrity="sha384-QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH" crossorigin="anonymous">\n'
                '<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js" '
                'integrity="sha384-YvpcrYf0tY3lHB60NNkmXc5s9fDVZLESaAA55NDzOxhy9GkcIdslK1eN7N6jIeHz" crossorigin="anonymous"></script>'
            )

    # 3. AngularJS 1.x
    m = re.search(r"angular(?:\.min)?\.js|angularjs/(1\.\d+\.\d+)", html_body, re.IGNORECASE)
    if m:
        ver = m.group(1) or "1.x"
        detected.append({"name": "AngularJS", "version": ver, "outdated": True, "pageUrl": page_url})
        findings.append({
            "id": "LIB-ANGULARJS-EOL",
            "title": f"End-of-Life AngularJS ({ver}) Detected",
            "severity": "High",
            "category": "Outdated Components (OWASP A06)",
            "owasp": "A06:2021 - Vulnerable and Outdated Components",
            "pageUrl": page_url,
            "description": "AngularJS 1.x reached End-of-Life in December 2021 and no longer receives security fixes.",
            "evidence": f'Matched "{m.group(0)}" on {page_url}',
            "remediation": "Migrate from AngularJS 1.x to modern Angular, React, or Vue 3.",
        })
        upgrades["angularjs"] = (
            "<!-- AngularJS 1.x is End-of-Life: Migrate to modern Angular / React / Vue 3 -->"
        )

    # 4. Lodash < 4.17.21
    m = re.search(r"lodash(?:/|[-.@])(\d+\.\d+\.\d+)", html_body, re.IGNORECASE)
    if m:
        ver = m.group(1)
        is_old = _ver_tuple(ver) < (4, 17, 21)
        detected.append({"name": "Lodash", "version": ver, "outdated": is_old, "pageUrl": page_url})
        if is_old:
            findings.append({
                "id": "LIB-LODASH-OUTDATED",
                "title": f"Vulnerable Outdated Lodash Detected (v{ver})",
                "severity": "High",
                "category": "Outdated Components (OWASP A06)",
                "owasp": "A06:2021 - Vulnerable and Outdated Components",
                "pageUrl": page_url,
                "description": "Lodash versions below 4.17.21 are affected by Prototype Pollution and ReDoS vulnerabilities.",
                "evidence": f'Matched "{m.group(0)}" on {page_url}',
                "remediation": "Upgrade to Lodash 4.17.21 or native ES6+ methods.",
            })
            upgrades["lodash"] = (
                f"<!-- Upgrade Lodash {ver} -> 4.17.21 -->\n"
                '<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js" crossorigin="anonymous"></script>'
            )

    # 5. Exposed CMS Meta Generator
    m = re.search(r'<meta\b[^>]*name=["\']generator["\'][^>]*content=["\']([^"\']+)["\']', html_body, re.IGNORECASE)
    if m:
        gen = m.group(1).strip()
        detected.append({"name": "CMS Generator", "version": gen, "outdated": True, "pageUrl": page_url})
        findings.append({
            "id": "CMS-GENERATOR-EXPOSED",
            "title": f"CMS Version Disclosed via Meta Generator ({gen})",
            "severity": "Low",
            "category": "Outdated Components (OWASP A06)",
            "owasp": "A06:2021 - Vulnerable and Outdated Components",
            "pageUrl": page_url,
            "description": 'The HTML exposes the exact CMS and version via <meta name="generator">.',
            "evidence": f'<meta name="generator" content="{gen}"> on {page_url}',
            "remediation": "Remove the meta generator tag and keep CMS core & plugins updated.",
        })
        if "wordpress" in gen.lower():
            upgrades["wordpress_gen"] = (
                "<!-- WordPress: Add this to functions.php to hide generator version -->\n"
                "<?php remove_action('wp_head', 'wp_generator'); ?>"
            )

    return {"findings": findings, "detected": detected, "upgrades": upgrades}

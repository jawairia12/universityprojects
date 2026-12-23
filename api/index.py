"""
DAST Shield — Python (Flask) Entrypoint for Vercel Serverless & Local Runs
"""
import datetime
import json
import os
import re
import sys

# Ensure project root is on sys.path for Vercel serverless imports
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from flask import Flask, Response, jsonify, make_response, render_template, request

from scanner.comparator import compare_scans
from scanner.engine import run_security_scan
from scanner.html_report import generate_html_report
from scanner.storage import (
    check_rate_limit,
    delete_scan_by_id,
    get_scan_by_id,
    list_scans_summary,
    save_scan,
)

app = Flask(
    __name__,
    template_folder=os.path.join(ROOT_DIR, "templates"),
    static_folder=os.path.join(ROOT_DIR, "static"),
)


def _extract_python_snippet(rel_path: str, marker: str, max_lines: int = 26) -> dict:
    allowed = {
        "scanner/url_validator.py",
        "scanner/http_client.py",
        "scanner/engine.py",
        "scanner/crawler.py",
        "scanner/tech_detector.py",
        "scanner/autofix.py",
        "scanner/comparator.py",
        "scanner/storage.py",
        "scanner/html_report.py",
        "api/index.py",
        "static/app.js",
    }
    if rel_path not in allowed:
        return {"line": 1, "code": "# File not in allowlist"}
    full_path = os.path.join(ROOT_DIR, rel_path)
    if not os.path.exists(full_path):
        return {"line": 1, "code": f"# File {rel_path} not found"}
    try:
        with open(full_path, "r", encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except Exception:
        return {"line": 1, "code": "# Unable to read file"}
    start_idx = 0
    for idx, text in enumerate(lines):
        if marker.lower() in text.lower():
            start_idx = max(0, idx - 1)
            break
    return {"line": start_idx + 1, "code": "\n".join(lines[start_idx : start_idx + max_lines])}


def _build_viva_index() -> list:
    raw_topics = [
        {
            "tag": "SSRF Protection",
            "keywords": "ssrf ip block private localhost dns security url validation safe server internal network",
            "title_ur": "SSRF پروٹیکشن اور URL ویلیڈیشن (Python)",
            "title_en": "SSRF Protection & URL Validation (Python)",
            "answer_ur": "Python کے ipaddress اور socket.getaddrinfo کے ذریعے DNS چیک کیا جاتا ہے کہ IP پبلک ہے۔ localhost یا پرائیویٹ IP (127.0.0.1, 192.168.x.x) فوراً بلاک ہو جاتے ہیں۔",
            "answer_en": "Uses Python's ipaddress and socket.getaddrinfo to verify every resolved IP is globally routable, blocking localhost and private/reserved IP ranges.",
            "file": "scanner/url_validator.py",
            "fn": "validate_target_url",
            "marker": "def validate_target_url",
        },
        {
            "tag": "SSL / TLS",
            "keywords": "ssl tls https certificate expiry redirect encryption crypto a02 lock tala expire trusted",
            "title_ur": "SSL/TLS سرٹیفکیٹ اور HTTPS چیک (Python)",
            "title_en": "SSL/TLS Certificate & HTTPS Audit (Python)",
            "answer_ur": "Python کے ssl اور socket ماڈیولز سے TLS handshake چیک کیا جاتا ہے کہ HTTPS آن ہے، سرٹیفکیٹ Trusted ہے، کتنے دن باقی ہیں، اور HTTP سے HTTPS ری ڈائریکٹ کام کرتا ہے۔",
            "answer_en": "Inspects the TLS handshake via Python's ssl and socket modules to verify CA trust, TLS version, certificate expiry days, and HTTP-to-HTTPS redirects.",
            "file": "scanner/engine.py",
            "fn": "analyze_tls",
            "marker": "def analyze_tls",
        },
        {
            "tag": "Security Headers",
            "keywords": "headers header hsts csp x-frame clickjacking xss nosniff referrer permissions coop a05",
            "title_ur": "7 HTTP سیکیورٹی ہیڈرز کا آڈٹ",
            "title_en": "7 HTTP Security Headers Audit (OWASP)",
            "answer_ur": "OWASP کے 7 اہم ہیڈرز (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP) چیک کر کے XSS اور Clickjacking سے بچاؤ کی جانچ کرتا ہے۔",
            "answer_en": "Audits 7 OWASP Secure Headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP).",
            "file": "scanner/engine.py",
            "fn": "analyze_headers",
            "marker": "def analyze_headers",
        },
        {
            "tag": "Cookies",
            "keywords": "cookie cookies session httponly secure samesite csrf hijack auth a07",
            "title_ur": "کوکیز اور سیشن سیکیورٹی چیک",
            "title_en": "Cookie & Session Hardening Audit",
            "answer_ur": "Set-Cookie ہیڈر میں HttpOnly، Secure اور SameSite فلیگز چیک کرتا ہے تاکہ سیشن ہائی جیکنگ اور CSRF روکا جا سکے۔",
            "answer_en": "Parses Set-Cookie headers to verify HttpOnly, Secure, and SameSite attributes against session hijacking and CSRF.",
            "file": "scanner/engine.py",
            "fn": "analyze_cookies",
            "marker": "def analyze_cookies",
        },
        {
            "tag": "Multi-Page Crawler",
            "keywords": "crawler crawl pages page all pages multi page links internal website full scan poori sab",
            "title_ur": "پوری ویب سائٹ کا ملٹی پیج کرالر (Python Crawler)",
            "title_en": "Same-Origin Multi-Page Crawler (Python)",
            "answer_ur": "اسی ڈومین کے اندرونی لنکس نکال کر 6 پیجز تک محفوظ طریقے سے اسکین کرتا ہے اور ہر مسئلے کے ساتھ Exact Page URL دکھاتا ہے۔",
            "answer_en": "Extracts same-domain internal links and safely crawls up to 6 pages (skipping media and logout routes), tagging every finding with its exact page URL.",
            "file": "scanner/crawler.py",
            "fn": "extract_internal_links",
            "marker": "def extract_internal_links",
        },
        {
            "tag": "Outdated Libraries",
            "keywords": "old outdated purana purani library libraries jquery bootstrap angular lodash wordpress cms a06 version upgrade",
            "title_ur": "پرانی لائبریریاں اور CMS ڈیٹیکٹر (OWASP A06)",
            "title_en": "Outdated Library & CMS Detector (OWASP A06)",
            "answer_ur": "پرانے jQuery، Bootstrap، AngularJS، Lodash اور WordPress ورژن پکڑ کر جدید SRI اپ گریڈ کوڈ خودکار بناتا ہے۔",
            "answer_en": "Detects outdated frontend frameworks (jQuery, Bootstrap, AngularJS, Lodash) and CMS generator leaks, generating modern SRI upgrade tags.",
            "file": "scanner/tech_detector.py",
            "fn": "detect_outdated_components",
            "marker": "def detect_outdated_components",
        },
        {
            "tag": "Auto-Fix Generator",
            "keywords": "autofix auto fix code generator htaccess nginx python flask remediation solution theek sahi",
            "title_ur": "⚡ Auto-Fix کوڈ جنریٹر (.htaccess / Nginx / Python Flask / Libraries)",
            "title_en": "Auto-Fix Code Generator (.htaccess / Nginx / Python Flask / Libraries)",
            "answer_ur": "صرف پائے جانے والے مسائل کے مطابق Apache، Nginx، Python Flask اور Library Upgrade کوڈ خودکار تیار کرتا ہے۔",
            "answer_en": "Generates tailored Apache (.htaccess), Nginx, Python (Flask @app.after_request), and HTML/SRI library upgrade snippets for detected issues.",
            "file": "scanner/autofix.py",
            "fn": "generate_autofix_pack",
            "marker": "def generate_autofix_pack",
        },
        {
            "tag": "Score & Grade",
            "keywords": "score grade marks number owasp calculation calculate risk critical high medium low penalty a+ f",
            "title_ur": "سیکیورٹی اسکور (0–100) اور گریڈ (A+ سے F)",
            "title_en": "Weighted Security Score (0–100) & Grade (A+ to F)",
            "answer_ur": "شدت کے حساب سے نمبر کاٹ کر 0–100 اسکور، A+ تا F گریڈ اور OWASP Top 10 کیٹیگریز بناتا ہے۔",
            "answer_en": "Applies severity-weighted deductions (Critical -25, High -15, Medium -8, Low -3) to compute the final score, grade, and OWASP Top 10 breakdown.",
            "file": "scanner/engine.py",
            "fn": "calculate_score",
            "marker": "def calculate_score",
        },
        {
            "tag": "HTTP / urllib Fetch",
            "keywords": "http urllib curl request fetch network redirect non destructive get",
            "title_ur": "محفوظ نان-ڈسٹرکٹیو Python HTTP کلائنٹ",
            "title_en": "Safe Non-Destructive Python HTTP Client (urllib)",
            "answer_ur": "Python کے urllib.request سے محفوظ GET ریکوئسٹ بھیجتا ہے، 512KB لمٹ اور ہر ری ڈائریکٹ پر SSRF چیک لگاتا ہے۔",
            "answer_en": "Performs read-only GET requests with Python urllib, a 512 KB cap, timeouts, and hop-by-hop redirect SSRF validation.",
            "file": "scanner/http_client.py",
            "fn": "fetch_once",
            "marker": "def fetch_once",
        },
        {
            "tag": "CORS & Disclosure",
            "keywords": "cors server banner x-powered-by disclosure robots security.txt info leak",
            "title_ur": "CORS، سرور بینر اور Info Disclosure چیک",
            "title_en": "CORS Policy & Information Disclosure Audit",
            "answer_ur": "چیک کرتا ہے کہ کہیں سرور اپنا ورژن (X-Powered-By / Server) لیک تو نہیں کر رہا، CORS * کھلا تو نہیں، اور /.well-known/security.txt چیک کرتا ہے۔",
            "answer_en": "Detects exposed server/framework version banners, overly permissive wildcard CORS policies, and RFC 9116 security.txt.",
            "file": "scanner/engine.py",
            "fn": "analyze_disclosure_cors",
            "marker": "def analyze_disclosure_cors",
        },
        {
            "tag": "HTML Passive Check",
            "keywords": "html mixed content form insecure sri integrity target blank tabnabbing",
            "title_ur": "Passive HTML سیکیورٹی آڈٹ",
            "title_en": "Passive HTML Client-Side Security Audit",
            "answer_ur": "HTTPS پیج پر غیر محفوظ HTTP لنکس (Mixed Content)، plain HTTP فارمز، اور SRI کے بغیر تھرڈ پارٹی اسکرپٹس کو پکڑتا ہے۔",
            "answer_en": "Passively inspects HTML to flag Mixed Content, insecure HTTP form actions, third-party scripts missing SRI, and unsafe target=\"_blank\" links.",
            "file": "scanner/engine.py",
            "fn": "analyze_html",
            "marker": "def analyze_html",
        },
        {
            "tag": "History & Rate Limit",
            "keywords": "history database storage json save delete rate limit spam abuse purane scan",
            "title_ur": "اسکین ہسٹری اسٹوریج اور ریٹ لیمیٹنگ",
            "title_en": "Scan History Storage & IP Rate Limiting",
            "answer_ur": "سرورلیس /tmp اسٹوریج + براؤزر localStorage میں ہسٹری سیو کرتا ہے اور IP کے حساب سے 15 منٹ میں 25 اسکینز کی حد لگاتا ہے۔",
            "answer_en": "Stores history in serverless /tmp JSON (mirrored in browser localStorage) and enforces an IP rate limit of 25 scans per 15 minutes.",
            "file": "scanner/storage.py",
            "fn": "check_rate_limit",
            "marker": "def check_rate_limit",
        },
        {
            "tag": "Frontend API Call",
            "keywords": "frontend js javascript fetch api scan button ui dashboard ajax",
            "title_ur": "فرنٹ اینڈ سے بیک اینڈ Flask API کال (JavaScript)",
            "title_en": "Frontend Fetch API Integration (static/app.js)",
            "answer_ur": "جب یوزر Start Security Scan دباتا ہے تو static/app.js کا Fetch API کوڈ JSON ڈیٹا /api/scan کو بھیجتا ہے اور رزلٹ فوراً دکھاتا ہے۔",
            "answer_en": "Sends JSON scan requests from static/app.js via Fetch API to Flask /api/scan and dynamically renders findings, crawled pages, and Auto-Fix tabs.",
            "file": "static/app.js",
            "fn": "scanForm submit -> /api/scan",
            "marker": "scanForm.addEventListener",
        },
        {
            "tag": "Scan Comparison (Diff)",
            "keywords": "compare comparison diff before after side by side improvement fixed delta",
            "title_ur": "Before vs. After اسکین کمپریزن (Side-by-Side Diff)",
            "title_en": "Before vs. After Scan Comparison (Diff Engine)",
            "answer_ur": "کسی بھی دو اسکینز کا موازنہ کر کے سیکیورٹی اسکور کا فرق (+Points)، حل شدہ مسائل (Fixed)، نئے مسائل (New) اور باقی مسائل دکھاتا ہے۔",
            "answer_en": "Compares any two scan reports side-by-side to compute score delta, severity changes, fixed issues, newly introduced issues, and remaining findings.",
            "file": "scanner/comparator.py",
            "fn": "compare_scans",
            "marker": "def compare_scans",
        },
        {
            "tag": "Report Export",
            "keywords": "flask api route endpoint export report html json pdf print download",
            "title_ur": "رپورٹ ایکسپورٹ (HTML / JSON / PDF)",
            "title_en": "Report Export (HTML / JSON / PDF)",
            "answer_ur": "api/index.py کا /api/export روٹ اسٹینڈ الون HTML یا JSON رپورٹ ڈاؤن لوڈ کرواتا ہے اور PDF کے لیے Print CSS استعمال ہوتی ہے۔",
            "answer_en": "The /api/export Flask route generates standalone downloadable HTML or JSON audit reports, while @media print CSS enables one-click PDF export.",
            "file": "api/index.py",
            "fn": "api_export",
            "marker": "def api_export",
        },
    ]
    out = []
    for item in raw_topics:
        snip = _extract_python_snippet(item["file"], item["marker"])
        out.append({
            **item,
            "keywords": f"{item['keywords']} {item['file']} {item['fn']} {item['tag']}",
            "line": snip["line"],
            "code": snip["code"],
        })
    return out


@app.after_request
def add_security_headers(response):
    if request.path == "/demo-target":
        return response
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if request.path == "/docs":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; object-src 'none'; frame-ancestors 'none';"
        )
    else:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; object-src 'none'; frame-ancestors 'none';"
        )
    if request.is_secure or request.headers.get("X-Forwarded-Proto") == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.route("/")
@app.route("/api/index.py")
def index():
    return render_template("index.html")


@app.route("/docs")
def docs():
    viva_json = json.dumps(_build_viva_index(), ensure_ascii=False).replace("</", "<\\/")
    return render_template("docs.html", viva_json=viva_json)


@app.route("/demo-target")
def demo_target():
    resp = make_response(render_template("demo_target.html"))
    resp.headers["X-Powered-By"] = "DemoApp-Python/1.0 (Intentional Misconfiguration Demo)"
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Set-Cookie"] = "demo_session_id=sample_demo_token_12345; Path=/demo-target"
    return resp


@app.route("/api/health")
def api_health():
    return jsonify({
        "status": "ok",
        "service": "DAST Shield (Python / Flask)",
        "pythonVersion": sys.version.split()[0],
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    })


@app.route("/api/scan", methods=["POST"])
def api_scan():
    client_ip = (request.headers.get("X-Forwarded-For") or request.remote_addr or "unknown").split(",")[0].strip()
    retry_after = check_rate_limit(client_ip, max_requests=25, window_sec=900)
    if retry_after is not None:
        return jsonify({"error": f"Rate limit exceeded. Please wait {retry_after} seconds."}), 429

    payload = request.get_json(silent=True) or {}
    url = str(payload.get("url") or "").strip()
    authorized = bool(payload.get("authorized"))
    crawl_site = True if "crawlSite" not in payload else bool(payload.get("crawlSite"))

    if not authorized:
        return jsonify({"error": "Authorization confirmation is required. Please confirm you own or have permission to assess this target."}), 400
    if not url:
        return jsonify({"error": "Target URL is required."}), 400

    try:
        result = run_security_scan(url, crawl_site=crawl_site, max_pages=6)
        save_scan(result)
        return jsonify(result), 201
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/compare", methods=["POST"])
def api_compare():
    payload = request.get_json(silent=True) or {}
    before_scan = payload.get("before")
    after_scan = payload.get("after")
    try:
        diff = compare_scans(before_scan, after_scan)
        return jsonify(diff), 200
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/scans", methods=["GET"])
def api_scans_list():
    return jsonify(list_scans_summary())


@app.route("/api/scans/<scan_id>", methods=["GET", "DELETE"])
def api_scan_detail(scan_id):
    clean_id = re.sub(r"[^a-fA-F0-9]", "", scan_id)
    if request.method == "DELETE":
        if not delete_scan_by_id(clean_id):
            return jsonify({"error": "Scan report not found."}), 404
        return jsonify({"deleted": True, "id": clean_id})

    scan = get_scan_by_id(clean_id)
    if not scan:
        return jsonify({"error": "Scan report not found."}), 404
    return jsonify(scan)


@app.route("/api/export", methods=["POST", "GET"])
def api_export():
    fmt = (request.args.get("format") or "html").lower()
    scan = None

    if request.method == "POST":
        scan = request.get_json(silent=True)
    else:
        clean_id = re.sub(r"[^a-fA-F0-9]", "", request.args.get("id", ""))
        if clean_id:
            scan = get_scan_by_id(clean_id)

    if not isinstance(scan, dict) or "target" not in scan:
        return Response("Scan report not found.", status=404, mimetype="text/plain")

    safe_host = re.sub(r"[^a-zA-Z0-9.-]", "_", str(scan.get("target", {}).get("hostname", "report")))
    scan_id = re.sub(r"[^a-fA-F0-9]", "", str(scan.get("id", "report")))

    if fmt == "json":
        return Response(
            json.dumps(scan, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": f'attachment; filename="dast-report-{safe_host}-{scan_id}.json"'},
        )

    html_doc = generate_html_report(scan)
    return Response(
        html_doc,
        mimetype="text/html; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="dast-report-{safe_host}-{scan_id}.html"'},
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)

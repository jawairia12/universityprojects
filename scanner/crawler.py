"""
Safe Same-Origin Multi-Page Crawler (Python)
Discovers internal links on the target website without leaving the authorized
domain or requesting binary/media or destructive routes.
"""
import html as html_lib
import re
from urllib.parse import urljoin, urlparse

SKIP_EXT_RE = re.compile(
    r"\.(jpg|jpeg|png|gif|svg|webp|ico|pdf|zip|rar|tar|gz|mp4|mp3|avi|css|js|woff|woff2|ttf|eot|xml|json)$",
    re.IGNORECASE,
)
SKIP_DANGEROUS_RE = re.compile(r"(logout|signout|delete|remove|destroy|reset)", re.IGNORECASE)
HREF_RE = re.compile(r'<a\b[^>]*href=["\']([^"\'#]+)["\']', re.IGNORECASE)


def extract_internal_links(html_body: str, base_url: str, limit: int = 12) -> list:
    if not html_body:
        return []

    base_parsed = urlparse(base_url)
    base_host = (base_parsed.hostname or "").lower()
    base_scheme = (base_parsed.scheme or "https").lower()
    if not base_host:
        return []

    found = []
    seen = set()

    for raw_href in HREF_RE.findall(html_body):
        href = html_lib.unescape(raw_href).strip()
        if not href or re.match(r"^(mailto:|tel:|javascript:|data:)", href, re.IGNORECASE):
            continue

        abs_url = urljoin(base_url, href)
        parts = urlparse(abs_url)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower()
        if scheme not in ("http", "https") or host != base_host:
            continue

        path = parts.path or "/"
        if SKIP_EXT_RE.search(path) or SKIP_DANGEROUS_RE.search(path):
            continue

        port_part = f":{parts.port}" if parts.port else ""
        clean_url = f"{base_scheme}://{host}{port_part}{path}"
        if clean_url.rstrip("/") == f"{base_scheme}://{host}{port_part}":
            clean_url = clean_url.rstrip("/") + "/"

        if clean_url not in seen:
            seen.add(clean_url)
            found.append(clean_url)
            if len(found) >= limit:
                break

    return found

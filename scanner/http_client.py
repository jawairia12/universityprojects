"""
Safe Non-Destructive HTTP/HTTPS Client (Python urllib)
Enforces timeouts, 512 KB body cap, and hop-by-hop SSRF validation on redirects.
"""
import ssl
import urllib.error
import urllib.request
from urllib.parse import urljoin

from scanner.url_validator import validate_target_url

USER_AGENT = "DAST-Shield-Python-Auditor/1.0 (Non-Destructive Academic Scanner)"
MAX_BODY_BYTES = 524288  # 512 KB cap
MAX_REDIRECTS = 5


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_once(target_url: str, timeout_sec: int = 10) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # TLS trust is audited separately in TLS module

    opener = urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ctx),
    )

    req = urllib.request.Request(
        target_url,
        method="GET",
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        },
    )

    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            status_code = resp.getcode() or 200
            raw_headers = resp.headers
            raw_body = resp.read(MAX_BODY_BYTES)
    except urllib.error.HTTPError as err:
        status_code = err.code
        raw_headers = err.headers
        try:
            raw_body = err.read(MAX_BODY_BYTES)
        except Exception:
            raw_body = b""
    except Exception as err:
        raise ValueError(f"Network request failed: {err}")

    headers = {}
    set_cookies = []
    if raw_headers is not None:
        for k, v in raw_headers.items():
            kl = k.lower()
            if kl == "set-cookie":
                set_cookies.append(v)
            else:
                if kl in headers:
                    headers[kl] += ", " + v
                else:
                    headers[kl] = v

    body = raw_body.decode("utf-8", errors="replace") if isinstance(raw_body, (bytes, bytearray)) else str(raw_body)

    return {
        "url": target_url,
        "statusCode": int(status_code),
        "headers": headers,
        "setCookies": set_cookies,
        "body": body,
    }


def safe_fetch(start_url: str, timeout_sec: int = 10) -> dict:
    redirect_chain = []
    current_url = start_url

    for hop in range(MAX_REDIRECTS + 1):
        res = fetch_once(current_url, timeout_sec=timeout_sec)
        location = res["headers"].get("location", "")
        is_redirect = 300 <= res["statusCode"] < 400 and bool(location)

        if not is_redirect or hop == MAX_REDIRECTS:
            res["finalUrl"] = current_url
            res["redirectChain"] = redirect_chain
            return res

        next_url = urljoin(current_url, location.strip())
        validate_target_url(next_url)

        redirect_chain.append({
            "from": current_url,
            "to": next_url,
            "statusCode": res["statusCode"],
        })
        current_url = next_url

    raise ValueError("Too many redirects.")

"""
URL Validation & SSRF Protection Utility (Python)
Blocks localhost, private, loopback, link-local, and reserved IP ranges.
"""
import ipaddress
import socket
from urllib.parse import urlparse


def is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_global
    except ValueError:
        return False


def validate_target_url(raw_url: str) -> dict:
    candidate = (raw_url or "").strip()
    if not candidate:
        raise ValueError("Please provide a valid URL to scan.")

    if not candidate.lower().startswith(("http://", "https://")):
        candidate = "https://" + candidate

    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Invalid URL format. Example: https://example.com")

    host = parsed.hostname.lower()
    if host == "localhost" or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError("Scanning localhost or internal hostnames is disabled for security (SSRF protection).")

    # Check if hostname is already an IP literal
    try:
        ip_obj = ipaddress.ip_address(host)
        if not ip_obj.is_global:
            raise ValueError("Scanning private or reserved IP ranges is blocked (SSRF protection).")
        return {
            "url": candidate,
            "host": host,
            "scheme": parsed.scheme,
            "port": parsed.port,
            "path": parsed.path or "/",
            "resolvedIp": host,
        }
    except ValueError as e:
        if "SSRF" in str(e):
            raise

    # Resolve DNS records and verify every resolved IP is public
    try:
        addr_info = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise ValueError(f"Could not resolve DNS for hostname: {host}")

    ips = []
    for item in addr_info:
        ip_str = item[4][0]
        if ip_str not in ips:
            ips.append(ip_str)

    if not ips:
        raise ValueError(f"No DNS records found for hostname: {host}")

    for ip_str in ips:
        if not is_public_ip(ip_str):
            raise ValueError("Target resolves to a private or reserved IP address and cannot be scanned (SSRF protection).")

    return {
        "url": candidate,
        "host": host,
        "scheme": parsed.scheme,
        "port": parsed.port,
        "path": parsed.path or "/",
        "resolvedIp": ips[0],
    }

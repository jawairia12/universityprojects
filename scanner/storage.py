"""
Serverless-Safe JSON Scan History & IP Rate Limiter
Uses /tmp on Vercel serverless (paired with browser localStorage mirror in UI).
"""
import json
import os
import tempfile
import time

DATA_DIR = os.path.join(tempfile.gettempdir(), "dast_shield_data")
SCANS_FILE = os.path.join(DATA_DIR, "scans.json")
RATE_FILE = os.path.join(DATA_DIR, "ratelimit.json")
MAX_HISTORY = 100


def _ensure_dir():
    os.makedirs(DATA_DIR, exist_ok=True)


def read_all_scans() -> list:
    _ensure_dir()
    if not os.path.exists(SCANS_FILE):
        return []
    try:
        with open(SCANS_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
            return data if isinstance(data, list) else []
    except Exception:
        return []


def write_all_scans(scans: list) -> None:
    _ensure_dir()
    try:
        with open(SCANS_FILE, "w", encoding="utf-8") as fh:
            json.dump(scans[:MAX_HISTORY], fh, indent=2)
    except Exception:
        pass


def save_scan(scan: dict) -> dict:
    scans = read_all_scans()
    scans.insert(0, scan)
    write_all_scans(scans)
    return scan


def list_scans_summary() -> list:
    out = []
    for s in read_all_scans():
        out.append({
            "id": s.get("id", ""),
            "scannedAt": s.get("scannedAt", ""),
            "durationMs": s.get("durationMs", 0),
            "hostname": s.get("target", {}).get("hostname", ""),
            "finalUrl": s.get("target", {}).get("finalUrl", ""),
            "httpStatus": s.get("target", {}).get("httpStatus", 0),
            "score": s.get("stats", {}).get("score", 0),
            "grade": s.get("stats", {}).get("grade", "F"),
            "riskLevel": s.get("stats", {}).get("riskLevel", "Unknown"),
            "counts": s.get("stats", {}).get("counts", {}),
        })
    return out


def get_scan_by_id(scan_id: str):
    for s in read_all_scans():
        if s.get("id") == scan_id:
            return s
    return None


def delete_scan_by_id(scan_id: str) -> bool:
    scans = read_all_scans()
    next_scans = [s for s in scans if s.get("id") != scan_id]
    if len(next_scans) == len(scans):
        return False
    write_all_scans(next_scans)
    return True


def check_rate_limit(client_ip: str, max_requests: int = 25, window_sec: int = 900):
    _ensure_dir()
    now = time.time()
    buckets = {}
    if os.path.exists(RATE_FILE):
        try:
            with open(RATE_FILE, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
                if isinstance(loaded, dict):
                    buckets = loaded
        except Exception:
            buckets = {}

    buckets = {k: v for k, v in buckets.items() if v.get("resetAt", 0) >= now}
    entry = buckets.get(client_ip, {"count": 0, "resetAt": now + window_sec})
    if entry["count"] >= max_requests:
        return max(1, int(entry["resetAt"] - now))

    entry["count"] += 1
    buckets[client_ip] = entry
    try:
        with open(RATE_FILE, "w", encoding="utf-8") as fh:
            json.dump(buckets, fh)
    except Exception:
        pass
    return None

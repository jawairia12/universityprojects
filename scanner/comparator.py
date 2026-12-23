
def _finding_key(f: dict) -> str:
    return str(f.get("id") or f.get("title") or "").strip()


def compare_scans(before_scan: dict, after_scan: dict) -> dict:
    if not isinstance(before_scan, dict) or not isinstance(after_scan, dict):
        raise ValueError("Both Before and After scan objects are required for comparison.")

    b_stats = before_scan.get("stats") or {}
    a_stats = after_scan.get("stats") or {}
    b_counts = b_stats.get("counts") or {}
    a_counts = a_stats.get("counts") or {}

    before_score = int(b_stats.get("score", 0))
    after_score = int(a_stats.get("score", 0))
    score_delta = after_score - before_score

    if score_delta > 0:
        verdict = "Improved"
    elif score_delta < 0:
        verdict = "Regressed"
    else:
        verdict = "Unchanged"

    before_map = {}
    for f in before_scan.get("findings") or []:
        before_map[_finding_key(f)] = f

    after_map = {}
    for f in after_scan.get("findings") or []:
        after_map[_finding_key(f)] = f

    fixed_issues = [f for k, f in before_map.items() if k not in after_map]
    new_issues = [f for k, f in after_map.items() if k not in before_map]
    remaining_issues = [f for k, f in after_map.items() if k in before_map]

    severity_deltas = {}
    for sev in ("Critical", "High", "Medium", "Low", "Info", "Passed"):
        bv = int(b_counts.get(sev, 0))
        av = int(a_counts.get(sev, 0))
        severity_deltas[sev] = {"before": bv, "after": av, "delta": av - bv}

    return {
        "verdict": verdict,
        "scoreDelta": score_delta,
        "before": {
            "id": before_scan.get("id", ""),
            "url": (before_scan.get("target") or {}).get("finalUrl", ""),
            "scannedAt": before_scan.get("scannedAt", ""),
            "score": before_score,
            "grade": b_stats.get("grade", "F"),
            "riskLevel": b_stats.get("riskLevel", "Unknown"),
            "totalFindings": len(before_scan.get("findings") or []),
        },
        "after": {
            "id": after_scan.get("id", ""),
            "url": (after_scan.get("target") or {}).get("finalUrl", ""),
            "scannedAt": after_scan.get("scannedAt", ""),
            "score": after_score,
            "grade": a_stats.get("grade", "F"),
            "riskLevel": a_stats.get("riskLevel", "Unknown"),
            "totalFindings": len(after_scan.get("findings") or []),
        },
        "severityDeltas": severity_deltas,
        "fixedIssues": fixed_issues,
        "newIssues": new_issues,
        "remainingIssues": remaining_issues,
    }

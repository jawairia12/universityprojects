"""
Standalone Downloadable HTML Security Audit Report Generator (Python)
"""
import html


def _h(val) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def _sev_color(sev: str) -> str:
    return {
        "Critical": "#ef4444",
        "High": "#f97316",
        "Medium": "#eab308",
        "Low": "#3b82f6",
    }.get(sev, "#64748b")


def generate_html_report(scan: dict) -> str:
    findings = scan.get("findings") or []
    passed = scan.get("passed") or []
    counts = (scan.get("stats") or {}).get("counts") or {}
    target = scan.get("target") or {}
    stats = scan.get("stats") or {}

    findings_html = ""
    for f in findings:
        color = _sev_color(f.get("severity", "Info"))
        page_badge = f'<div style="font-size:12px;color:#0369a1;margin-bottom:6px;">Page: {_h(f.get("pageUrl"))}</div>' if f.get("pageUrl") else ""
        findings_html += f"""
        <div class="finding">
          <div class="finding-head">
            <span class="badge" style="background:{color}">{_h(f.get("severity", "Info"))}</span>
            <strong>{_h(f.get("title", ""))}</strong>
            <span class="owasp">{_h(f.get("owasp", ""))}</span>
          </div>
          {page_badge}
          <p>{_h(f.get("description", ""))}</p>
          <div class="meta-box"><strong>Evidence:</strong> <code>{_h(f.get("evidence", ""))}</code></div>
          <div class="meta-box fix"><strong>Remediation:</strong> {_h(f.get("remediation", ""))}</div>
        </div>"""

    if not findings_html:
        findings_html = "<p>No security issues detected in this non-destructive assessment.</p>"

    passed_html = "".join(
        f'<li><strong>{_h(p.get("title", ""))}</strong> &mdash; <code>{_h(p.get("evidence", ""))}</code></li>'
        for p in passed
    ) or "<li>None recorded.</li>"

    autofix = scan.get("autofix") or {}
    autofix_html = ""
    if autofix.get("hasFixes"):
        py_code = _h((autofix.get("snippets") or {}).get("python", ""))
        autofix_html = f'<h2>Auto-Generated Remediation (Python / Flask)</h2><pre style="background:#0f172a;color:#a5f3fc;padding:16px;border-radius:8px;overflow:auto;font-size:12px;">{py_code}</pre>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>DAST Shield Python Report - {_h(target.get("hostname", "target"))}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 32px; line-height: 1.5; }}
    .container {{ max-width: 960px; margin: 0 auto; background: #fff; border-radius: 12px; padding: 32px; box-shadow: 0 4px 20px rgba(0,0,0,0.06); }}
    .header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid #e2e8f0; padding-bottom: 20px; margin-bottom: 24px; gap: 16px; flex-wrap: wrap; }}
    .grade {{ font-size: 36px; font-weight: 800; padding: 10px 22px; border-radius: 12px; background: #0f172a; color: #38bdf8; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; margin-bottom: 24px; }}
    .card {{ background: #f1f5f9; border-radius: 8px; padding: 14px; text-align: center; }}
    .card h3 {{ margin: 0; font-size: 24px; }}
    .card span {{ font-size: 12px; color: #475569; text-transform: uppercase; }}
    .finding {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin-bottom: 14px; }}
    .finding-head {{ display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-bottom: 8px; }}
    .badge {{ color: #fff; font-size: 12px; font-weight: 700; padding: 3px 10px; border-radius: 999px; }}
    .owasp {{ margin-left: auto; font-size: 12px; color: #475569; background: #f1f5f9; padding: 3px 8px; border-radius: 6px; }}
    .meta-box {{ background: #f8fafc; padding: 8px 12px; border-radius: 6px; margin-top: 8px; font-size: 13px; }}
    .meta-box.fix {{ background: #ecfdf5; border-left: 3px solid #10b981; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; }}
    .footer {{ margin-top: 32px; font-size: 12px; color: #64748b; text-align: center; border-top: 1px solid #e2e8f0; padding-top: 16px; }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1 style="margin:0 0 6px 0;">DAST Shield (Python) &mdash; Security Assessment Report</h1>
        <div><strong>Target:</strong> {_h(target.get("finalUrl", ""))}</div>
        <div><strong>Scanned At:</strong> {_h(scan.get("scannedAt", ""))} | <strong>Pages:</strong> {_h(scan.get("pagesScanned", 1))} | <strong>Duration:</strong> {_h(scan.get("durationMs", 0))} ms</div>
      </div>
      <div class="grade">{_h(stats.get("grade", "F"))} ({_h(stats.get("score", 0))}/100)</div>
    </div>
    <div class="grid">
      <div class="card"><h3 style="color:#ef4444">{int(counts.get("Critical", 0))}</h3><span>Critical</span></div>
      <div class="card"><h3 style="color:#f97316">{int(counts.get("High", 0))}</h3><span>High</span></div>
      <div class="card"><h3 style="color:#eab308">{int(counts.get("Medium", 0))}</h3><span>Medium</span></div>
      <div class="card"><h3 style="color:#3b82f6">{int(counts.get("Low", 0))}</h3><span>Low</span></div>
      <div class="card"><h3 style="color:#64748b">{int(counts.get("Info", 0))}</h3><span>Info</span></div>
      <div class="card"><h3 style="color:#10b981">{int(counts.get("Passed", 0))}</h3><span>Passed</span></div>
    </div>
    <h2>Security Findings ({len(findings)})</h2>
    {findings_html}
    {autofix_html}
    <h2>Passed Security Controls ({len(passed)})</h2>
    <ul>{passed_html}</ul>
    <div class="footer">Generated by DAST Shield (Python / Flask Edition) &mdash; Non-Destructive Security Posture Scanner.</div>
  </div>
</body>
</html>"""

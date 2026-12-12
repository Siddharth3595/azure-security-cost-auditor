"""Self-contained HTML report generator for Azure Security and Cost Auditor."""

from html import escape

from auditor.models import ScanResult, Severity

_SEVERITY_BADGE_CLASS = {
    Severity.HIGH: "badge-high",
    Severity.MEDIUM: "badge-medium",
    Severity.LOW: "badge-low",
}


def _render_errors_section(result: ScanResult) -> str:
    """Render a warning banner when one or more checks failed during the scan."""
    if not result.errors:
        return ""

    items = "".join(
        f"<li><strong>{escape(err.check_name)}:</strong> {escape(err.error_message)}</li>"
        for err in result.errors
    )
    return f"""
    <section class="error-banner" role="alert">
      <h2>Partial Scan Warning ({len(result.errors)} check failed)</h2>
      <p>The following check(s) encountered an error. Other checks still completed:</p>
      <ul>{items}</ul>
    </section>
    """


def _render_findings_rows(result: ScanResult) -> str:
    """Render HTML table rows for all sorted findings."""
    findings = result.sorted_findings()
    if not findings:
        return (
            '<tr><td colspan="6" class="empty-state">'
            "No security risks or cost-waste findings were detected."
            "</td></tr>"
        )

    rows: list[str] = []
    for finding in findings:
        badge_class = _SEVERITY_BADGE_CLASS[finding.severity]
        region = finding.region or "global"
        rows.append(
            "<tr>"
            f'<td><span class="badge {badge_class}">{escape(finding.severity.value)}</span></td>'
            f"<td>{escape(finding.check_name)}</td>"
            f'<td class="mono">{escape(finding.resource_id)}</td>'
            f"<td>{escape(region)}</td>"
            f"<td>{escape(finding.explanation)}</td>"
            f"<td>{escape(finding.suggested_fix)}</td>"
            "</tr>"
        )
    return "\n".join(rows)


def render_html_report(result: ScanResult) -> str:
    """Generate a clean, self-contained HTML report from a ScanResult."""
    counts = result.counts_by_severity()
    mode_badge = "DEMO MODE" if result.demo_mode else "LIVE SCAN"
    errors_html = _render_errors_section(result)
    rows_html = _render_findings_rows(result)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Azure Security and Cost Audit Report</title>
  <style>
    :root {{
      --bg: #f8fafc;
      --card: #ffffff;
      --text: #0f172a;
      --muted: #475569;
      --border: #e2e8f0;
      --high-bg: #fee2e2;
      --high-fg: #991b1b;
      --med-bg: #fef3c7;
      --med-fg: #92400e;
      --low-bg: #dbeafe;
      --low-fg: #1e40af;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 2rem;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{ max-width: 1200px; margin: 0 auto; }}
    header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 1rem;
      margin-bottom: 1.5rem;
    }}
    h1 {{ margin: 0; font-size: 1.65rem; }}
    .meta {{ color: var(--muted); font-size: 0.92rem; margin-top: 0.25rem; }}
    .mode-pill {{
      background: #e2e8f0;
      color: #1e293b;
      padding: 0.35rem 0.75rem;
      border-radius: 999px;
      font-weight: 600;
      font-size: 0.8rem;
    }}
    .summary-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 1rem;
      margin-bottom: 1.5rem;
    }}
    .card {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1rem 1.25rem;
    }}
    .card-label {{ color: var(--muted); font-size: 0.85rem; font-weight: 600; }}
    .card-value {{ font-size: 1.9rem; font-weight: 700; margin-top: 0.25rem; }}
    .error-banner {{
      background: #fff7ed;
      border: 1px solid #fdba74;
      border-left: 5px solid #ea580c;
      border-radius: 8px;
      padding: 1rem 1.25rem;
      margin-bottom: 1.5rem;
    }}
    .error-banner h2 {{ margin: 0 0 0.5rem 0; font-size: 1.05rem; color: #9a3412; }}
    .table-wrap {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow-x: auto;
    }}
    table {{ width: 100%; border-collapse: collapse; text-align: left; }}
    th, td {{
      padding: 0.85rem 1rem;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
      font-size: 0.9rem;
    }}
    th {{ background: #f1f5f9; font-weight: 600; color: #334155; }}
    tr:last-child td {{ border-bottom: none; }}
    .mono {{
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.8rem;
      word-break: break-all;
      min-width: 240px;
    }}
    .badge {{
      display: inline-block;
      padding: 0.2rem 0.6rem;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 700;
    }}
    .badge-high {{ background: var(--high-bg); color: var(--high-fg); }}
    .badge-medium {{ background: var(--med-bg); color: var(--med-fg); }}
    .badge-low {{ background: var(--low-bg); color: var(--low-fg); }}
    .empty-state {{ text-align: center; color: var(--muted); padding: 2rem; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Azure Security and Cost Audit Report</h1>
        <div class="meta">
          Subscription: <strong>{escape(result.subscription_id)}</strong> &bull;
          Scanned at: <strong>{escape(result.scanned_at)}</strong>
        </div>
      </div>
      <span class="mode-pill">{escape(mode_badge)}</span>
    </header>

    <section class="summary-grid">
      <div class="card">
        <div class="card-label">Total Findings</div>
        <div class="card-value">{len(result.findings)}</div>
      </div>
      <div class="card">
        <div class="card-label">High Severity</div>
        <div class="card-value" style="color: var(--high-fg);">{counts["High"]}</div>
      </div>
      <div class="card">
        <div class="card-label">Medium Severity</div>
        <div class="card-value" style="color: var(--med-fg);">{counts["Medium"]}</div>
      </div>
      <div class="card">
        <div class="card-label">Low Severity</div>
        <div class="card-value" style="color: var(--low-fg);">{counts["Low"]}</div>
      </div>
    </section>

    {errors_html}

    <section class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>Check</th>
            <th>Resource ID</th>
            <th>Region</th>
            <th>Explanation</th>
            <th>Suggested Fix</th>
          </tr>
        </thead>
        <tbody>
          {rows_html}
        </tbody>
      </table>
    </section>
  </div>
</body>
</html>
"""

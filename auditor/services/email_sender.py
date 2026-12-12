"""Sends audit summary emails via Azure Communication Services Email."""

from html import escape

from azure.communication.email import EmailClient

from auditor.models import ScanResult


def build_email_content(
    result: ScanResult,
    report_blobs: tuple[str, str] | None = None,
    top_limit: int = 5,
) -> tuple[str, str, str]:
    """Build `(subject, plain_text, html_body)` summarizing counts and top findings."""
    counts = result.counts_by_severity()
    top = result.top_findings(limit=top_limit)
    subject = (
        f"[Azure Auditor] {counts['High']} High, {counts['Medium']} Medium, "
        f"{counts['Low']} Low findings ({result.subscription_id[:8]})"
    )

    # Plain-text body
    text_lines = [
        "Azure Security and Cost Auditor - Daily Summary",
        f"Subscription: {result.subscription_id}",
        f"Scanned at  : {result.scanned_at}",
        "",
        "Severity Counts:",
        f"  High   : {counts['High']}",
        f"  Medium : {counts['Medium']}",
        f"  Low    : {counts['Low']}",
        f"  Total  : {len(result.findings)}",
        "",
    ]

    if result.errors:
        text_lines.append(f"Check Errors ({len(result.errors)}):")
        for err in result.errors:
            text_lines.append(f"  - {err.check_name}: {err.error_message}")
        text_lines.append("")

    if report_blobs:
        text_lines.append(f"Reports saved to private blob container: {report_blobs[0]}, {report_blobs[1]}")
        text_lines.append("")

    if top:
        text_lines.append(f"Top {len(top)} Finding(s):")
        for idx, finding in enumerate(top, start=1):
            region = finding.region or "global"
            text_lines.append(
                f"{idx}. [{finding.severity.value}] {finding.check_name} ({region})\n"
                f"   Resource: {finding.resource_id}\n"
                f"   Issue   : {finding.explanation}\n"
                f"   Fix     : {finding.suggested_fix}"
            )
    else:
        text_lines.append("No security risks or cost-waste findings detected.")

    # HTML body
    findings_rows = "".join(
        "<tr>"
        f"<td><strong>{escape(f.severity.value)}</strong></td>"
        f"<td>{escape(f.check_name)}</td>"
        f"<td>{escape(f.region or 'global')}</td>"
        f"<td>{escape(f.explanation)}<br/><small><code>{escape(f.resource_id)}</code></small></td>"
        "</tr>"
        for f in top
    )
    if not findings_rows:
        findings_rows = '<tr><td colspan="4">No findings detected.</td></tr>'

    errors_html = ""
    if result.errors:
        err_items = "".join(
            f"<li><strong>{escape(e.check_name)}:</strong> {escape(e.error_message)}</li>"
            for e in result.errors
        )
        errors_html = (
            "<div style='background:#fff7ed;border:1px solid #fdba74;padding:10px;margin:12px 0;'>"
            f"<strong>Partial Scan Warning:</strong><ul>{err_items}</ul></div>"
        )

    blobs_html = ""
    if report_blobs:
        blobs_html = (
            f"<p><strong>Blob Reports:</strong> <code>{escape(report_blobs[0])}</code>, "
            f"<code>{escape(report_blobs[1])}</code></p>"
        )

    html_body = f"""<!DOCTYPE html>
<html>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; color: #0f172a;">
  <h2>Azure Security and Cost Auditor - Daily Summary</h2>
  <p>
    <strong>Subscription:</strong> {escape(result.subscription_id)}<br/>
    <strong>Scanned at:</strong> {escape(result.scanned_at)}
  </p>
  <p>
    <strong>High:</strong> {counts['High']} &nbsp;|&nbsp;
    <strong>Medium:</strong> {counts['Medium']} &nbsp;|&nbsp;
    <strong>Low:</strong> {counts['Low']} &nbsp;|&nbsp;
    <strong>Total:</strong> {len(result.findings)}
  </p>
  {errors_html}
  {blobs_html}
  <h3>Top {len(top)} Finding(s)</h3>
  <table border="1" cellpadding="6" cellspacing="0" style="border-collapse: collapse; border-color: #cbd5e1;">
    <thead style="background: #f1f5f9;">
      <tr>
        <th>Severity</th>
        <th>Check</th>
        <th>Region</th>
        <th>Details</th>
      </tr>
    </thead>
    <tbody>
      {findings_rows}
    </tbody>
  </table>
</body>
</html>"""

    return subject, "\n".join(text_lines), html_body


def send_summary_email(
    result: ScanResult,
    endpoint: str,
    sender_address: str,
    recipient_email: str,
    credential,
    report_blobs: tuple[str, str] | None = None,
    email_client: EmailClient | None = None,
) -> dict:
    """Send the audit summary email via Azure Communication Services using Managed Identity."""
    client = email_client or EmailClient(endpoint=endpoint, credential=credential)
    subject, plain_text, html_body = build_email_content(result, report_blobs=report_blobs)

    message = {
        "senderAddress": sender_address,
        "recipients": {"to": [{"address": recipient_email}]},
        "content": {
            "subject": subject,
            "plainText": plain_text,
            "html": html_body,
        },
    }

    poller = client.begin_send(message)
    return poller.result()

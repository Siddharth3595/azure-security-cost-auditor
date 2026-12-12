"""Tests for JSON and HTML report rendering and local file export."""

import json

from auditor.models import CheckError, Finding, ScanResult, Severity
from auditor.reports import save_reports_locally
from auditor.reports.html_report import render_html_report
from auditor.reports.json_report import render_json_report


def _sample_result_with_error() -> ScanResult:
    return ScanResult(
        subscription_id="sub-report-test",
        scanned_at="2026-12-12T06:00:00+00:00",
        demo_mode=False,
        findings=[
            Finding(
                severity=Severity.HIGH,
                check_name="Public Storage Access",
                resource_id="/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/<script>alert(1)</script>",
                region="centralindia",
                explanation="Public access is enabled.",
                suggested_fix="Disable allow_blob_public_access.",
            ),
            Finding(
                severity=Severity.MEDIUM,
                check_name="Subscription-Scope Privileged Role",
                resource_id="/subscriptions/sub-1/providers/Microsoft.Authorization/roleAssignments/a1",
                region=None,
                explanation="User holds Owner.",
                suggested_fix="Use least privilege.",
            ),
        ],
        errors=[
            CheckError(
                check_name="Risky NSG Inbound Rule",
                error_message="403 Forbidden",
            )
        ],
    )


def test_render_json_report_includes_counts_findings_and_errors():
    result = _sample_result_with_error()
    raw = render_json_report(result)
    parsed = json.loads(raw)

    assert parsed["subscription_id"] == "sub-report-test"
    assert parsed["total_findings"] == 2
    assert parsed["counts_by_severity"] == {"High": 1, "Medium": 1, "Low": 0}
    assert len(parsed["findings"]) == 2
    assert parsed["findings"][0]["severity"] == "High"
    assert parsed["errors"] == [
        {"check_name": "Risky NSG Inbound Rule", "error_message": "403 Forbidden"}
    ]


def test_render_html_report_escapes_html_and_shows_errors():
    result = _sample_result_with_error()
    html_output = render_html_report(result)

    assert "Azure Security and Cost Audit Report" in html_output
    assert "Partial Scan Warning" in html_output
    assert "403 Forbidden" in html_output
    assert "global" in html_output
    # Ensure untrusted characters are escaped to prevent XSS.
    assert "<script>alert(1)</script>" not in html_output
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_output


def test_render_html_report_handles_zero_findings():
    result = ScanResult(subscription_id="clean-sub", scanned_at="2026-12-12T06:00:00+00:00")
    html_output = render_html_report(result)

    assert "No security risks or cost-waste findings were detected." in html_output


def test_save_reports_locally_writes_both_files(tmp_path):
    result = _sample_result_with_error()
    json_path, html_path = save_reports_locally(result, tmp_path / "out")

    assert json_path.exists()
    assert html_path.exists()
    assert json_path.name == "audit-report-20261212T060000Z.json"
    assert html_path.name == "audit-report-20261212T060000Z.html"
    assert json.loads(json_path.read_text(encoding="utf-8"))["total_findings"] == 2
    assert "<html" in html_path.read_text(encoding="utf-8")

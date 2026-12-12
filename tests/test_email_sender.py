"""Tests for ACS email formatting/sending and Blob Storage upload."""

from unittest.mock import MagicMock

from auditor.demo_data import get_demo_scan_result
from auditor.models import CheckError, Finding, ScanResult, Severity
from auditor.services.blob_uploader import upload_reports_to_blob
from auditor.services.email_sender import build_email_content, send_summary_email


def test_build_email_content_shows_counts_top_findings_and_errors():
    result = ScanResult(
        subscription_id="12345678-aaaa-bbbb-cccc-1234567890ab",
        scanned_at="2026-12-12T08:00:00+00:00",
        findings=[
            Finding(Severity.LOW, "Disk", "disk-1", "southeastasia", "Unattached disk", "Delete"),
            Finding(Severity.HIGH, "NSG", "nsg-1", "southeastasia", "SSH open", "Restrict"),
            Finding(Severity.MEDIUM, "Role", "role-1", None, "Owner at sub", "Scope down"),
        ],
        errors=[CheckError("Storage Check", "Transient error")],
    )

    subject, plain_text, html_body = build_email_content(
        result,
        report_blobs=("audit-2026.json", "audit-2026.html"),
        top_limit=2,
    )

    assert "1 High, 1 Medium, 1 Low" in subject
    assert "High   : 1" in plain_text
    assert "Top 2 Finding(s):" in plain_text
    assert "SSH open" in plain_text
    assert "Owner at sub" in plain_text
    # Low finding is #3, so top_limit=2 omits it from the top list.
    assert "Unattached disk" not in plain_text
    assert "Partial Scan Warning" in html_body
    assert "audit-2026.json" in html_body


def test_send_summary_email_calls_acs_client():
    result = get_demo_scan_result()
    mock_client = MagicMock()
    mock_client.begin_send.return_value.result.return_value = {"id": "msg-123", "status": "Succeeded"}

    response = send_summary_email(
        result=result,
        endpoint="https://demo-acs.communication.azure.com",
        sender_address="DoNotReply@demo.azurecomm.net",
        recipient_email="student@example.edu",
        credential=None,
        email_client=mock_client,
    )

    assert response["status"] == "Succeeded"
    mock_client.begin_send.assert_called_once()
    sent_message = mock_client.begin_send.call_args.args[0]
    assert sent_message["senderAddress"] == "DoNotReply@demo.azurecomm.net"
    assert sent_message["recipients"]["to"] == [{"address": "student@example.edu"}]


def test_upload_reports_to_blob_uploads_json_and_html():
    result = get_demo_scan_result()
    mock_blob_service = MagicMock()
    mock_container = mock_blob_service.get_container_client.return_value

    json_blob, html_blob = upload_reports_to_blob(
        result=result,
        account_url="https://demoacct.blob.core.windows.net",
        container_name="audit-reports",
        credential=None,
        blob_service_client=mock_blob_service,
    )

    assert json_blob.endswith(".json")
    assert html_blob.endswith(".html")
    assert mock_container.upload_blob.call_count == 2

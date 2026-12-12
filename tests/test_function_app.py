"""Tests for the Azure Functions v2 entrypoint."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import function_app
from auditor.demo_data import get_demo_scan_result


def test_execute_audit_pipeline_runs_scan_upload_and_email(monkeypatch):
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", "sub-123")
    monkeypatch.setenv("REPORT_STORAGE_ACCOUNT_URL", "https://acct.blob.core.windows.net")
    monkeypatch.setenv("REPORT_CONTAINER_NAME", "audit-reports")
    monkeypatch.setenv("ACS_ENDPOINT", "https://acs.communication.azure.com")
    monkeypatch.setenv("ACS_SENDER_ADDRESS", "DoNotReply@demo.azurecomm.net")
    monkeypatch.setenv("RECIPIENT_EMAIL", "student@example.edu")

    demo_result = get_demo_scan_result()

    with (
        patch("function_app.run_scan", return_value=demo_result) as mock_scan,
        patch("function_app.upload_reports_to_blob", return_value=("r.json", "r.html")) as mock_upload,
        patch("function_app.send_summary_email") as mock_email,
    ):
        summary = function_app.execute_audit_pipeline(credential=MagicMock())

    assert summary["total_findings"] == 6
    assert summary["blobs"] == ("r.json", "r.html")
    mock_scan.assert_called_once()
    mock_upload.assert_called_once()
    mock_email.assert_called_once()


def test_daily_audit_timer_invokes_pipeline():
    timer = SimpleNamespace(past_due=False)
    with patch("function_app.execute_audit_pipeline", return_value={"total_findings": 0}) as mock_exec:
        function_app.daily_audit_timer(timer)

    mock_exec.assert_called_once()


def test_execute_audit_pipeline_fails_fast_when_env_missing(monkeypatch):
    monkeypatch.delenv("AZURE_SUBSCRIPTION_ID", raising=False)
    with pytest.raises(ValueError, match="AZURE_SUBSCRIPTION_ID"):
        function_app.execute_audit_pipeline(credential=MagicMock())

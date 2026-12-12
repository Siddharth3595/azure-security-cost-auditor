"""Tests for the scan runner and CLI demo mode."""

from unittest.mock import MagicMock

import pytest

from auditor.cli import main
from auditor.models import Finding, Severity
from auditor.runner import DEFAULT_CHECKS, run_scan


def test_default_checks_include_all_four_modules():
    assert len(DEFAULT_CHECKS) == 4


def test_run_scan_demo_mode_needs_no_credentials():
    result = run_scan(subscription_id="", demo=True)

    assert result.demo_mode is True
    assert len(result.findings) == 6
    assert result.counts_by_severity() == {"High": 4, "Medium": 1, "Low": 1}
    assert result.errors == []


def test_run_scan_continues_when_one_check_fails():
    def broken_check(_cred, _sub_id):
        raise RuntimeError("Simulated Azure API failure")

    def healthy_check(_cred, _sub_id):
        return [
            Finding(
                severity=Severity.LOW,
                check_name="Healthy Check",
                resource_id="/subscriptions/sub-1/res/1",
                region="eastus",
                explanation="Detected issue.",
                suggested_fix="Fix issue.",
            )
        ]

    result = run_scan(
        subscription_id="sub-1",
        credential=MagicMock(),
        checks=[
            ("Broken Check", broken_check),
            ("Healthy Check", healthy_check),
        ],
    )

    assert len(result.findings) == 1
    assert result.findings[0].check_name == "Healthy Check"
    assert len(result.errors) == 1
    assert result.errors[0].check_name == "Broken Check"
    assert "Simulated Azure API failure" in result.errors[0].error_message


def test_run_scan_requires_subscription_id_outside_demo():
    with pytest.raises(ValueError, match="subscription_id"):
        run_scan(subscription_id="", demo=False)


def test_cli_demo_mode(capsys, tmp_path):
    exit_code = main(["--demo", "--output-dir", str(tmp_path)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "DEMO MODE" in captured.out
    assert "Unattached Managed Disk" in captured.out
    assert "Saved Reports:" in captured.out
    assert len(list(tmp_path.glob("demo-audit-report-*.json"))) == 1
    assert len(list(tmp_path.glob("demo-audit-report-*.html"))) == 1

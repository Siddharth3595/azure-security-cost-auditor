"""Tests for data models in auditor.models."""

from auditor.models import CheckError, Finding, ScanResult, Severity


def test_finding_to_dict():
    finding = Finding(
        severity=Severity.HIGH,
        check_name="Sample Check",
        resource_id="/subscriptions/sub-1/resourceGroups/rg/providers/Test/res/1",
        region="eastus",
        explanation="Something is exposed.",
        suggested_fix="Restrict access.",
    )

    data = finding.to_dict()
    assert data["severity"] == "High"
    assert data["check_name"] == "Sample Check"
    assert data["region"] == "eastus"


def test_scan_result_counts_and_sorting():
    low = Finding(Severity.LOW, "Disk", "id-3", "eastus", "exp", "fix")
    high = Finding(Severity.HIGH, "NSG", "id-1", "eastus", "exp", "fix")
    medium = Finding(Severity.MEDIUM, "Role", "id-2", None, "exp", "fix")

    result = ScanResult(
        subscription_id="sub-123",
        findings=[low, high, medium],
        errors=[CheckError(check_name="Broken Check", error_message="Timeout")],
    )

    assert result.counts_by_severity() == {"High": 1, "Medium": 1, "Low": 1}
    assert [f.severity for f in result.sorted_findings()] == [
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
    ]
    assert [f.resource_id for f in result.top_findings(limit=2)] == ["id-1", "id-2"]

    payload = result.to_dict()
    assert payload["total_findings"] == 3
    assert len(payload["errors"]) == 1
    assert payload["errors"][0]["check_name"] == "Broken Check"

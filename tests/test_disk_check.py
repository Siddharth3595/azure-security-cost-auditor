"""Tests for the unattached managed disk check using a mocked Compute client."""

from types import SimpleNamespace
from unittest.mock import MagicMock

from auditor.checks.disk_check import CHECK_NAME, check_unattached_disks
from auditor.models import Severity


def _make_disk(
    name: str,
    managed_by: str | None = None,
    managed_by_extended: list[str] | None = None,
    disk_state: str = "Unattached",
    location: str = "centralindia",
    size_gb: int = 128,
    sku_name: str = "Premium_LRS",
):
    """Build a lightweight fake Azure Disk object for testing."""
    return SimpleNamespace(
        id=f"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Compute/disks/{name}",
        name=name,
        managed_by=managed_by,
        managed_by_extended=managed_by_extended,
        disk_state=disk_state,
        location=location,
        disk_size_gb=size_gb,
        sku=SimpleNamespace(name=sku_name),
    )


def test_flags_only_unattached_disks():
    attached_disk = _make_disk(
        name="vm-osdisk",
        managed_by="/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1",
        disk_state="Attached",
    )
    shared_attached_disk = _make_disk(
        name="shared-disk",
        managed_by=None,
        managed_by_extended=["/subscriptions/sub-1/.../vm1"],
        disk_state="Attached",
    )
    uploading_disk = _make_disk(
        name="uploading-disk",
        managed_by=None,
        disk_state="ActiveUpload",
    )
    orphan_disk = _make_disk(
        name="orphan-disk",
        managed_by=None,
        disk_state="Unattached",
        location="eastus",
        size_gb=64,
        sku_name="Standard_LRS",
    )

    mock_client = MagicMock()
    mock_client.disks.list.return_value = [
        attached_disk,
        shared_attached_disk,
        uploading_disk,
        orphan_disk,
    ]

    findings = check_unattached_disks(
        credential=None,
        subscription_id="sub-1",
        client=mock_client,
    )

    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == Severity.LOW
    assert finding.check_name == CHECK_NAME
    assert finding.region == "eastus"
    assert "orphan-disk" in finding.explanation
    assert "64 GB" in finding.explanation
    assert finding.suggested_fix


def test_returns_empty_when_all_disks_attached():
    mock_client = MagicMock()
    mock_client.disks.list.return_value = [
        _make_disk(name="vm1-disk", managed_by="/subs/1/vms/vm1", disk_state="Attached")
    ]

    findings = check_unattached_disks(
        credential=None,
        subscription_id="sub-1",
        client=mock_client,
    )

    assert findings == []

"""Tests for the public Storage account and container check."""

from types import SimpleNamespace
from unittest.mock import MagicMock

from auditor.checks.storage_check import CHECK_NAME, check_public_storage
from auditor.models import Severity


def _make_account(
    name: str,
    rg: str = "rg-1",
    allow_blob_public_access: bool | None = False,
    location: str = "centralindia",
    kind: str = "StorageV2",
):
    return SimpleNamespace(
        id=f"/subscriptions/sub-1/resourceGroups/{rg}/providers/Microsoft.Storage/storageAccounts/{name}",
        name=name,
        allow_blob_public_access=allow_blob_public_access,
        location=location,
        kind=kind,
    )


def _make_container(account_name: str, name: str, public_access: str | None):
    return SimpleNamespace(
        id=f"/subscriptions/sub-1/resourceGroups/rg-1/providers/Microsoft.Storage/storageAccounts/{account_name}/blobServices/default/containers/{name}",
        name=name,
        public_access=public_access,
    )


def test_flags_public_storage_account_and_public_containers():
    public_acct = _make_account("pubacct", allow_blob_public_access=True, location="eastus")
    private_acct = _make_account("privacct", allow_blob_public_access=False)

    mock_client = MagicMock()
    mock_client.storage_accounts.list.return_value = [public_acct, private_acct]
    mock_client.blob_containers.list.return_value = [
        _make_container("pubacct", "private-logs", "None"),
        _make_container("pubacct", "public-assets", "Blob"),
        _make_container("pubacct", "open-bucket", "Container"),
    ]

    findings = check_public_storage(
        credential=None,
        subscription_id="sub-1",
        client=mock_client,
    )

    assert len(findings) == 3
    assert all(f.severity == Severity.HIGH for f in findings)
    assert all(f.check_name == CHECK_NAME for f in findings)
    assert any("allow_blob_public_access" in f.explanation for f in findings)
    assert any("public-assets" in f.explanation for f in findings)
    assert any("open-bucket" in f.explanation for f in findings)
    mock_client.blob_containers.list.assert_called_once_with("rg-1", "pubacct")


def test_ignores_filestorage_and_private_containers():
    file_acct = _make_account("filesacct", allow_blob_public_access=None, kind="FileStorage")

    mock_client = MagicMock()
    mock_client.storage_accounts.list.return_value = [file_acct]

    findings = check_public_storage(
        credential=None,
        subscription_id="sub-1",
        client=mock_client,
    )

    assert findings == []
    mock_client.blob_containers.list.assert_not_called()

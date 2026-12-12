"""Check 1: Detect Storage accounts and containers allowing anonymous public access."""

import re

from azure.mgmt.storage import StorageManagementClient

from auditor.models import Finding, Severity

CHECK_NAME = "Public Storage Access"

# Matches /subscriptions/<id>/resourceGroups/<rg_name>/... (case-insensitive)
_RG_PATTERN = re.compile(r"/resourcegroups/([^/]+)", re.IGNORECASE)


def _extract_resource_group(resource_id: str) -> str | None:
    """Extract the resource group name from an Azure Resource ID."""
    match = _RG_PATTERN.search(resource_id or "")
    return match.group(1) if match else None


def check_public_storage(
    credential,
    subscription_id: str,
    client: StorageManagementClient | None = None,
) -> list[Finding]:
    """Scan all Storage accounts and blob containers for anonymous public access.

    Read-only: lists storage accounts and container metadata without modifying them.
    """
    storage_client = client or StorageManagementClient(credential, subscription_id)
    findings: list[Finding] = []

    for account in storage_client.storage_accounts.list():
        account_name = getattr(account, "name", None) or "unknown-account"
        region = getattr(account, "location", None)
        allow_public = getattr(account, "allow_blob_public_access", None)

        # In Azure, allow_blob_public_access=False blocks anonymous access for the
        # entire account, overriding container-level settings.
        if allow_public is False:
            continue

        if allow_public is True:
            findings.append(
                Finding(
                    severity=Severity.HIGH,
                    check_name=CHECK_NAME,
                    resource_id=account.id,
                    region=region,
                    explanation=(
                        f"Storage account '{account_name}' has 'allow_blob_public_access' "
                        "enabled, allowing containers to expose data anonymously."
                    ),
                    suggested_fix=(
                        "Set 'allow_blob_public_access' to false on the storage account "
                        "unless anonymous public read access is intentionally required."
                    ),
                )
            )

        # FileStorage accounts only host Azure Files shares, not blob containers.
        if str(getattr(account, "kind", "")).lower() == "filestorage":
            continue

        resource_group = _extract_resource_group(getattr(account, "id", ""))
        if not resource_group:
            continue

        for container in storage_client.blob_containers.list(resource_group, account_name):
            public_access = getattr(container, "public_access", None)
            if public_access is None or str(public_access).lower() == "none":
                continue

            container_name = getattr(container, "name", None) or "unknown-container"
            container_id = getattr(container, "id", None) or (
                f"{account.id}/blobServices/default/containers/{container_name}"
            )
            findings.append(
                Finding(
                    severity=Severity.HIGH,
                    check_name=CHECK_NAME,
                    resource_id=container_id,
                    region=region,
                    explanation=(
                        f"Blob container '{container_name}' in storage account "
                        f"'{account_name}' allows anonymous public access "
                        f"(public_access='{public_access}')."
                    ),
                    suggested_fix=(
                        "Change the container public access level to 'Private (no "
                        "anonymous access)' and use SAS tokens or Azure RBAC instead."
                    ),
                )
            )

    return findings

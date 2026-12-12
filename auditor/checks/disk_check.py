"""Check 4: Detect unattached Azure managed disks that waste monthly spend."""

from azure.mgmt.compute import ComputeManagementClient

from auditor.models import Finding, Severity

CHECK_NAME = "Unattached Managed Disk"


def _is_unattached(disk) -> bool:
    """Return True when a managed disk is not attached to any virtual machine.

    Azure marks an attached disk via `managed_by` (single VM) or
    `managed_by_extended` (shared across multiple VMs). Checking `disk_state`
    as well avoids flagging disks in transitional states like `ActiveUpload`.
    """
    if getattr(disk, "managed_by", None):
        return False

    if getattr(disk, "managed_by_extended", None):
        return False

    disk_state = getattr(disk, "disk_state", None)
    if disk_state is not None and str(disk_state).lower() != "unattached":
        return False

    return True


def check_unattached_disks(
    credential,
    subscription_id: str,
    client: ComputeManagementClient | None = None,
) -> list[Finding]:
    """Scan all managed disks in the subscription and flag unattached ones.

    Read-only: this function only lists disks and never modifies or deletes them.
    """
    compute_client = client or ComputeManagementClient(credential, subscription_id)
    findings: list[Finding] = []

    for disk in compute_client.disks.list():
        if not _is_unattached(disk):
            continue

        disk_name = getattr(disk, "name", None) or "unknown-disk"
        size_gb = getattr(disk, "disk_size_gb", None)
        sku = getattr(getattr(disk, "sku", None), "name", None) or "Unknown SKU"
        size_text = f"{size_gb} GB" if size_gb is not None else "unknown size"

        findings.append(
            Finding(
                severity=Severity.LOW,
                check_name=CHECK_NAME,
                resource_id=disk.id,
                region=getattr(disk, "location", None),
                explanation=(
                    f"Managed disk '{disk_name}' ({size_text}, {sku}) is not "
                    "attached to any VM, so it continues to incur storage charges."
                ),
                suggested_fix=(
                    "Confirm no needed data remains on the disk, create a snapshot "
                    "for backup if necessary, and delete the unattached disk."
                ),
            )
        )

    return findings

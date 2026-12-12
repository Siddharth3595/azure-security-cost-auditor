"""Fake audit data used by --demo mode so the tool runs without an Azure account."""

from auditor.models import Finding, ScanResult, Severity

DEMO_SUBSCRIPTION_ID = "00000000-0000-0000-0000-00000000demo"


def get_demo_scan_result() -> ScanResult:
    """Return a realistic sample ScanResult covering all 4 checks without Azure APIs."""
    findings = [
        Finding(
            severity=Severity.HIGH,
            check_name="Public Storage Access",
            resource_id=(
                f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/demo-rg/"
                "providers/Microsoft.Storage/storageAccounts/demostorageacct01"
            ),
            region="centralindia",
            explanation=(
                "Storage account 'demostorageacct01' has 'allow_blob_public_access' "
                "enabled, allowing containers to expose data anonymously."
            ),
            suggested_fix=(
                "Set 'allow_blob_public_access' to false on the storage account "
                "unless anonymous public read access is intentionally required."
            ),
        ),
        Finding(
            severity=Severity.HIGH,
            check_name="Public Storage Access",
            resource_id=(
                f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/demo-rg/"
                "providers/Microsoft.Storage/storageAccounts/demostorageacct01/"
                "blobServices/default/containers/public-backups"
            ),
            region="centralindia",
            explanation=(
                "Blob container 'public-backups' in storage account 'demostorageacct01' "
                "allows anonymous public access (public_access='Container')."
            ),
            suggested_fix=(
                "Change the container public access level to 'Private (no anonymous access)' "
                "and use SAS tokens or Azure RBAC instead."
            ),
        ),
        Finding(
            severity=Severity.HIGH,
            check_name="Risky NSG Inbound Rule",
            resource_id=(
                f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/demo-rg/"
                "providers/Microsoft.Network/networkSecurityGroups/web-nsg/"
                "securityRules/allow-ssh-internet"
            ),
            region="eastus",
            explanation=(
                "NSG 'web-nsg' rule 'allow-ssh-internet' (priority 100) allows "
                "inbound traffic from 0.0.0.0/0 to 22/SSH."
            ),
            suggested_fix=(
                "Restrict the source IP prefix to trusted CIDR ranges, use Azure "
                "Bastion / JIT VM access for SSH/RDP, or remove the rule."
            ),
        ),
        Finding(
            severity=Severity.HIGH,
            check_name="Risky NSG Inbound Rule",
            resource_id=(
                f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/lab-rg/"
                "providers/Microsoft.Network/networkSecurityGroups/db-nsg/"
                "securityRules/allow-db-range"
            ),
            region="centralindia",
            explanation=(
                "NSG 'db-nsg' rule 'allow-db-range' (priority 120) allows inbound "
                "traffic from Internet to 3306/MySQL (via range 3300-3310)."
            ),
            suggested_fix=(
                "Restrict the source IP prefix to trusted CIDR ranges, use Azure "
                "Bastion / JIT VM access for SSH/RDP, or remove the rule."
            ),
        ),
        Finding(
            severity=Severity.MEDIUM,
            check_name="Subscription-Scope Privileged Role",
            resource_id=(
                f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/providers/"
                "Microsoft.Authorization/roleAssignments/demo-owner-assignment"
            ),
            region=None,
            explanation=(
                "User 'alex.student@example.edu' holds the 'Owner' role at the "
                "entire subscription scope."
            ),
            suggested_fix=(
                "Follow least privilege: scope the role assignment down to a "
                "specific resource group or resource, or use a narrower built-in role."
            ),
        ),
        Finding(
            severity=Severity.LOW,
            check_name="Unattached Managed Disk",
            resource_id=(
                f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/demo-rg/"
                "providers/Microsoft.Compute/disks/old-vm-osdisk"
            ),
            region="centralindia",
            explanation=(
                "Managed disk 'old-vm-osdisk' (128 GB, Premium_LRS) is not "
                "attached to any VM, so it continues to incur storage charges."
            ),
            suggested_fix=(
                "Confirm no needed data remains on the disk, create a snapshot "
                "for backup if necessary, and delete the unattached disk."
            ),
        ),
    ]

    return ScanResult(
        subscription_id=DEMO_SUBSCRIPTION_ID,
        findings=findings,
        errors=[],
        demo_mode=True,
    )

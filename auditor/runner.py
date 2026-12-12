"""Orchestrates all security and cost checks with per-check fault isolation."""

import logging
from collections.abc import Callable

from azure.identity import DefaultAzureCredential

from auditor.checks.disk_check import CHECK_NAME as DISK_CHECK_NAME
from auditor.checks.disk_check import check_unattached_disks
from auditor.checks.nsg_check import CHECK_NAME as NSG_CHECK_NAME
from auditor.checks.nsg_check import check_risky_nsg_rules
from auditor.checks.role_check import CHECK_NAME as ROLE_CHECK_NAME
from auditor.checks.role_check import check_privileged_roles
from auditor.checks.storage_check import CHECK_NAME as STORAGE_CHECK_NAME
from auditor.checks.storage_check import check_public_storage
from auditor.demo_data import get_demo_scan_result
from auditor.models import CheckError, Finding, ScanResult

logger = logging.getLogger(__name__)

# Type alias for any check function: (credential, subscription_id) -> list[Finding]
CheckFunction = Callable[[object, str], list[Finding]]

# Registered checks executed on every live scan.
DEFAULT_CHECKS: list[tuple[str, CheckFunction]] = [
    (STORAGE_CHECK_NAME, check_public_storage),
    (NSG_CHECK_NAME, check_risky_nsg_rules),
    (ROLE_CHECK_NAME, check_privileged_roles),
    (DISK_CHECK_NAME, check_unattached_disks),
]


def run_scan(
    subscription_id: str,
    credential=None,
    demo: bool = False,
    checks: list[tuple[str, CheckFunction]] | None = None,
) -> ScanResult:
    """Run all configured audit checks and return an aggregated ScanResult.

    If one check fails (e.g. due to permissions or a transient API error), the
    failure is logged and recorded in `ScanResult.errors`, while all remaining
    checks continue running.
    """
    if demo:
        logger.info("Running audit in demo mode (no Azure API calls).")
        return get_demo_scan_result()

    if not subscription_id:
        raise ValueError(
            "subscription_id is required when running outside --demo mode."
        )

    # DefaultAzureCredential works seamlessly with `az login` locally and with
    # Managed Identity when deployed inside Azure Functions.
    active_credential = credential or DefaultAzureCredential()
    active_checks = checks if checks is not None else DEFAULT_CHECKS

    all_findings: list[Finding] = []
    all_errors: list[CheckError] = []

    for check_name, check_fn in active_checks:
        logger.info("Running check: %s", check_name)
        try:
            findings = check_fn(active_credential, subscription_id)
            all_findings.extend(findings)
            logger.info("Check '%s' finished with %d finding(s).", check_name, len(findings))
        except Exception as exc:
            logger.exception("Check '%s' failed: %s", check_name, exc)
            all_errors.append(
                CheckError(check_name=check_name, error_message=str(exc))
            )

    return ScanResult(
        subscription_id=subscription_id,
        findings=all_findings,
        errors=all_errors,
        demo_mode=False,
    )

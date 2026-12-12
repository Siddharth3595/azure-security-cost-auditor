"""Tests for the subscription-scope privileged RBAC role check."""

from types import SimpleNamespace
from unittest.mock import MagicMock

from auditor.checks.role_check import CHECK_NAME, check_privileged_roles
from auditor.models import Severity


def test_flags_only_privileged_roles_at_subscription_scope():
    sub_id = "sub-1"
    sub_scope = f"/subscriptions/{sub_id}"

    role_defs = [
        SimpleNamespace(id=f"{sub_scope}/providers/Microsoft.Authorization/roleDefinitions/role-owner", role_name="Owner"),
        SimpleNamespace(id=f"{sub_scope}/providers/Microsoft.Authorization/roleDefinitions/role-contrib", role_name="Contributor"),
        SimpleNamespace(id=f"{sub_scope}/providers/Microsoft.Authorization/roleDefinitions/role-uaa", role_name="User Access Administrator"),
        SimpleNamespace(id=f"{sub_scope}/providers/Microsoft.Authorization/roleDefinitions/role-reader", role_name="Reader"),
    ]

    assignments = [
        # Should be flagged (subscription scope + Owner)
        SimpleNamespace(
            id=f"{sub_scope}/providers/Microsoft.Authorization/roleAssignments/a1",
            scope=sub_scope,
            role_definition_id=role_defs[0].id,
            principal_id="user-1",
            principal_type="User",
        ),
        # Should be flagged (subscription scope + User Access Administrator)
        SimpleNamespace(
            id=f"{sub_scope}/providers/Microsoft.Authorization/roleAssignments/a2",
            scope=sub_scope,
            role_definition_id=role_defs[2].id,
            principal_id="sp-1",
            principal_type="ServicePrincipal",
        ),
        # Should NOT be flagged (Reader at subscription scope)
        SimpleNamespace(
            id=f"{sub_scope}/providers/Microsoft.Authorization/roleAssignments/a3",
            scope=sub_scope,
            role_definition_id=role_defs[3].id,
            principal_id="auditor-mi",
            principal_type="ServicePrincipal",
        ),
        # Should NOT be flagged (Contributor at resource group scope, not subscription scope)
        SimpleNamespace(
            id=f"{sub_scope}/resourceGroups/rg-1/providers/Microsoft.Authorization/roleAssignments/a4",
            scope=f"{sub_scope}/resourceGroups/rg-1",
            role_definition_id=role_defs[1].id,
            principal_id="dev-1",
            principal_type="User",
        ),
    ]

    mock_client = MagicMock()
    mock_client.role_definitions.list.return_value = role_defs
    mock_client.role_assignments.list_for_scope.return_value = assignments

    findings = check_privileged_roles(
        credential=None,
        subscription_id=sub_id,
        client=mock_client,
    )

    assert len(findings) == 2
    assert all(f.severity == Severity.MEDIUM for f in findings)
    assert all(f.check_name == CHECK_NAME for f in findings)
    assert all(f.region is None for f in findings)
    assert "Owner" in findings[0].explanation
    assert "User Access Administrator" in findings[1].explanation

"""Check 3: Detect overly broad RBAC roles assigned at subscription scope."""

from azure.mgmt.authorization import AuthorizationManagementClient

from auditor.models import Finding, Severity

CHECK_NAME = "Subscription-Scope Privileged Role"

# Built-in Azure RBAC role GUIDs as a fallback if role_definitions lookup misses.
BUILTIN_PRIVILEGED_GUIDS: dict[str, str] = {
    "8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
    "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
    "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator",
}

PRIVILEGED_ROLE_NAMES = set(BUILTIN_PRIVILEGED_GUIDS.values())


def _resolve_role_name(role_definition_id: str, role_map: dict[str, str]) -> str | None:
    """Resolve a role definition resource ID to its human-readable role name."""
    if not role_definition_id:
        return None

    normalized = role_definition_id.lower()
    if normalized in role_map:
        return role_map[normalized]

    # Fallback: match the trailing GUID against Azure's built-in role IDs.
    guid = normalized.rstrip("/").split("/")[-1]
    return BUILTIN_PRIVILEGED_GUIDS.get(guid)


def check_privileged_roles(
    credential,
    subscription_id: str,
    client: AuthorizationManagementClient | None = None,
) -> list[Finding]:
    """Find Owner, Contributor, and User Access Administrator roles at subscription scope.

    Read-only: inspects role definitions and assignments without changing RBAC.
    """
    auth_client = client or AuthorizationManagementClient(credential, subscription_id)
    subscription_scope = f"/subscriptions/{subscription_id}"
    normalized_scope = subscription_scope.lower()

    # Build a lookup from role definition ID -> role name.
    role_map: dict[str, str] = {}
    for role_def in auth_client.role_definitions.list(scope=subscription_scope):
        role_id = getattr(role_def, "id", None)
        role_name = getattr(role_def, "role_name", None)
        if role_id and role_name:
            role_map[role_id.lower()] = role_name

    findings: list[Finding] = []
    for assignment in auth_client.role_assignments.list_for_scope(scope=subscription_scope):
        scope = str(getattr(assignment, "scope", "")).rstrip("/").lower()
        # Only flag assignments scoped directly to the whole subscription.
        if scope != normalized_scope:
            continue

        role_name = _resolve_role_name(
            getattr(assignment, "role_definition_id", ""),
            role_map,
        )
        if role_name not in PRIVILEGED_ROLE_NAMES:
            continue

        principal_id = getattr(assignment, "principal_id", None) or "unknown-principal"
        principal_type = getattr(assignment, "principal_type", None) or "Principal"

        findings.append(
            Finding(
                severity=Severity.MEDIUM,
                check_name=CHECK_NAME,
                resource_id=getattr(assignment, "id", None)
                or f"{subscription_scope}/providers/Microsoft.Authorization/roleAssignments/unknown",
                region=None,  # Subscription-scope RBAC assignments are global, not regional.
                explanation=(
                    f"{principal_type} '{principal_id}' holds the '{role_name}' role "
                    "at the entire subscription scope."
                ),
                suggested_fix=(
                    "Follow least privilege: scope the role assignment down to a "
                    "specific resource group or resource, or use a narrower built-in role."
                ),
            )
        )

    return findings

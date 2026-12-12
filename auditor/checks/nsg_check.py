"""Check 2: Detect risky inbound NSG Allow rules exposed to the internet."""

from azure.mgmt.network import NetworkManagementClient

from auditor.models import Finding, Severity

CHECK_NAME = "Risky NSG Inbound Rule"

# Sources that expose a rule to the entire internet.
RISKY_SOURCES = {"*", "internet", "0.0.0.0/0"}

# High-risk administrative and database ports: SSH (22), RDP (3389), MySQL (3306).
RISKY_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL"}


def _get_risky_sources(rule) -> list[str]:
    """Return any internet-facing source prefixes present on an NSG rule."""
    candidates: list[str] = []
    if getattr(rule, "source_address_prefix", None):
        candidates.append(str(rule.source_address_prefix))
    if getattr(rule, "source_address_prefixes", None):
        candidates.extend(str(src) for src in rule.source_address_prefixes)

    matched: list[str] = []
    for src in candidates:
        cleaned = src.strip()
        if cleaned.lower() in RISKY_SOURCES and cleaned not in matched:
            matched.append(cleaned)
    return matched


def _find_risky_ports(rule) -> list[str]:
    """Check single ports and port ranges against all-ports and risky ports."""
    port_specs: list[str] = []
    if getattr(rule, "destination_port_range", None):
        port_specs.append(str(rule.destination_port_range))
    if getattr(rule, "destination_port_ranges", None):
        port_specs.extend(str(p) for p in rule.destination_port_ranges)

    matched: list[str] = []

    for raw_spec in port_specs:
        spec = raw_spec.strip()
        if not spec:
            continue

        if spec == "*":
            if "all ports (*)" not in matched:
                matched.append("all ports (*)")
            continue

        if "-" in spec:
            parts = spec.split("-", maxsplit=1)
            try:
                start = int(parts[0].strip())
                end = int(parts[1].strip())
            except ValueError:
                continue

            if start > end:
                start, end = end, start

            if start == 0 and end == 65535:
                label = "all ports (0-65535)"
                if label not in matched:
                    matched.append(label)
                continue

            for port, service in RISKY_PORTS.items():
                if start <= port <= end:
                    label = f"{port}/{service} (via range {spec})"
                    if label not in matched:
                        matched.append(label)
        else:
            try:
                port = int(spec)
            except ValueError:
                continue

            if port in RISKY_PORTS:
                label = f"{port}/{RISKY_PORTS[port]}"
                if label not in matched:
                    matched.append(label)

    return matched


def check_risky_nsg_rules(
    credential,
    subscription_id: str,
    client: NetworkManagementClient | None = None,
) -> list[Finding]:
    """Scan all NSGs for inbound Allow rules open to the internet on risky ports.

    Read-only: inspects NSG rules without modifying network configuration.
    """
    network_client = client or NetworkManagementClient(credential, subscription_id)
    findings: list[Finding] = []

    for nsg in network_client.network_security_groups.list_all():
        nsg_name = getattr(nsg, "name", None) or "unknown-nsg"
        region = getattr(nsg, "location", None)
        rules = getattr(nsg, "security_rules", None) or []

        for rule in rules:
            direction = str(getattr(rule, "direction", "")).lower()
            access = str(getattr(rule, "access", "")).lower()
            if direction != "inbound" or access != "allow":
                continue

            risky_sources = _get_risky_sources(rule)
            if not risky_sources:
                continue

            risky_ports = _find_risky_ports(rule)
            if not risky_ports:
                continue

            rule_name = getattr(rule, "name", None) or "unknown-rule"
            priority = getattr(rule, "priority", "unknown")
            rule_id = getattr(rule, "id", None) or f"{nsg.id}/securityRules/{rule_name}"

            findings.append(
                Finding(
                    severity=Severity.HIGH,
                    check_name=CHECK_NAME,
                    resource_id=rule_id,
                    region=region,
                    explanation=(
                        f"NSG '{nsg_name}' rule '{rule_name}' (priority {priority}) "
                        f"allows inbound traffic from {', '.join(risky_sources)} "
                        f"to {', '.join(risky_ports)}."
                    ),
                    suggested_fix=(
                        "Restrict the source IP prefix to trusted CIDR ranges, "
                        "use Azure Bastion / JIT VM access for SSH/RDP, or remove the rule."
                    ),
                )
            )

    return findings

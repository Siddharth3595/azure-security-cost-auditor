"""Tests for the risky inbound NSG rule check."""

from types import SimpleNamespace
from unittest.mock import MagicMock

from auditor.checks.nsg_check import CHECK_NAME, check_risky_nsg_rules
from auditor.models import Severity


def _make_rule(
    name: str,
    direction: str = "Inbound",
    access: str = "Allow",
    source_address_prefix: str | None = None,
    source_address_prefixes: list[str] | None = None,
    destination_port_range: str | None = None,
    destination_port_ranges: list[str] | None = None,
    priority: int = 100,
):
    return SimpleNamespace(
        id=f"/subscriptions/sub-1/resourceGroups/rg-1/providers/Microsoft.Network/networkSecurityGroups/nsg-1/securityRules/{name}",
        name=name,
        direction=direction,
        access=access,
        source_address_prefix=source_address_prefix,
        source_address_prefixes=source_address_prefixes,
        destination_port_range=destination_port_range,
        destination_port_ranges=destination_port_ranges,
        priority=priority,
    )


def _make_nsg(name: str, rules: list, location: str = "centralindia"):
    return SimpleNamespace(
        id=f"/subscriptions/sub-1/resourceGroups/rg-1/providers/Microsoft.Network/networkSecurityGroups/{name}",
        name=name,
        location=location,
        security_rules=rules,
    )


def test_flags_risky_ports_ranges_and_sources_with_priority():
    rules = [
        _make_rule(
            name="ssh-open",
            source_address_prefix="0.0.0.0/0",
            destination_port_range="22",
            priority=100,
        ),
        _make_rule(
            name="rdp-range",
            source_address_prefix="Internet",
            destination_port_range="3380-3395",
            priority=110,
        ),
        _make_rule(
            name="all-ports-star",
            source_address_prefixes=["10.0.0.0/8", "*"],
            destination_port_range="*",
            priority=120,
        ),
        _make_rule(
            name="mysql-multi-ports",
            source_address_prefix="*",
            destination_port_ranges=["80", "3306"],
            priority=130,
        ),
        # Safe rules that must NOT be flagged:
        _make_rule(
            name="https-public",
            source_address_prefix="Internet",
            destination_port_range="443",
            priority=140,
        ),
        _make_rule(
            name="ssh-corp-only",
            source_address_prefix="203.0.113.10/32",
            destination_port_range="22",
            priority=150,
        ),
        _make_rule(
            name="deny-all-ssh",
            access="Deny",
            source_address_prefix="*",
            destination_port_range="22",
            priority=160,
        ),
        _make_rule(
            name="outbound-allow",
            direction="Outbound",
            source_address_prefix="*",
            destination_port_range="*",
            priority=170,
        ),
    ]

    mock_client = MagicMock()
    mock_client.network_security_groups.list_all.return_value = [
        _make_nsg("app-nsg", rules, location="eastus")
    ]

    findings = check_risky_nsg_rules(
        credential=None,
        subscription_id="sub-1",
        client=mock_client,
    )

    assert len(findings) == 4
    assert all(f.severity == Severity.HIGH for f in findings)
    assert all(f.check_name == CHECK_NAME for f in findings)
    assert all(f.region == "eastus" for f in findings)

    explanations = {f.resource_id.split("/")[-1]: f.explanation for f in findings}
    assert "priority 100" in explanations["ssh-open"] and "22/SSH" in explanations["ssh-open"]
    assert "priority 110" in explanations["rdp-range"] and "3389/RDP" in explanations["rdp-range"]
    assert "priority 120" in explanations["all-ports-star"] and "all ports (*)" in explanations["all-ports-star"]
    assert "priority 130" in explanations["mysql-multi-ports"] and "3306/MySQL" in explanations["mysql-multi-ports"]


def test_flags_0_to_65535_range_as_all_ports():
    mock_client = MagicMock()
    mock_client.network_security_groups.list_all.return_value = [
        _make_nsg(
            "wide-nsg",
            [
                _make_rule(
                    name="allow-all-range",
                    source_address_prefix="0.0.0.0/0",
                    destination_port_range="0-65535",
                    priority=200,
                )
            ],
        )
    ]

    findings = check_risky_nsg_rules(
        credential=None,
        subscription_id="sub-1",
        client=mock_client,
    )

    assert len(findings) == 1
    assert "all ports (0-65535)" in findings[0].explanation
    assert "priority 200" in findings[0].explanation

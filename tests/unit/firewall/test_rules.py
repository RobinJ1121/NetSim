from typing import Any

import pytest
from pydantic import ValidationError

from netsim.firewall import Action, PortRange, Proto, Rule


@pytest.mark.parametrize(
    ("raw", "lo", "hi", "text"),
    [
        (80, 80, 80, "80"),
        ("80", 80, 80, "80"),
        ("1000-2000", 1000, 2000, "1000-2000"),
        (" 1 - 2 ", 1, 2, "1-2"),
    ],
)
def test_port_range_parsing(raw: object, lo: int, hi: int, text: str) -> None:
    ports = PortRange.model_validate(raw)
    assert (ports.lo, ports.hi, str(ports)) == (lo, hi, text)
    assert lo in ports
    assert hi + 1 not in ports


@pytest.mark.parametrize("raw", ["2000-1000", "abc", "1-", 70000, -1, True])
def test_invalid_port_ranges(raw: object) -> None:
    with pytest.raises(ValidationError):
        PortRange.model_validate(raw)


def test_rule_defaults_from_scenario_yaml() -> None:
    rule = Rule.model_validate({"id": 10, "action": "deny", "src": "10.0.1.66/32", "comment": "attacker"})
    assert rule.action is Action.DENY
    assert rule.proto is Proto.ANY
    assert str(rule.dst) == "0.0.0.0/0"
    assert (rule.sport, rule.dport, rule.icmp_type) == (None, None, None)


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"dport": 7}, "need proto udp or tcp"),
        ({"proto": "icmp", "sport": 7}, "need proto udp or tcp"),
        ({"proto": "tcp", "dport": 80}, "TCP port matching"),
        ({"proto": "udp", "icmp_type": 8}, "icmp_type needs proto icmp"),
        ({"src": "10.0.1.5/24"}, "not a valid IPv4 network"),  # host bits set
        ({"proto": "gre"}, "Input should be"),
        ({"id": -1}, "greater than or equal"),
        ({"icmp_type": 256, "proto": "icmp"}, "less than or equal"),
        ({"port": 7}, "Extra inputs"),
    ],
)
def test_invalid_rules(fields: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        Rule.model_validate({"id": 1, "action": "permit"} | fields)


def test_rules_are_immutable() -> None:
    rule = Rule(id=1, action=Action.PERMIT)
    with pytest.raises(ValidationError):
        rule.id = 2  # type: ignore[misc]

from ipaddress import IPv4Address
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from helpers.strategies import frames
from netsim.firewall import Action, Direction, Rule, StatelessAcl, Verdict, parse_binding
from netsim.packets import (
    ARP,
    BROADCAST,
    ICMP,
    UDP,
    ArpOp,
    Ethernet,
    EtherType,
    IpProto,
    IPv4,
    MacAddress,
    ParsedPacket,
    parse_frame,
)

MAC_A, MAC_B = MacAddress.parse("02:00:00:00:00:01"), MacAddress.parse("02:00:00:00:00:02")
ATTACKER, CLIENT, SERVER = IPv4Address("10.0.1.66"), IPv4Address("10.0.1.20"), IPv4Address("10.0.2.10")


def _ip(src: IPv4Address, dst: IPv4Address, proto: int, payload: bytes) -> ParsedPacket:
    return _frame(IPv4(src, dst, proto, payload))


def _frame(ip: IPv4) -> ParsedPacket:
    return parse_frame(Ethernet(MAC_B, MAC_A, EtherType.IPV4, ip.pack()).pack())


def udp(src: IPv4Address, dst: IPv4Address, sport: int, dport: int) -> ParsedPacket:
    return _ip(src, dst, IpProto.UDP, UDP(sport, dport, b"x").pack(src, dst))


def icmp(src: IPv4Address, dst: IPv4Address, icmp_type: int) -> ParsedPacket:
    return _ip(src, dst, IpProto.ICMP, ICMP(icmp_type).pack())


def rules(*specs: dict[str, Any]) -> list[Rule]:
    return [Rule.model_validate(spec) for spec in specs]


# The ACL of the MVP scenario (ARCHITECTURE §5) plus a port range and an ICMP type rule.
MVP_RULES = rules(
    {"id": 10, "action": "deny", "src": "10.0.1.66/32"},
    {"id": 20, "action": "deny", "proto": "udp", "dport": "5000-5999"},
    {"id": 30, "action": "deny", "proto": "icmp", "icmp_type": 8, "dst": "10.0.2.0/24"},
    {"id": 900, "action": "permit", "proto": "udp", "dst": "10.0.2.10/32", "dport": 7},
    {"id": 901, "action": "permit", "proto": "icmp"},
)


@pytest.mark.parametrize(
    ("pkt", "expected"),
    [
        (udp(ATTACKER, SERVER, 40000, 7), Verdict(Action.DENY, "10")),  # first match beats 900
        (icmp(ATTACKER, SERVER, 0), Verdict(Action.DENY, "10")),
        (udp(CLIENT, SERVER, 40000, 7), Verdict(Action.PERMIT, "900")),
        (udp(CLIENT, SERVER, 40000, 5000), Verdict(Action.DENY, "20")),  # range start
        (udp(CLIENT, SERVER, 40000, 5999), Verdict(Action.DENY, "20")),  # range end
        (udp(CLIENT, SERVER, 40000, 6000), Verdict(Action.DENY, None)),  # implicit deny
        (udp(CLIENT, IPv4Address("10.0.2.11"), 40000, 7), Verdict(Action.DENY, None)),  # /32 dst
        (icmp(CLIENT, SERVER, 8), Verdict(Action.DENY, "30")),
        (icmp(CLIENT, SERVER, 0), Verdict(Action.PERMIT, "901")),
        (icmp(CLIENT, IPv4Address("10.0.3.1"), 8), Verdict(Action.PERMIT, "901")),
        (_ip(CLIENT, SERVER, 47, b"gre"), Verdict(Action.DENY, None)),  # other protocol
    ],
)
def test_first_match_table(pkt: ParsedPacket, expected: Verdict) -> None:
    acl = StatelessAcl({"outside.in": MVP_RULES})
    assert acl.evaluate(pkt, "outside", Direction.IN) == expected


def test_unbound_interfaces_and_non_ip_frames_pass() -> None:
    acl = StatelessAcl({"outside.in": rules({"id": 1, "action": "deny"})})
    pkt = udp(CLIENT, SERVER, 1, 7)
    assert acl.evaluate(pkt, "outside", Direction.OUT) == Verdict(Action.PERMIT)
    assert acl.evaluate(pkt, "inside", Direction.IN) == Verdict(Action.PERMIT)
    arp = ARP(ArpOp.REQUEST, MAC_A, CLIENT, MacAddress(bytes(6)), SERVER).pack()
    arp_pkt = parse_frame(Ethernet(BROADCAST, MAC_A, EtherType.ARP, arp).pack())
    assert acl.evaluate(arp_pkt, "outside", Direction.IN) == Verdict(Action.PERMIT)
    assert acl.hits == {}  # unfiltered decisions are not counted


def test_default_action_permit_and_empty_list() -> None:
    acl = StatelessAcl({"eth0.out": []}, default_action=Action.PERMIT)
    assert acl.evaluate(udp(CLIENT, SERVER, 1, 7), "eth0", Direction.OUT) == Verdict(Action.PERMIT)
    assert acl.hits == {("eth0.out", None): 1}


def test_fragments_only_match_ip_criteria() -> None:
    acl = StatelessAcl(
        {
            "outside.in": rules(
                {"id": 1, "action": "deny", "proto": "udp", "dport": 7},
                {"id": 2, "action": "permit", "proto": "udp"},
            )
        }
    )
    first = _frame(IPv4(CLIENT, SERVER, IpProto.UDP, UDP(1, 7, b"x").pack(CLIENT, SERVER), flags=0b001))
    later = _frame(IPv4(CLIENT, SERVER, IpProto.UDP, b"rest of the datagram", frag_offset=1))
    assert first.l4 is None  # parse_frame does not parse L4 of any fragment
    assert acl.evaluate(first, "outside", Direction.IN) == Verdict(Action.PERMIT, "2")
    assert acl.evaluate(later, "outside", Direction.IN) == Verdict(Action.PERMIT, "2")


def test_hit_counter() -> None:
    acl = StatelessAcl({"outside.in": MVP_RULES})
    for pkt in [udp(ATTACKER, SERVER, 1, 7)] * 3 + [udp(CLIENT, SERVER, 1, 7), udp(CLIENT, SERVER, 1, 9)]:
        acl.evaluate(pkt, "outside", Direction.IN)
    assert acl.hits == {("outside.in", "10"): 3, ("outside.in", "900"): 1, ("outside.in", None): 1}


def test_binding_validation() -> None:
    assert parse_binding("vlan.10.in") == ("vlan.10", Direction.IN)
    for bad in ["outside", "outside.both", ".in"]:
        with pytest.raises(ValueError, match="invalid ACL binding"):
            parse_binding(bad)
    acl = StatelessAcl({"outside.in": MVP_RULES})
    assert acl.rules("outside", Direction.IN) == tuple(MVP_RULES)
    with pytest.raises(ValueError, match="already set"):
        acl.bind("outside.in", [])
    with pytest.raises(ValueError, match=r"duplicate rule ids \[10\]"):
        acl.bind("inside.in", MVP_RULES[:1] * 2)


@given(frames(), st.lists(st.integers(min_value=0, max_value=len(MVP_RULES) - 1), max_size=5))
def test_any_frame_gets_the_first_matching_rule(raw: bytes, picks: list[int]) -> None:
    chosen = list({MVP_RULES[i].id: MVP_RULES[i] for i in picks}.values())
    acl = StatelessAcl({"eth0.in": chosen})
    pkt = parse_frame(raw)
    verdict = acl.evaluate(pkt, "eth0", Direction.IN)
    if pkt.ip is None:
        assert verdict == Verdict(Action.PERMIT)
        return
    first = next((rule for rule in chosen if rule.matches(pkt)), None)
    expected = Verdict(first.action, str(first.id)) if first else Verdict(Action.DENY)
    assert verdict == expected

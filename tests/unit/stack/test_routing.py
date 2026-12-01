from ipaddress import IPv4Address, IPv4Network

import pytest
from hypothesis import given
from hypothesis import strategies as st

from helpers.strategies import ipv4_networks, ipv4s
from netsim.stack import Route, RoutingTable


def _table(*routes: tuple[str, str]) -> RoutingTable:
    table = RoutingTable()
    for prefix, iface in routes:
        table.add(Route(IPv4Network(prefix), iface))
    return table


@pytest.mark.parametrize(
    ("dst", "iface"),
    [
        ("10.1.2.3", "host"),  # /32 beats /24, /16 and the default
        ("10.1.2.4", "net24"),
        ("10.1.9.9", "net16"),
        ("192.0.2.1", "default"),
    ],
)
def test_longest_prefix_wins(dst: str, iface: str) -> None:
    table = _table(
        ("0.0.0.0/0", "default"), ("10.1.0.0/16", "net16"), ("10.1.2.0/24", "net24"), ("10.1.2.3/32", "host")
    )
    route = table.lookup(IPv4Address(dst))
    assert route is not None
    assert route.iface == iface


def test_no_route_and_duplicates() -> None:
    table = _table(("10.0.0.0/8", "a"))
    assert table.lookup(IPv4Address("11.0.0.1")) is None
    with pytest.raises(ValueError, match="duplicate"):
        table.add(Route(IPv4Network("10.0.0.0/8"), "b"))
    assert [r.iface for r in table] == ["a"]
    assert len(table) == 1


@given(st.lists(ipv4_networks, max_size=20, unique=True), ipv4s)
def test_lookup_matches_brute_force(prefixes: list[IPv4Network], dst: IPv4Address) -> None:
    table = RoutingTable()
    for i, prefix in enumerate(prefixes):
        table.add(Route(prefix, f"if{i}"))
    matching = [p for p in prefixes if dst in p]
    route = table.lookup(dst)
    if not matching:
        assert route is None
    else:
        assert route is not None
        assert route.prefix == max(matching, key=lambda p: p.prefixlen)
    assert [r.prefix.prefixlen for r in table] == sorted((p.prefixlen for p in prefixes), reverse=True)

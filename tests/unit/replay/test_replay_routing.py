from ipaddress import IPv4Address, IPv4Network
from typing import Any

from netsim.replay import RouteEntry, RouteKind, routing_tables
from netsim.topology import build_network, parse_scenario


def route(prefix: str, iface: str, via: str | None, kind: RouteKind) -> RouteEntry:
    return RouteEntry(IPv4Network(prefix), iface, None if via is None else IPv4Address(via), kind)


def scenario() -> dict[str, Any]:
    """r1 between two LANs with a static route to a third network behind fw1; a PC without gateway."""
    return {
        "name": "routes",
        "seed": 1,
        "duration": "1s",
        "nodes": {
            "h1": {"type": "pc", "ifaces": {"eth0": "10.0.1.10/24"}, "gateway": "10.0.1.1"},
            "h2": {"type": "pc", "ifaces": {"eth0": "10.0.1.11/24"}},
            "sw1": {"type": "switch"},
            "hub1": {"type": "hub"},
            "r1": {
                "type": "router",
                "ifaces": {"eth0": "10.0.1.1/24", "eth1": "10.0.2.1/24"},
                "routes": [{"prefix": "10.0.3.0/24", "via": "10.0.2.2"}],
            },
            "fw1": {"type": "firewall", "ifaces": {"outside": "10.0.2.2/24", "inside": "10.0.3.1/24"}},
        },
        "links": [],
    }


def test_routing_tables_of_hosts_routers_and_firewalls() -> None:
    tables = routing_tables(build_network(parse_scenario(scenario())))
    assert tables == {
        "h1": (
            route("10.0.1.0/24", "eth0", None, "connected"),
            route("0.0.0.0/0", "eth0", "10.0.1.1", "default"),
        ),
        "h2": (route("10.0.1.0/24", "eth0", None, "connected"),),
        "r1": (
            route("10.0.1.0/24", "eth0", None, "connected"),
            route("10.0.2.0/24", "eth1", None, "connected"),
            route("10.0.3.0/24", "eth1", "10.0.2.2", "static"),
        ),
        "fw1": (
            route("10.0.2.0/24", "outside", None, "connected"),
            route("10.0.3.0/24", "inside", None, "connected"),
        ),
    }

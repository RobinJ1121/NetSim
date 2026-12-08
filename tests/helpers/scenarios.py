"""Small scenarios shared by integration tests: a ping in one subnet and across a router."""

from typing import Any

LINK = {"bandwidth": "100Mbps", "latency": "1ms"}


def same_subnet() -> dict[str, Any]:
    """h1 and h2 on sw1."""
    return {
        "name": "ping-lan",
        "seed": 5,
        "duration": "1s",
        "nodes": {
            "h1": {"type": "pc", "ifaces": {"eth0": "10.0.0.1/24"}},
            "h2": {"type": "pc", "ifaces": {"eth0": "10.0.0.2/24"}},
            "sw1": {"type": "switch", "ports": 4},
        },
        "links": [{"a": "h1.eth0", "b": "sw1.p1", **LINK}, {"a": "h2.eth0", "b": "sw1.p2", **LINK}],
    }


def across_router() -> dict[str, Any]:
    """h1 - sw1 - r1 - sw2 - h2, two subnets."""
    return {
        "name": "ping-routed",
        "seed": 5,
        "duration": "1s",
        "nodes": {
            "h1": {"type": "pc", "ifaces": {"eth0": "10.0.1.10/24"}, "gateway": "10.0.1.1"},
            "h2": {"type": "server", "ifaces": {"eth0": "10.0.2.10/24"}, "gateway": "10.0.2.1"},
            "sw1": {"type": "switch"},
            "sw2": {"type": "switch"},
            "r1": {"type": "router", "ifaces": {"eth0": "10.0.1.1/24", "eth1": "10.0.2.1/24"}},
        },
        "links": [
            {"a": "h1.eth0", "b": "sw1.p1", **LINK},
            {"a": "sw1.p2", "b": "r1.eth0", **LINK},
            {"a": "r1.eth1", "b": "sw2.p1", **LINK},
            {"a": "sw2.p2", "b": "h2.eth0", **LINK},
        ],
    }

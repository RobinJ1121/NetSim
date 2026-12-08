"""Table events (#59): golden `arp_update` / `mac_update` sequences for a ping in one subnet and
across a router, and none from a hub."""

from ipaddress import IPv4Address
from typing import Any

from netsim.core import TraceEvent, TraceKind
from netsim.devices import Router, Switch
from netsim.topology import Network, build_network, parse_scenario

TABLE_KINDS = (TraceKind.ARP_UPDATE, TraceKind.MAC_UPDATE)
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


def on_hub() -> dict[str, Any]:
    data = same_subnet()
    data["nodes"]["sw1"] = {"type": "hub", "ports": 4}
    return data


Row = tuple[int, str, int | None, dict[str, Any]]


def ping(data: dict[str, Any], dst: str, *, times: int = 1) -> tuple[Network, list[Row]]:
    """``times`` pings h1 -> ``dst``, one after the other; table events with MACs as ``node.iface``."""
    net = build_network(parse_scenario(data))
    events: list[TraceEvent] = []
    net.sim.bus.subscribe(events.append)
    h1 = net.host("h1")
    for seq in range(1, times + 1):
        with net.ctx.acting_as("legit:ping"):
            h1.ping(IPv4Address(dst), ident=1, seq=seq)
        net.sim.run()
    names = {str(i.mac): f"{n}.{i.name}" for n, node in net.nodes.items() for i in node.interfaces.values()}
    rows: list[Row] = []
    for e in events:
        if e.kind in TABLE_KINDS:
            assert e.label == "legit:ping"
            data_ = {k: names.get(str(v), v) if k in ("mac", "old_mac") else v for k, v in e.data.items()}
            rows.append((e.time_ns, e.node, e.trace_id, {"kind": str(e.kind), **data_}))
    return net, rows


def arp(ip: str, mac: str, iface: str, t: int) -> dict[str, Any]:
    return {"kind": "arp_update", "change": "new", "iface": iface, "ip": ip, "mac": mac, "expires_ns": t}


def learned(mac: str, port: str) -> dict[str, Any]:
    return {"kind": "mac_update", "change": "learned", "mac": mac, "port": port}


TTL = 60_000_000_000


def test_golden_ping_in_one_subnet() -> None:
    _, rows = ping(same_subnet(), "10.0.0.2")
    # Each event carries the trace id of the frame that taught it, at the time it was processed.
    # Switches learn when the frame arrives (no CPU queue), hosts after their CPU delay.
    assert rows == [
        (1_003_360, "sw1", 1, learned("h1.eth0", "p1")),  # who-has 10.0.0.2, flooded
        (2_506_720, "h2", 2, arp("10.0.0.1", "h1.eth0", "eth0", 2_506_720 + TTL)),  # request for h2
        (3_510_080, "sw1", 3, learned("h2.eth0", "p2")),  # reply, forwarded to p1 only
        (5_013_440, "h1", 4, arp("10.0.0.2", "h2.eth0", "eth0", 5_013_440 + TTL)),
    ]


def test_golden_ping_across_a_router() -> None:
    _, rows = ping(across_router(), "10.0.2.10")
    assert rows == [
        (1_003_360, "sw1", 1, learned("h1.eth0", "p1")),
        (2_026_720, "r1", 2, arp("10.0.1.10", "h1.eth0", "eth0", 2_026_720 + TTL)),
        (3_030_080, "sw1", 3, learned("r1.eth0", "p2")),
        (4_533_440, "h1", 4, arp("10.0.1.1", "r1.eth0", "eth0", 4_533_440 + TTL)),
        # The echo request reaches r1, which resolves h2 on its other side.
        (7_563_520, "sw2", 7, learned("r1.eth1", "p1")),
        (9_066_880, "h2", 8, arp("10.0.2.1", "r1.eth1", "eth0", 9_066_880 + TTL)),
        (10_070_240, "sw2", 9, learned("h2.eth0", "p2")),
        (11_093_600, "r1", 10, arp("10.0.2.10", "h2.eth0", "eth1", 11_093_600 + TTL)),
    ]


def test_a_second_ping_changes_no_table() -> None:
    _, once = ping(across_router(), "10.0.2.10")
    _, twice = ping(across_router(), "10.0.2.10", times=2)
    assert twice == once  # same-port refreshes are not reported, no ARP traffic


def test_tables_match_the_events() -> None:
    net, rows = ping(across_router(), "10.0.2.10")
    r1, sw2 = net.nodes["r1"], net.nodes["sw2"]
    assert isinstance(r1, Router)
    assert isinstance(sw2, Switch)
    assert {(i, str(ip)) for i, ip in r1.arp.entries} == {
        (d["iface"], d["ip"]) for _, n, _, d in rows if n == "r1"
    }
    assert {str(mac): port for mac, (port, _) in sw2.entries.items()} == {
        str(r1.interfaces["eth1"].mac): "p1",
        str(net.nodes["h2"].interfaces["eth0"].mac): "p2",
    }


def test_a_hub_reports_no_table_events() -> None:
    _, rows = ping(on_hub(), "10.0.0.2")
    assert [(n, d["kind"]) for _, n, _, d in rows] == [("h2", "arp_update"), ("h1", "arp_update")]

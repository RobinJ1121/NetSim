"""A hub in a scenario (#58): schema, build and a golden ping through it."""

from ipaddress import IPv4Address
from typing import Any

import pytest

from netsim.core import TraceEvent, TraceHasher, TraceKind
from netsim.devices import Hub
from netsim.packets import ICMP, IcmpType, parse_frame
from netsim.topology import HubNode, Network, Pos, ScenarioError, build_network, parse_scenario


def scenario_data(seed: int = 11) -> dict[str, Any]:
    """h1, h2, h3 on hub1 p1..p3 (p4 free): 100 Mbit/s, 1 ms latency, default host CPU."""
    hosts = {f"h{i}": {"type": "pc", "ifaces": {"eth0": f"10.0.0.{i}/24"}} for i in range(1, 4)}
    return {
        "name": "hub-ping",
        "seed": seed,
        "duration": "1s",
        "nodes": {**hosts, "hub1": {"type": "hub", "ports": 4, "pos": {"x": 0, "y": 0}}},
        "links": [
            {"a": f"h{i}.eth0", "b": f"hub1.p{i}", "bandwidth": "100Mbps", "latency": "1ms"}
            for i in range(1, 4)
        ],
    }


def ping(seed: int = 11) -> tuple[Network, list[TraceEvent], list[tuple[int, int]]]:
    net = build_network(parse_scenario(scenario_data(seed)))
    events: list[TraceEvent] = []
    net.sim.bus.subscribe(events.append)
    replies: list[tuple[int, int]] = []
    h1 = net.host("h1")
    h1.on_icmp = lambda _ip, icmp: replies.append((net.sim.now, icmp.type))
    with net.ctx.acting_as("legit:ping"):
        h1.ping(IPv4Address("10.0.0.2"), ident=1, seq=1, data=b"ping")
    net.sim.run()
    return net, events, replies


def test_scenario_builds_a_hub() -> None:
    scenario = parse_scenario(scenario_data())
    spec = scenario.nodes["hub1"]
    assert isinstance(spec, HubNode)
    assert (spec.ports, spec.pos) == (4, Pos(x=0, y=0))
    hub = build_network(scenario).nodes["hub1"]
    assert isinstance(hub, Hub)
    assert list(hub.interfaces) == ["p1", "p2", "p3", "p4"]
    assert parse_scenario({**scenario_data(), "nodes": {"hub1": {"type": "hub"}}, "links": []}).nodes[
        "hub1"
    ] == HubNode(type="hub", ports=4)


def test_golden_ping_across_hub() -> None:
    _, events, replies = ping()
    rows = []
    for e in events:
        if e.kind == TraceKind.FRAME_TX:
            assert e.frame is not None
            p = parse_frame(e.frame)
            what = "arp" if p.arp else f"icmp{p.l4.type}" if isinstance(p.l4, ICMP) else "other"
            rows.append((e.time_ns, e.node, e.data["iface"], e.trace_id, e.cause, what))
    # Same timing as through a switch (neither has a CPU queue), but every frame, unicast included,
    # goes out on all other linked ports and never on p4.
    assert rows == [
        (0, "h1", "eth0", 1, None, "arp"),  # who-has 10.0.0.2 (broadcast)
        (1_003_360, "hub1", "p2", 2, 1, "arp"),
        (1_003_360, "hub1", "p3", 3, 1, "arp"),
        (2_506_720, "h2", "eth0", 4, 2, "arp"),  # unicast reply after 0.5 ms CPU ...
        (3_510_080, "hub1", "p1", 5, 4, "arp"),
        (3_510_080, "hub1", "p3", 6, 4, "arp"),  # ... still repeated to h3: no MAC learning
        (5_013_440, "h1", "eth0", 7, None, "icmp8"),
        (6_017_120, "hub1", "p2", 8, 7, "icmp8"),
        (6_017_120, "hub1", "p3", 9, 7, "icmp8"),
        (7_520_800, "h2", "eth0", 10, 8, "icmp0"),
        (8_524_480, "hub1", "p1", 11, 10, "icmp0"),
        (8_524_480, "hub1", "p3", 12, 10, "icmp0"),
    ]
    assert replies == [(10_028_160, IcmpType.ECHO_REPLY)]
    # h3 sees the three unicast frames for other MACs and drops each after its CPU time.
    drops = [(e.time_ns, e.node, e.data["reason"]) for e in events if e.kind == TraceKind.DROP]
    assert drops == [
        (5_013_440, "h3", "not_for_me"),
        (7_520_800, "h3", "not_for_me"),
        (10_028_160, "h3", "not_for_me"),
    ]
    assert not any(
        e.node == "hub1" and e.kind not in {TraceKind.FRAME_RX, TraceKind.FRAME_TX} for e in events
    )


def _hash(seed: int) -> str:
    _, events, _ = ping(seed)
    hasher = TraceHasher()
    for event in events:
        hasher(event)
    return hasher.hexdigest()


def test_same_seed_same_trace_hash() -> None:
    assert _hash(11) == _hash(11)
    assert _hash(11) != _hash(12)  # the seed changes the derived MACs


@pytest.mark.parametrize(
    ("link_b", "message"),
    [("hub1.p5", "links.0: 'hub1' has no interface 'p5'"), ("hub1.eth0", "'hub1' has no interface 'eth0'")],
)
def test_hub_ports_are_checked(link_b: str, message: str) -> None:
    data = scenario_data()
    data["links"][0]["b"] = link_b
    with pytest.raises(ScenarioError, match=message):
        parse_scenario(data)


def test_hub_rejects_ip_fields() -> None:
    data = scenario_data()
    data["nodes"]["hub1"]["ifaces"] = {"eth0": "10.0.0.9/24"}
    with pytest.raises(ScenarioError, match=r"nodes.hub1.hub.ifaces: Extra inputs are not permitted"):
        parse_scenario(data)

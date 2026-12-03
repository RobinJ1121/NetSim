from ipaddress import IPv4Address
from typing import Any

import pytest

from netsim.attacks import UdpFlood
from netsim.core import NS_PER_SECOND, TraceEvent, TraceKind
from netsim.packets import UDP, parse_frame
from netsim.sdk import AttackRunner, discover_attacks
from netsim.topology import ScenarioError, build_network, parse_scenario

MS = 1_000_000


def scenario(**params: Any) -> dict[str, Any]:
    """Two bots and a server on one switch; the flood runs from 1 s to 1.5 s."""
    nodes: dict[str, Any] = {
        f"bot{i}": {"type": "host", "ifaces": {"eth0": f"10.0.0.{i}/24"}} for i in (1, 2)
    }
    nodes["server"] = {
        "type": "host",
        "ifaces": {"eth0": "10.0.0.10/24"},
        "services": [{"kind": "udp_echo", "port": 7}],
    }
    nodes["sw"] = {"type": "switch", "ports": 3}
    return {
        "name": "flood-lab",
        "seed": 5,
        "duration": "2s",
        "nodes": nodes,
        "links": [
            {"a": f"{n}.eth0", "b": f"sw.p{i}", "bandwidth": "1Gbps", "latency": "1ms"}
            for i, n in enumerate(["bot1", "bot2", "server"], start=1)
        ],
        "attacks": [
            {
                "plugin": "udp_flood",
                "controls": ["bot1", "bot2"],
                "start": "1s",
                "duration": "500ms",
                "params": {"target": "10.0.0.10", "rate_pps": 100} | params,
            }
        ],
    }


def run(**params: Any) -> list[TraceEvent]:
    net = build_network(parse_scenario(scenario(**params)))
    events: list[TraceEvent] = []
    net.sim.bus.subscribe(events.append)
    AttackRunner(net, discover_attacks(use_entry_points=False).attacks).schedule()
    net.sim.run(until_ns=2 * NS_PER_SECOND)
    return events


def datagrams(events: list[TraceEvent], node: str) -> list[UDP]:
    sent = []
    for e in events:
        if e.kind == TraceKind.FRAME_TX and e.node == node and e.frame is not None:
            l4 = parse_frame(e.frame).l4
            if isinstance(l4, UDP):
                sent.append(l4)
    return sent


def test_rate_and_window_per_node() -> None:
    events = run()
    for bot in ("bot1", "bot2"):
        assert len(datagrams(events, bot)) == 49  # 100 pps in [1 s, 1.5 s)
    times = [e.time_ns for e in events if e.kind == TraceKind.FRAME_TX and e.node == "bot1"]
    assert min(times) >= 1010 * MS
    assert max(times) < 1500 * MS
    labels = {e.label for e in events if e.kind == TraceKind.SERVICE_RX}
    assert labels == {"attack:udp_flood"}


def test_payload_ports_and_spoofing() -> None:
    events = run(payload_size=100, sport=4444, dport=9, src="6.6.6.6")
    sent = datagrams(events, "bot1")
    assert {(u.sport, u.dport, len(u.payload)) for u in sent} == {(4444, 9, 100)}
    assert all(u.payload == bytes(100) for u in sent)
    spoofed = [
        parse_frame(e.frame).ip
        for e in events
        if e.kind == TraceKind.FRAME_TX and e.node == "bot1" and e.frame
    ]
    assert {ip.src for ip in spoofed if ip is not None} == {IPv4Address("6.6.6.6")}


def test_default_source_ports_change_per_datagram() -> None:
    sent = datagrams(run(), "bot1")
    assert len({u.sport for u in sent}) == len(sent)


def test_finding_reports_the_datagrams() -> None:
    findings = [dict(e.data) for e in run() if e.kind == TraceKind.FINDING]
    assert findings == [
        {
            "attack": "udp_flood",
            "severity": "info",
            "title": "UDP flood sent",
            "detail": "98 datagrams from 2 node(s) to 10.0.0.10:7",
        }
    ]


@pytest.mark.parametrize(
    ("params", "error"),
    [
        ({"rate": 8000}, "attacks.0.params.rate: Extra inputs are not permitted"),
        ({"rate_pps": 0}, "attacks.0.params.rate_pps: Input should be greater than 0"),
        ({"payload_size": 1473}, "attacks.0.params.payload_size: Input should be less than or equal to 1472"),
        ({"target": "not-an-ip"}, "attacks.0.params.target: Input is not a valid IPv4 address"),
    ],
)
def test_invalid_params(params: dict[str, Any], error: str) -> None:
    net = build_network(parse_scenario(scenario(**params)))
    with pytest.raises(ScenarioError) as info:
        AttackRunner(net, discover_attacks(use_entry_points=False).attacks)
    assert info.value.errors == [error]


def test_is_a_builtin() -> None:
    info = discover_attacks(use_entry_points=False).plugins["udp_flood"]
    assert (info.cls, info.source) == (UdpFlood, "builtin")
    assert UdpFlood.meta.category == "dos"


def test_same_seed_same_trace() -> None:
    assert [e.to_json() for e in run()] == [e.to_json() for e in run()]

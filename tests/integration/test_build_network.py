from ipaddress import IPv4Address
from pathlib import Path
from typing import Any

import pytest

from netsim.core import TraceEvent, TraceKind
from netsim.devices import Firewall, Host, Switch
from netsim.firewall import Direction, StatelessAcl
from netsim.packets import IcmpType
from netsim.topology import Network, ScenarioError, build_network, load_scenario, parse_scenario

MVP = Path(__file__).parents[2] / "scenarios" / "mvp_dos.yaml"
SERVER = IPv4Address("10.0.2.10")


def build_mvp() -> tuple[Network, list[TraceEvent]]:
    net = build_network(load_scenario(MVP))
    events: list[TraceEvent] = []
    net.sim.bus.subscribe(events.append)
    return net, events


def test_mvp_network_matches_the_scenario() -> None:
    net, _ = build_mvp()
    assert net.sim.seed == 42
    assert [type(n).__name__ for n in net.nodes.values()] == ["Host", "Host", "Switch", "Firewall", "Host"]
    assert net.host("server").cpu_pps == 2000  # from the scenario
    assert net.host("client").cpu_pps == 2000  # host default
    fw = net.nodes["fw1"]
    assert isinstance(fw, Firewall)
    assert fw.cpu_pps == 50_000
    assert isinstance(fw.engine, StatelessAcl)
    assert [r.id for r in fw.engine.rules("outside", Direction.IN) or ()] == [10, 900, 901]
    assert isinstance(net.nodes["sw1"], Switch)
    uplink = net.links[2]
    assert (uplink.a.node, uplink.b.node, uplink.bandwidth_bps, uplink.latency_ns) == (
        "sw1",
        "fw1",
        10**9,
        500_000,
    )
    with pytest.raises(TypeError, match="'sw1' is a Switch, not a host"):
        net.host("sw1")


def test_mvp_network_carries_traffic_through_the_firewall() -> None:
    net, events = build_mvp()
    client, attacker = net.host("client"), net.host("attacker")
    replies: list[tuple[str, bytes]] = []
    client.bind_udp(5000, lambda _src, _sport, data: replies.append(("client", data)))
    attacker.bind_udp(5000, lambda _src, _sport, data: replies.append(("attacker", data)))
    icmp: list[int] = []
    client.on_icmp = lambda _ip, msg: icmp.append(msg.type)
    with net.ctx.acting_as("legit:web"):
        client.send_udp(SERVER, 7, b"hello", sport=5000)
        client.ping(SERVER, ident=1, seq=1)
    with net.ctx.acting_as("attack:test"):
        attacker.send_udp(SERVER, 7, b"evil", sport=5000)
    net.sim.run()
    assert replies == [("client", b"hello")]  # udp_echo on the server, rule 900
    assert icmp == [IcmpType.ECHO_REPLY]  # rule 901
    drops = [(e.node, e.data["reason"], e.label) for e in events if e.kind == TraceKind.DROP]
    assert drops == [("fw1", "acl_deny", "attack:test")]  # rule 10
    rx = [e.label for e in events if e.kind == TraceKind.SERVICE_RX]
    assert rx == ["legit:web"]


def test_same_scenario_same_trace() -> None:
    def trace() -> list[str]:
        net, events = build_mvp()
        net.host("client").ping(SERVER, ident=1, seq=1)
        net.host("attacker").send_udp(SERVER, 7, b"x")
        net.sim.run()
        return [e.to_json() for e in events]

    assert trace() == trace()


def _two_routers(kind: str = "host") -> dict[str, Any]:
    return {
        "name": "two-routers",
        "seed": 1,
        "duration": "1s",
        "nodes": {
            "h1": {"type": kind, "ifaces": {"eth0": "10.0.1.10/24"}, "gateway": "10.0.1.1"},
            "r1": {
                "type": "router",
                "ifaces": {"lan": "10.0.1.1/24", "wan": "10.0.12.1/30"},
                "routes": [{"prefix": "10.0.2.0/24", "via": "10.0.12.2"}],
            },
            "r2": {
                "type": "router",
                "ifaces": {"wan": "10.0.12.2/30", "lan": "10.0.2.1/24"},
                "routes": [{"prefix": "0.0.0.0/0", "via": "10.0.12.1"}],
            },
            "h2": {"type": kind, "ifaces": {"eth0": "10.0.2.10/24"}, "gateway": "10.0.2.1"},
        },
        "links": [
            {"a": "h1.eth0", "b": "r1.lan", "bandwidth": "1Gbps", "latency": "1ms"},
            {"a": "r1.wan", "b": "r2.wan", "bandwidth": "10Mbps", "latency": "5ms"},
            {"a": "r2.lan", "b": "h2.eth0", "bandwidth": "1Gbps", "latency": "1ms"},
        ],
    }


@pytest.mark.parametrize("kind", ["host", "pc", "server"])
def test_static_routes_from_the_scenario(kind: str) -> None:
    net = build_network(parse_scenario(_two_routers(kind)))
    assert type(net.nodes["h2"]) is Host
    h1: Host = net.host("h1")
    got: list[tuple[IPv4Address, int]] = []
    h1.on_icmp = lambda ip, msg: got.append((ip.src, msg.type))
    h1.ping(IPv4Address("10.0.2.10"), ident=1, seq=1)
    net.sim.run()
    assert got == [(IPv4Address("10.0.2.10"), IcmpType.ECHO_REPLY)]


def test_device_level_errors_become_scenario_errors() -> None:
    data = _two_routers()
    data["nodes"]["r1"]["routes"].append({"prefix": "10.0.1.0/24", "via": "10.0.12.2"})  # = connected net
    with pytest.raises(ScenarioError) as info:
        build_network(parse_scenario(data), "two.yaml")
    assert info.value.errors == ["nodes.r1: duplicate route for 10.0.1.0/24"]
    assert info.value.source == "two.yaml"

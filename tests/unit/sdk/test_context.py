from ipaddress import IPv4Address
from typing import Any

import pytest

from netsim.core import TraceEvent, TraceKind, derive_rng
from netsim.packets import UDP, IpProto, IPv4, ParsedPacket, parse_frame
from netsim.sdk import AttackContext, GodView, RealisticView, Severity
from netsim.topology import Network, ScenarioError, build_network, parse_scenario

MS = 1_000_000
ATTACKER, SERVER = IPv4Address("10.0.0.1"), IPv4Address("10.0.0.2")


def scenario(**extra: Any) -> dict[str, Any]:
    return {
        "name": "lab",
        "seed": 3,
        "duration": "1s",
        "nodes": {
            "attacker": {"type": "host", "ifaces": {"eth0": "10.0.0.1/24"}},
            "server": {
                "type": "host",
                "ifaces": {"eth0": "10.0.0.2/24"},
                "services": [{"kind": "udp_echo", "port": 7}],
            },
            "sw": {"type": "switch", "ports": 2},
        },
        "links": [
            {"a": "attacker.eth0", "b": "sw.p1", "bandwidth": "100Mbps", "latency": "1ms"},
            {"a": "server.eth0", "b": "sw.p2", "bandwidth": "100Mbps", "latency": "1ms"},
        ],
        **extra,
    }


def lab(*, god: bool = False) -> tuple[Network, AttackContext, list[TraceEvent]]:
    net = build_network(parse_scenario(scenario()))
    events: list[TraceEvent] = []
    net.sim.bus.subscribe(events.append)
    view = (GodView if god else RealisticView)(net, ["attacker"])
    ctx = AttackContext("x", net, ["attacker"], view, derive_rng(net.sim.seed, "attack", "x"))
    return net, ctx, events


def of(events: list[TraceEvent], kind: TraceKind) -> list[TraceEvent]:
    return [e for e in events if e.kind == kind]


def test_spoofed_udp_raw_frames_and_prebuilt_ip() -> None:
    net, ctx, events = lab()
    assert ctx.send_udp("attacker", SERVER, 7, b"spoofed", src=IPv4Address("6.6.6.6"))
    assert ctx.send_raw("attacker", "eth0", b"\xff" * 6 + b"\x02" * 6 + b"\x88\xb5" + b"junk")
    udp = UDP(5000, 7, b"ttl").pack(ATTACKER, SERVER)
    assert ctx.send_ip("attacker", IPv4(ATTACKER, SERVER, IpProto.UDP, udp, ttl=5))
    net.sim.run()
    assert [e.data["peer"] for e in of(events, TraceKind.SERVICE_RX)] == ["6.6.6.6", "10.0.0.1"]
    drops = [(e.node, e.data["reason"]) for e in of(events, TraceKind.DROP)]
    assert ("server", "unsupported_ethertype") in drops
    ttls = [
        p.ip.ttl
        for e in of(events, TraceKind.FRAME_TX)
        if e.node == "attacker" and e.frame and (p := parse_frame(e.frame)).ip is not None
    ]
    assert 5 in ttls
    assert {e.label for e in of(events, TraceKind.FRAME_TX) if e.node == "attacker"} == {"attack:x"}


def test_timers_in_seconds_and_close() -> None:
    net, ctx, events = lab()
    times: list[float] = []
    ctx.every(0.1, lambda: times.append(ctx.now), until=0.35)
    ctx.after(0.05, lambda: ctx.send_udp("attacker", SERVER, 7, b"later"))
    ctx.after(0.9, lambda: times.append(-1.0))
    net.sim.run(until_ns=500 * MS)
    assert times == [0.1, 0.2, 0.3]
    assert of(events, TraceKind.FRAME_TX)[0].label == "attack:x"  # ARP for the timer's datagram
    ctx.close()
    net.sim.run()
    assert -1.0 not in times


def test_bind_udp_suppresses_port_unreachable_until_close() -> None:
    net, ctx, events = lab()
    ctx.bind_udp("attacker", 4000)
    ctx.send_udp("attacker", SERVER, 7, b"echo me", sport=4000)
    net.sim.run()
    icmp = [
        e
        for e in of(events, TraceKind.FRAME_TX)
        if e.node == "attacker" and e.frame and parse_frame(e.frame).l4
    ]
    assert all(isinstance(parse_frame(e.frame).l4, UDP) for e in icmp if e.frame)
    ctx.close()
    net.host("attacker").bind_udp(4000, lambda *_: None)  # the port is free again


def test_findings_and_logs_become_events() -> None:
    net, ctx, events = lab()
    ctx.finding(Severity.HIGH, "open port", "udp/7")
    ctx.log("probe", port=7, ok=True)
    with pytest.raises(ValueError, match=r"must not be named \['msg'\]"):
        ctx.log("x", msg="y")
    assert [(e.kind, e.node, e.label) for e in events] == [
        (TraceKind.FINDING, "attacker", "attack:x"),
        (TraceKind.ATTACK_LOG, "attacker", "attack:x"),
    ]
    finding = {"attack": "x", "severity": "high", "title": "open port", "detail": "udp/7"}
    assert [dict(e.data) for e in events] == [finding, {"attack": "x", "msg": "probe", "port": 7, "ok": True}]
    assert net.sim.now == 0


def test_only_controlled_nodes_are_usable_and_visible() -> None:
    net, ctx, _ = lab()
    with pytest.raises(ValueError, match="'server' is not controlled by attack 'x'"):
        ctx.send_udp("server", ATTACKER, 7, b"")
    with pytest.raises(PermissionError, match="'server' is not controlled"):
        ctx.view.node("server")
    info = ctx.view.node("attacker")
    assert [(i.name, i.ip.ip if i.ip else None) for i in info.interfaces] == [("eth0", ATTACKER)]
    assert info.gateway is None
    assert ctx.view.is_god is False
    assert ctx.view.arp_lookup("attacker", "eth0", SERVER) is None
    ctx.send_udp("attacker", SERVER, 7, b"x")
    net.sim.run()
    assert ctx.view.arp_lookup("attacker", "eth0", SERVER) == net.host("server").interfaces["eth0"].mac
    _, god, _ = lab(god=True)
    assert isinstance(god.view, GodView)
    assert sorted(god.view.scenario.nodes) == ["attacker", "server", "sw"]


def test_host_tap_sees_every_parsable_frame() -> None:
    net, ctx, _ = lab()
    seen: list[tuple[str, ParsedPacket]] = []

    def tap(iface: str, pkt: ParsedPacket) -> None:
        seen.append((iface, pkt))

    server = net.host("server")
    server.add_tap(tap)
    ctx.send_udp("attacker", SERVER, 9, b"closed port")
    net.sim.run()
    kinds = ["arp" if p.arp else type(p.l4).__name__ for _, p in seen]
    assert kinds == ["arp", "UDP"]  # the ARP request, then the datagram
    server.remove_tap(tap)
    server.remove_tap(tap)  # removing twice is harmless
    ctx.send_udp("attacker", SERVER, 9, b"again")
    net.sim.run()
    assert len(seen) == 2


def test_attack_schema_fields() -> None:
    flood = {"plugin": "flood", "controls": ["attacker"], "start": "0s", "duration": "1s"}
    parsed = parse_scenario(scenario(attacks=[flood, flood | {"id": "second", "view": "god"}]))
    assert [(a.attack_id, a.view) for a in parsed.attacks] == [("flood", "realistic"), ("second", "god")]
    with pytest.raises(ScenarioError, match="id 'flood' is used 2 times"):
        parse_scenario(scenario(attacks=[flood, flood]))
    with pytest.raises(ScenarioError, match=r"attacks\.0\.view"):
        parse_scenario(scenario(attacks=[flood | {"view": "omniscient"}]))

"""Acceptance of #19: the flood lowers availability in the §5 scenario; rule 10 restores it.

Times are shortened (attack 1 s instead of 10 s) to keep the test fast; the full 20 s run with
trace hash is part of the MVP acceptance (#22).
"""

from pathlib import Path
from typing import Any

import pytest
import yaml

from netsim.core import NS_PER_SECOND, TraceEvent, TraceKind
from netsim.devices import Firewall
from netsim.firewall import StatelessAcl
from netsim.sdk import AttackRunner, discover_attacks
from netsim.topology import build_network, parse_scenario
from netsim.traffic import FlowStats, attach_traffic

MVP = Path(__file__).parents[2] / "scenarios" / "mvp_dos.yaml"
S = NS_PER_SECOND


def run_mvp(*, rule_10: bool) -> tuple[FlowStats, list[TraceEvent], Firewall, int]:
    data: dict[str, Any] = yaml.safe_load(MVP.read_text())
    data["duration"] = "4s"
    data["attacks"][0].update(start="1s", duration="1s")
    if not rule_10:
        data["nodes"]["fw1"]["acl"]["outside.in"].pop(0)
    net = build_network(parse_scenario(data))
    stats = FlowStats()
    events: list[TraceEvent] = []
    net.sim.bus.subscribe(stats.observe)
    net.sim.bus.subscribe(events.append)
    attach_traffic(net)
    AttackRunner(net, discover_attacks(use_entry_points=False).attacks).schedule()
    net.sim.run(until_ns=4 * S)
    fw = net.nodes["fw1"]
    assert isinstance(fw, Firewall)
    return stats, events, fw, net.sim.now


def availability(stats: FlowStats, now: int, start_s: float, end_s: float) -> float:
    value = stats.summary(
        "web", now_ns=now, start_ns=round(start_s * S), end_ns=round(end_s * S)
    ).availability
    assert value is not None
    return value


def test_flood_lowers_availability_without_rule_10() -> None:
    stats, events, _, now = run_mvp(rule_10=False)
    assert availability(stats, now, 0, 1) == 1.0
    during = availability(stats, now, 1, 2)
    assert during < 0.5  # the server handles 2000 pps, the flood alone brings 8000
    assert availability(stats, now, 2.5, 3) == 1.0  # recovered once the queue has drained
    drops = [e for e in events if e.kind == TraceKind.DROP and e.data["reason"] == "cpu_queue_full"]
    assert {e.node for e in drops} == {"server"}
    assert {e.label for e in drops} == {"attack:udp_flood", "legit:web"}


@pytest.mark.parametrize(("start", "end"), [(0, 1), (1, 2), (2, 3)])
def test_rule_10_keeps_full_availability(start: int, end: int) -> None:
    stats, _, _, now = run_mvp(rule_10=True)
    assert availability(stats, now, start, end) == 1.0


def test_rule_10_counts_every_attack_packet() -> None:
    _, events, fw, _ = run_mvp(rule_10=True)
    attack_ip = [
        e
        for e in events
        if e.kind == TraceKind.FRAME_TX and e.node == "attacker" and e.frame and e.frame[12:14] == b"\x08\x00"
    ]
    assert len(attack_ip) > 7000  # 8000 pps for 1 s (the first ones wait for ARP)
    assert isinstance(fw.engine, StatelessAcl)
    assert fw.engine.hits[("outside.in", "10")] == len(attack_ip)
    assert not any(e.kind == TraceKind.DROP and e.data["reason"] == "cpu_queue_full" for e in events)

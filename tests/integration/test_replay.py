"""Replay (#61): golden ARP and MAC tables per step for a ping in one subnet and across a router."""

import itertools
from typing import Any

from helpers.scenarios import across_router, same_subnet
from netsim.core import TraceEvent, TraceKind
from netsim.replay import Replay, Tables
from netsim.run import run_scenario
from netsim.topology import build_network, parse_scenario


def record(data: dict[str, Any], dst: str) -> tuple[Replay, dict[str, str]]:
    """Ping h1 -> ``dst`` at 0 s; the replay and a map from MAC to ``node.iface``."""
    data["actions"] = [{"id": "ping1", "type": "ping", "from": "h1", "to": dst, "at": "0s"}]
    scenario = parse_scenario(data)
    events: list[TraceEvent] = []
    run_scenario(scenario, {}, trace=events.append)
    net = build_network(scenario)  # MACs are derived from the seed: the same as in the run
    names = {str(i.mac): f"{n}.{i.name}" for n, node in net.nodes.items() for i in node.interfaces.values()}
    return Replay(events), names


def show(tables: Tables, names: dict[str, str]) -> dict[str, list[str]]:
    rows = {
        node: [f"{e.iface} {e.ip} {names[str(e.mac)]} {e.expires_ns}" for e in entries]
        for node, entries in tables.arp.items()
    }
    rows |= {node: [f"{names[str(e.mac)]} {e.port}" for e in entries] for node, entries in tables.mac.items()}
    return rows


def steps(replay: Replay, names: dict[str, str]) -> list[tuple[int, dict[str, list[str]]]]:
    """The tables after each table event: ``(index k, tables at k)``."""
    kinds = (TraceKind.ARP_UPDATE, TraceKind.MAC_UPDATE)
    return [
        (i + 1, show(replay.tables_at(i + 1), names)) for i, e in enumerate(replay.events) if e.kind in kinds
    ]


def test_golden_tables_for_a_ping_in_one_subnet() -> None:
    replay, names = record(same_subnet(), "10.0.0.2")
    sw1_h1 = ["h1.eth0 p1"]
    h2 = ["eth0 10.0.0.1 h1.eth0 60002506720"]
    assert steps(replay, names) == [
        (4, {"sw1": sw1_h1}),  # who-has 10.0.0.2 from h1, flooded
        (7, {"h2": h2, "sw1": sw1_h1}),  # h2 learns from the request for it
        (10, {"h2": h2, "sw1": [*sw1_h1, "h2.eth0 p2"]}),  # the reply
        (13, {"h1": ["eth0 10.0.0.2 h2.eth0 60005013440"], "h2": h2, "sw1": [*sw1_h1, "h2.eth0 p2"]}),
    ]
    # Index k is "after k events": the table event at index 12 shows from k = 13 on.
    assert "h1" not in replay.tables_at(12).arp
    assert replay.tables_at(len(replay)) == replay.tables_at(13)


def test_golden_tables_for_a_ping_across_a_router() -> None:
    replay, names = record(across_router(), "10.0.2.10")
    rows = steps(replay, names)
    added = [
        (k, node, row)
        for (_, before), (k, after) in zip([(0, {}), *rows], rows, strict=False)
        for node, table in after.items()
        for row in table
        if row not in before.get(node, [])
    ]
    assert added == [
        (4, "sw1", "h1.eth0 p1"),
        (7, "r1", "eth0 10.0.1.10 h1.eth0 60002026720"),
        (10, "sw1", "r1.eth0 p2"),
        (13, "h1", "eth0 10.0.1.1 r1.eth0 60004533440"),
        # The echo request reaches r1, which resolves h2 on its other side.
        (20, "sw2", "r1.eth1 p1"),
        (23, "h2", "eth0 10.0.2.1 r1.eth1 60009072000"),
        (26, "sw2", "h2.eth0 p2"),
        (29, "r1", "eth1 10.0.2.10 h2.eth0 60011098720"),
    ]
    assert all(len(after) >= len(before) for (_, before), (_, after) in itertools.pairwise(rows))
    assert show(replay.tables_at(len(replay)), names) == rows[-1][1]

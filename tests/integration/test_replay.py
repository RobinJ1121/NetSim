"""Replay (#61): golden ARP and MAC tables per step and packet paths for a ping in one subnet and
across a router."""

import itertools
from typing import Any

import pytest

from helpers.scenarios import across_router, same_subnet
from netsim.analysis import describe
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


def hops(replay: Replay, k: int | None = None) -> list[str]:
    """The ping's hops as ``src > dst what [state]``; all of them, or those started before ``k``."""
    end = len(replay) if k is None else k
    rows = []
    for hop in replay.hops_at("ping1", end):
        what = describe(replay.events[hop.start_index]).split(" ", 1)[1] if hop.frame else ""
        dst = "" if hop.dst is None else f" > {hop.dst.node}.{hop.dst.iface}"
        state = hop.state_at(end) + ("" if hop.drop_reason is None else f" {hop.drop_reason}")
        rows.append(f"{hop.src.node}.{hop.src.iface}{dst} {what} [{state}]".replace("  ", " "))
    return rows


def test_golden_path_of_a_ping_in_one_subnet() -> None:
    replay, names = record(same_subnet(), "10.0.0.2")
    [h2_mac] = [mac for mac, name in names.items() if name == "h2.eth0"]
    assert hops(replay) == [
        "h1.eth0 > sw1.p1 ARP who-has 10.0.0.2 tell 10.0.0.1 [received]",
        "sw1.p2 > h2.eth0 ARP who-has 10.0.0.2 tell 10.0.0.1 [received]",
        f"h2.eth0 > sw1.p2 ARP 10.0.0.2 is-at {h2_mac} [received]",
        f"sw1.p1 > h1.eth0 ARP 10.0.0.2 is-at {h2_mac} [received]",
        "h1.eth0 > sw1.p1 10.0.0.1 > 10.0.0.2 ICMP echo-request [received]",
        "sw1.p2 > h2.eth0 10.0.0.1 > 10.0.0.2 ICMP echo-request [received]",
        "h2.eth0 > sw1.p2 10.0.0.2 > 10.0.0.1 ICMP echo-reply [received]",
        "sw1.p1 > h1.eth0 10.0.0.2 > 10.0.0.1 ICMP echo-reply [received]",
    ]
    # Index 0 is the action event; the first frame starts at 1 and arrives at 2.
    assert hops(replay, 1) == []
    assert hops(replay, 2) == ["h1.eth0 > sw1.p1 ARP who-has 10.0.0.2 tell 10.0.0.1 [in_flight]"]
    assert len(hops(replay, 3)) == 1
    assert hops(replay, 3)[0].endswith("[received]")


def test_golden_path_of_a_ping_across_a_router() -> None:
    replay, _ = record(across_router(), "10.0.2.10")
    route = [
        (h.src.node, h.dst.node if h.dst else None, h.state_at(len(replay))) for h in replay.path("ping1")
    ]
    nodes = [f"{src}>{dst}" for src, dst, _ in route]
    assert nodes == [
        *["h1>sw1", "sw1>r1", "r1>sw1", "sw1>h1"],  # ARP for the gateway
        *["h1>sw1", "sw1>r1"],  # echo request to r1, which resolves h2 on its other side
        *["r1>sw2", "sw2>h2", "h2>sw2", "sw2>r1"],
        *["r1>sw2", "sw2>h2"],  # the waiting echo request
        *["h2>sw2", "sw2>r1", "r1>sw1", "sw1>h1"],  # the reply
    ]
    assert {state for _, _, state in route} == {"received"}


def test_flood_on_a_hub_and_drops_in_the_receiver() -> None:
    data = same_subnet()
    data["nodes"]["sw1"] = {"type": "hub", "ports": 4}
    data["nodes"]["h3"] = {"type": "pc", "ifaces": {"eth0": "10.0.0.3/24"}}
    data["links"].append({"a": "h3.eth0", "b": "sw1.p3", "bandwidth": "100Mbps", "latency": "1ms"})
    replay, _ = record(data, "10.0.0.2")
    echo = [h for h in replay.path("ping1") if "echo-request" in describe(replay.events[h.start_index])]
    # One hop per hub port; h3 receives the request and drops it (not its MAC).
    assert [(h.src.node, h.dst.node if h.dst else None, h.drop_reason) for h in echo] == [
        ("h1", "sw1", None),
        ("sw1", "h2", None),
        ("sw1", "h3", "not_for_me"),
    ]
    dropped = echo[2]
    assert dropped.rx_index is not None
    assert dropped.drop_index is not None
    assert dropped.state_at(dropped.rx_index + 1) == "received"
    assert dropped.state_at(dropped.drop_index + 1) == "dropped"


def test_ping_without_a_route_is_one_hop_dropped_at_the_sender() -> None:
    data = across_router()
    del data["nodes"]["h1"]["gateway"]
    replay, _ = record(data, "10.0.2.10")
    [hop] = replay.path("ping1")
    assert (hop.src.node, hop.frame, hop.dst, hop.drop_reason) == ("h1", None, None, "no_route")
    assert hop.state_at(len(replay)) == "dropped"
    with pytest.raises(KeyError):
        replay.path("nope")
    with pytest.raises(IndexError):
        replay.hops_at("ping1", len(replay) + 1)

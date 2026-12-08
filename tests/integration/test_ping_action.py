"""User action ping (#60): the path from the cause chain in the §5 topology, and `netsim trace`."""

from pathlib import Path
from typing import Any

import yaml
from typer.testing import CliRunner

from netsim.analysis import PathTracer, describe, packet_path
from netsim.cli import app
from netsim.core import TraceEvent, TraceKind
from netsim.packets import parse_frame
from netsim.run import RunResult, run_scenario
from netsim.sdk import discover_attacks
from netsim.topology import parse_scenario

MVP = Path(__file__).parents[2] / "scenarios" / "mvp_dos.yaml"
PING = {"type": "ping", "to": "10.0.2.10"}


def scenario_data(*, quiet: bool = True) -> dict[str, Any]:
    """The §5 topology with a client ping at 0 s and an attacker ping at 100 ms.

    ``quiet`` drops the web flow and the flood, so ARP caches start empty.
    """
    data: dict[str, Any] = yaml.safe_load(MVP.read_text())
    if quiet:
        data["traffic"], data["attacks"], data["duration"] = [], [], "1s"
    data["actions"] = [
        {**PING, "id": "ping1", "at": "0s", "from": "client"},
        {**PING, "id": "probe", "at": "100ms", "from": "attacker"},
    ]
    return data


def run(data: dict[str, Any]) -> tuple[RunResult, list[TraceEvent]]:
    events: list[TraceEvent] = []
    return run_scenario(parse_scenario(data), {}, trace=events.append), events


def steps(path: list[TraceEvent]) -> list[tuple[str, str, str]]:
    return [(e.node, str(e.kind), describe(e)) for e in path]


def test_client_ping_shows_the_full_path_including_arp() -> None:
    _, events = run(scenario_data())
    path = packet_path(events, "ping1")
    assert {e.label for e in path} == {"action:ping1"}
    action = path[0]
    assert (action.kind, action.node, action.cause) == (TraceKind.ACTION, "client", None)
    assert all(e.cause is not None for e in path[1:])
    tx = [(node, detail.split(" ", 1)[1]) for node, kind, detail in steps(path) if kind == "frame_tx"]
    assert tx == [
        ("client", "ARP who-has 10.0.1.1 tell 10.0.1.20"),
        ("sw1", "ARP who-has 10.0.1.1 tell 10.0.1.20"),  # flooded to p1 and p3
        ("sw1", "ARP who-has 10.0.1.1 tell 10.0.1.20"),
        ("fw1", f"ARP 10.0.1.1 is-at {mac(events, 'fw1', 'outside')}"),
        ("sw1", f"ARP 10.0.1.1 is-at {mac(events, 'fw1', 'outside')}"),
        ("client", "10.0.1.20 > 10.0.2.10 ICMP echo-request"),
        ("sw1", "10.0.1.20 > 10.0.2.10 ICMP echo-request"),
        ("fw1", "ARP who-has 10.0.2.10 tell 10.0.2.1"),
        ("server", f"ARP 10.0.2.10 is-at {mac(events, 'server', 'eth0')}"),
        ("fw1", "10.0.1.20 > 10.0.2.10 ICMP echo-request"),
        ("server", "10.0.2.10 > 10.0.1.20 ICMP echo-reply"),
        ("fw1", "10.0.2.10 > 10.0.1.20 ICMP echo-reply"),
        ("sw1", "10.0.2.10 > 10.0.1.20 ICMP echo-reply"),
    ]
    hits = [d for n, k, d in steps(path) if k == "acl_hit"]
    assert hits == ["action=permit binding=outside.in rule_id=901"]
    assert steps(path)[-1][:2] == ("client", "frame_rx")
    tables = [(n, k) for n, k, _ in steps(path) if k.endswith("_update")]
    assert tables == [
        ("sw1", "mac_update"),
        ("fw1", "arp_update"),
        ("sw1", "mac_update"),
        ("client", "arp_update"),
        ("server", "arp_update"),
        ("fw1", "arp_update"),
    ]


def test_attacker_ping_ends_at_rule_10() -> None:
    result, events = run(scenario_data())
    path = packet_path(events, "probe")
    assert {e.label for e in path} == {"action:probe"}
    assert steps(path)[-2:] == [
        ("fw1", "acl_hit", "action=deny binding=outside.in rule_id=10"),
        ("fw1", "drop", "direction=in iface=outside reason=acl_deny"),
    ]
    # A user action is neither legit traffic nor an attack: no false positive in the report.
    assert result.report.firewall.false_positives == 0
    assert [(d.node, d.reason, d.label_class) for d in result.report.drops] == [("fw1", "acl_deny", "infra")]


def test_path_ignores_concurrent_traffic_and_is_deterministic() -> None:
    data = scenario_data(quiet=False)
    data["duration"] = "6s"
    data["actions"] = [{**PING, "id": "probe", "at": "5100ms", "from": "attacker"}]
    attacks = discover_attacks((), use_entry_points=False).attacks
    tracer = PathTracer("probe")
    first = run_scenario(parse_scenario(data), attacks, trace=tracer)
    assert {e.label for e in tracer.events} == {"action:probe"}
    # The caches are warm now: no ARP, straight to rule 10.
    assert [str(e.kind) for e in tracer.events] == [
        "action",
        "frame_tx",
        "frame_rx",
        "frame_tx",
        "frame_rx",
        "acl_hit",
        "drop",
    ]
    assert run_scenario(parse_scenario(data), attacks).trace_hash == first.trace_hash


def test_ping_without_a_route_ends_at_the_sender() -> None:
    data = scenario_data()
    data["nodes"]["client"].pop("gateway")
    path = packet_path(run(data)[1], "ping1")
    assert steps(path) == [
        ("client", "action", "dst=10.0.2.10 id=ping1 type=ping"),
        ("client", "drop", "dst=10.0.2.10 reason=no_route"),
    ]


def test_cli_trace(tmp_path: Path) -> None:
    scenario = tmp_path / "ping.yaml"
    scenario.write_text(yaml.safe_dump(scenario_data()))
    result = CliRunner().invoke(app, ["trace", str(scenario), "probe", "--plugins", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert "rule_id=10" in result.output
    assert "acl_deny" in result.output
    unknown = CliRunner().invoke(app, ["trace", str(scenario), "nope", "--plugins", str(tmp_path)])
    assert unknown.exit_code == 1
    assert "known: ping1, probe" in unknown.output


def mac(events: list[TraceEvent], node: str, iface: str) -> str:
    """MAC of ``node.iface``, from the first frame it sent."""
    for e in events:
        if e.kind == TraceKind.FRAME_TX and e.node == node and e.data["iface"] == iface and e.frame:
            return str(parse_frame(e.frame).eth.src)
    raise AssertionError(f"{node}.{iface} sent nothing")

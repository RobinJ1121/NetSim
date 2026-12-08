"""Scenarios without `duration` (#73, ADR 0004): run until idle, capped at 60 s or 1M callbacks."""

from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from netsim import cli
from netsim.analysis import packet_path, render_markdown
from netsim.cli import app
from netsim.core import TraceEvent, TraceKind
from netsim.run import RunResult, run_scenario
from netsim.topology import MAX_RUN_NS, parse_scenario

MVP = Path(__file__).parents[2] / "scenarios" / "mvp_dos.yaml"
runner = CliRunner()


def quiet_mvp() -> dict[str, Any]:
    """The §5 topology without `duration`, flow and attack."""
    data: dict[str, Any] = yaml.safe_load(MVP.read_text())
    del data["duration"]
    data["traffic"], data["attacks"] = [], []
    return data


def run(data: dict[str, Any]) -> tuple[RunResult, list[TraceEvent]]:
    events: list[TraceEvent] = []
    return run_scenario(parse_scenario(data), {}, trace=events.append), events


def test_ping_without_duration_ends_when_the_queue_is_empty() -> None:
    data = quiet_mvp()
    data["actions"] = [{"id": "ping1", "type": "ping", "at": "0s", "from": "client", "to": "10.0.2.10"}]
    result, events = run(data)
    assert result.cap is None
    assert packet_path(events, "ping1")[-1].node == "client"  # the reply arrived
    # the clock stays at the last callback (here the end of the client's CPU service), not at 60s
    assert events[-1].time_ns <= result.report.now_ns < 20 * 10**6
    assert result.report.duration_ns is None
    assert "duration none (until idle)" in render_markdown(result.report)
    assert run(data)[0].trace_hash == result.trace_hash


def test_flow_without_stop_runs_until_the_time_cap(tmp_path: Path) -> None:
    data = quiet_mvp()
    data["traffic"] = [{"id": "web", "from": "client", "to": "10.0.2.10", "dport": 7, "rate_pps": 1}]
    result, events = run(data)
    assert (result.cap, result.report.now_ns) == ("time", MAX_RUN_NS)
    assert sum(e.kind == TraceKind.FLOW_TX for e in events) == 61  # 0s ... 60s inclusive
    data["traffic"][0]["start"] = "500ms"  # last request at 59.5s: the flow itself is still pending
    offset, _ = run(data)
    assert (offset.cap, offset.report.now_ns) == ("time", MAX_RUN_NS)
    data["traffic"][0]["start"] = "0s"
    path = tmp_path / "flow.yaml"
    path.write_text(yaml.safe_dump(data))
    validated = runner.invoke(app, ["validate", str(path)])
    assert "duration until idle (cap 60s / 1,000,000 events)" in validated.output
    ran = runner.invoke(app, ["run", str(path), "--out", str(tmp_path / "runs")])
    assert ran.exit_code == 0, ran.output
    assert "no duration set: stopped at the cap of 60s sim time" in ran.output
    data["actions"] = [{"id": "p1", "type": "ping", "at": "0s", "from": "client", "to": "10.0.2.10"}]
    path.write_text(yaml.safe_dump(data))
    traced = runner.invoke(app, ["trace", str(path), "p1", "--plugins", str(tmp_path)])
    assert traced.exit_code == 0, traced.output
    assert "no duration set: stopped at the cap of 60s sim time" in traced.output


def test_flow_with_count_ends_without_a_cap() -> None:
    data = quiet_mvp()
    flow = {"id": "web", "from": "client", "to": "10.0.2.10", "dport": 7, "rate_pps": 10, "count": 3}
    data["traffic"] = [flow]
    result, events = run(data)
    assert result.cap is None
    assert sum(e.kind == TraceKind.FLOW_RX for e in events) == 3
    assert result.report.now_ns < 10**9


@pytest.mark.slow
def test_hub_loop_without_duration_ends_at_the_event_cap(capsys: pytest.CaptureFixture[str]) -> None:
    link = {"bandwidth": "100Mbps", "latency": "1ms"}
    data = {
        "name": "hub-loop",
        "seed": 1,
        "nodes": {
            "h1": {"type": "pc", "ifaces": {"eth0": "10.0.0.1/24"}},
            "hub1": {"type": "hub"},
            "hub2": {"type": "hub"},
        },
        "links": [
            {"a": "h1.eth0", "b": "hub1.p1", **link},
            {"a": "hub1.p2", "b": "hub2.p1", **link},
            {"a": "hub1.p3", "b": "hub2.p2", **link},
        ],
        "actions": [{"id": "p", "type": "ping", "at": "0s", "from": "h1", "to": "10.0.0.9"}],
    }
    result = run_scenario(parse_scenario(data), {})
    assert result.cap == "events"
    assert 0 < result.report.now_ns < MAX_RUN_NS
    cli._cap_hint(result)
    assert "stopped at the cap of 1,000,000 simulator events" in capsys.readouterr().out

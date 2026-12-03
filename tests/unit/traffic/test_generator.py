import copy
from pathlib import Path
from typing import Any

import pytest
import yaml

from netsim.core import NS_PER_SECOND, TraceEvent, TraceKind
from netsim.topology import Network, ScenarioError, build_network, parse_scenario
from netsim.traffic import FlowStats, attach_traffic

MVP = Path(__file__).parents[3] / "scenarios" / "mvp_dos.yaml"
MS = 1_000_000


def run(
    changes: dict[str, Any] | None = None, *, until_s: int = 2, **flow: Any
) -> tuple[Network, list[TraceEvent], FlowStats]:
    """The §5 network without attacks; ``flow`` overrides fields of the `web` flow."""
    data = yaml.safe_load(MVP.read_text())
    data["attacks"] = []
    data["traffic"][0].update(flow)
    for path, value in (changes or {}).items():
        target = data
        *parents, last = path.split("/")
        for key in parents:
            target = target[key]
        target[last] = copy.deepcopy(value)
    net = build_network(parse_scenario(data))
    events: list[TraceEvent] = []
    stats = FlowStats()
    net.sim.bus.subscribe(events.append)
    net.sim.bus.subscribe(stats.observe)
    attach_traffic(net)
    net.sim.run(until_ns=until_s * NS_PER_SECOND)
    return net, events, stats


def flow_events(events: list[TraceEvent], kind: TraceKind) -> list[TraceEvent]:
    return [e for e in events if e.kind == kind]


def test_full_availability_without_attack() -> None:
    net, events, stats = run()
    summary = stats.summary("web", now_ns=net.sim.now)
    assert summary.sent == 101  # 50 pps: t = 0, 20 ms, ..., 2000 ms
    assert summary.availability == 1.0
    assert summary.lost == summary.late == 0
    assert summary.rtt_p50_ns is not None
    assert summary.rtt_p50_ns < 10 * MS
    labels = {e.label for e in events if e.kind in (TraceKind.FRAME_TX, TraceKind.FLOW_TX, TraceKind.FLOW_RX)}
    assert labels == {"legit:web"}  # requests, replies and ARP they trigger


def test_rate_start_stop_and_count() -> None:
    _, events, _ = run(start="500ms", stop="600ms", rate_pps=100)
    times = [e.time_ns // MS for e in flow_events(events, TraceKind.FLOW_TX)]
    assert times == [500, 510, 520, 530, 540, 550, 560, 570, 580, 590, 600]
    _, events, _ = run(start="1s", count=1)
    sent = flow_events(events, TraceKind.FLOW_TX)
    assert [(e.time_ns, e.data["seq"]) for e in sent] == [(NS_PER_SECOND, 0)]
    assert len(flow_events(events, TraceKind.FLOW_RX)) == 1


def test_payload_carries_the_sequence_number() -> None:
    _, events, _ = run(count=3, payload_size=64)
    sizes = [e.data["size"] for e in events if e.kind == TraceKind.SERVICE_RX]
    assert sizes == [64, 64, 64]
    assert [e.data["seq"] for e in flow_events(events, TraceKind.FLOW_RX)] == [0, 1, 2]


@pytest.mark.parametrize(
    "changes",
    [
        {"nodes/fw1/acl/outside.in": [{"id": 1, "action": "deny", "src": "10.0.1.20/32"}]},  # blocked
        {"nodes/server/services": []},  # nobody listens: port unreachable
    ],
)
def test_unanswered_flows_have_zero_availability(changes: dict[str, Any]) -> None:
    net, _, stats = run(changes)
    summary = stats.summary("web", now_ns=net.sim.now)
    assert summary.availability == 0.0
    assert summary.lost == summary.sent - summary.pending > 0


def test_short_timeout_makes_replies_late() -> None:
    net, _, stats = run(timeout="1ms", count=5)
    summary = stats.summary("web", now_ns=net.sim.now)
    assert (summary.sent, summary.answered, summary.late, summary.availability) == (5, 0, 5, 0.0)


def test_same_scenario_same_trace() -> None:
    def trace() -> list[str]:
        _, events, _ = run(until_s=1)
        return [e.to_json() for e in events]

    assert trace() == trace()


@pytest.mark.parametrize(
    ("flow", "message"),
    [
        ({"start": "2s", "stop": "1s"}, "stop is before start"),
        ({"start": "20s"}, "start is not before the end of the scenario"),
        ({"payload_size": 3}, "greater than or equal to 4"),
        ({"count": 0}, "greater than 0"),
        ({"timeout": "0s"}, "greater than zero"),
    ],
)
def test_invalid_flow_fields(flow: dict[str, Any], message: str) -> None:
    data = yaml.safe_load(MVP.read_text())
    data["traffic"][0].update(flow)
    with pytest.raises(ScenarioError, match=message):
        parse_scenario(data)

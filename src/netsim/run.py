"""One scenario run end to end: network, legit traffic, attacks, metrics and trace hash."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from netsim.analysis import Metrics, Report
from netsim.core import TraceHasher
from netsim.core.bus import Subscriber
from netsim.firewall import EngineFactory
from netsim.sdk import AttackRunner
from netsim.sdk.runner import AttackClass
from netsim.topology import MAX_RUN_EVENTS, Scenario, build_network
from netsim.traffic import attach_actions, attach_traffic


@dataclass(frozen=True, slots=True)
class RunResult:
    report: Report
    trace_hash: str  # SHA-256 of all trace events, see TraceHasher
    events: int  # trace events
    cap: Literal["time", "events"] | None = None
    """Set if a run without ``duration`` hit a cap (:data:`~netsim.topology.MAX_RUN_NS` or
    :data:`~netsim.topology.MAX_RUN_EVENTS`) while events were still pending."""


def run_scenario(
    scenario: Scenario,
    attacks: Mapping[str, AttackClass],
    *,
    engines: Mapping[str, EngineFactory] | None = None,
    source: str = "<scenario>",
    trace: Subscriber | None = None,
) -> RunResult:
    """Build the network, schedule traffic, user actions and attacks and simulate the scenario.

    ``attacks`` and ``engines`` come from plugin discovery; ``trace`` (e.g. a
    :class:`~netsim.core.JsonlTraceWriter`) additionally receives every event. Problems in the
    scenario that only the devices or plugins detect raise :class:`~netsim.topology.ScenarioError`
    before the simulation starts.

    With ``duration`` the run covers exactly that span. Without, it lasts until no events are
    pending, capped at ``Scenario.end_ns`` and :data:`~netsim.topology.MAX_RUN_EVENTS` simulator
    callbacks; :attr:`RunResult.cap` tells whether a cap ended it (ADR 0004).
    """
    net = build_network(scenario, source, engines=engines)
    metrics = Metrics(scenario)
    hasher = TraceHasher()
    for subscriber in (metrics.observe, hasher, trace):
        if subscriber is not None:
            net.sim.bus.subscribe(subscriber)
    attach_traffic(net)
    attach_actions(net)
    AttackRunner(net, attacks, source).schedule()
    cap = None
    if scenario.duration is not None:
        net.sim.run(until_ns=scenario.duration)
    else:
        cap = net.sim.run_until_idle(until_ns=scenario.end_ns, max_events=MAX_RUN_EVENTS)
    return RunResult(metrics.report(now_ns=net.sim.now), hasher.hexdigest(), hasher.count, cap)

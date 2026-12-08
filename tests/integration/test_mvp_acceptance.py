"""Phase 1 acceptance (#22): the full §5 scenario, with and without rule 10, and determinism.

Shortened variants of these runs (fast, not `slow`) live in test_udp_flood_mvp.py and
test_analysis_mvp.py.
"""

from pathlib import Path

import pytest
import yaml

from helpers.mvp import MVP, full_mvp_run
from netsim.analysis import FlowWindow, Report, render_markdown
from netsim.core import TraceEvent, TraceHasher, TraceKind
from netsim.run import run_scenario
from netsim.sdk import discover_attacks
from netsim.topology import parse_scenario

pytestmark = pytest.mark.slow

# Pinned on Python 3.12 and 3.13: both must simulate bit for bit the same. A change here means
# the simulation or the trace format changed. If that is intended, take the new hash from
# `uv run netsim run scenarios/mvp_dos.yaml` and update EXAMPLE_REPORT the same way.
GOLDEN_TRACE_HASH = "0a577f7a7276d85f846a0d0e80052045e18e83bfb42698a1ead05a9a1a0a2dc6"
# Trace format 2 (#59) only added arp_update / mac_update events: without them the trace is
# exactly the format-1 trace. test_format_2_only_adds_table_events keeps that justification.
FORMAT_1_TRACE_HASH = "c3ef06959f8edb12f8bd07d2edd9e5ae0d43953e14fd7b09aec99a9855b11b70"
EXAMPLE_REPORT = Path(__file__).parents[2] / "docs" / "examples" / "mvp_dos_report.md"


def with_rule_10() -> Report:
    return full_mvp_run().result.report


def without_rule_10() -> Report:
    return full_mvp_run(rule_10=False).result.report


def windows(report: Report) -> dict[str, FlowWindow]:
    (web,) = report.flows
    return {w.window: w for w in web.windows}


def answered_permille(w: FlowWindow) -> int:
    return w.answered * 1000 // (w.sent - w.pending)


def test_rule_10_keeps_web_fully_available() -> None:
    for w in windows(with_rule_10()).values():
        assert w.sent > 0
        assert w.answered == w.sent - w.pending
        assert w.late == w.lost == 0


def test_rule_10_blocks_the_whole_flood_and_nothing_else() -> None:
    report = with_rule_10()
    (attack,) = report.attacks
    assert (attack.start_ns, attack.end_ns) == (5 * 10**9, 15 * 10**9)
    assert attack.sent > 70_000
    assert attack.delivered == 0
    fw = report.firewall
    rule_10 = next(r for r in fw.rules if r.rule_id == "10")
    left_attacker = attack.sent - sum(d.count for d in attack.drops if d.node == "attacker")
    assert rule_10.hits.attack == left_attacker == fw.attack_denied == fw.attack_decisions
    assert (rule_10.hits.legit, fw.false_positives, fw.false_negatives) == (0, 0, 0)
    assert [r.rule_id for r in fw.unused_rules] == ["901"]


def test_without_rule_10_the_flood_takes_web_down_until_it_ends() -> None:
    report = without_rule_10()
    w = windows(report)
    assert answered_permille(w["before"]) == 1000
    assert answered_permille(w["during"]) < 100
    assert answered_permille(w["after"]) >= 950
    (attack,) = report.attacks
    assert 0 < attack.delivered < attack.sent
    assert report.firewall.false_negatives > 0
    cpu_drops = {(d.node, d.label_class) for d in report.drops if d.reason == "cpu_queue_full"}
    assert cpu_drops == {("server", "attack"), ("server", "legit")}


def test_same_seed_gives_the_same_trace_hash_and_report() -> None:
    first, second = full_mvp_run().result, full_mvp_run(repeat=1).result
    assert second is not first
    assert second.trace_hash == first.trace_hash
    assert second.events == first.events
    assert second.report.to_json() == first.report.to_json()
    assert full_mvp_run(rule_10=False).result.trace_hash != first.trace_hash


def test_trace_hash_matches_the_pinned_value() -> None:
    assert full_mvp_run().result.trace_hash == GOLDEN_TRACE_HASH, (
        "the simulation changed; if intended, update GOLDEN_TRACE_HASH and EXAMPLE_REPORT"
    )


def test_example_report_in_the_docs_is_current() -> None:
    assert EXAMPLE_REPORT.read_text(encoding="utf-8") == render_markdown(with_rule_10())


def test_format_2_only_adds_table_events() -> None:
    without_tables = TraceHasher()
    table_events: list[TraceEvent] = []

    def split(event: TraceEvent) -> None:
        if event.kind in (TraceKind.ARP_UPDATE, TraceKind.MAC_UPDATE):
            table_events.append(event)
        else:
            without_tables(event)

    scenario = parse_scenario(yaml.safe_load(MVP.read_text()), str(MVP))
    attacks = discover_attacks((), use_entry_points=False).attacks
    result = run_scenario(scenario, attacks, source=str(MVP), trace=split)
    assert result.trace_hash == GOLDEN_TRACE_HASH
    assert without_tables.hexdigest() == FORMAT_1_TRACE_HASH
    # Three switch entries and six ARP entries are learned; in 20 s nothing expires or moves.
    changes = sorted((e.node, str(e.kind), str(e.data["change"])) for e in table_events)
    assert changes == sorted(
        [("sw1", "mac_update", "learned")] * 3
        + [(n, "arp_update", "new") for n in ("fw1", "fw1", "client", "server", "fw1", "attacker")]
    )

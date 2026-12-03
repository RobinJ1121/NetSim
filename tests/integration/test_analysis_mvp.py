"""Metrics on the shortened §5 run (attack 1 s, see test_udp_flood_mvp.py)."""

from pathlib import Path
from typing import Any

import pytest
import yaml

from netsim.analysis import Metrics, Report, render_markdown
from netsim.core import NS_PER_SECOND
from netsim.sdk import AttackRunner, discover_attacks
from netsim.topology import build_network, parse_scenario
from netsim.traffic import attach_traffic

MVP = Path(__file__).parents[2] / "scenarios" / "mvp_dos.yaml"
S = NS_PER_SECOND


def run_mvp(*, rule_10: bool) -> Report:
    data: dict[str, Any] = yaml.safe_load(MVP.read_text())
    data["duration"] = "4s"
    data["attacks"][0].update(start="1s", duration="1s")
    if not rule_10:
        data["nodes"]["fw1"]["acl"]["outside.in"].pop(0)
    scenario = parse_scenario(data)
    net = build_network(scenario)
    metrics = Metrics(scenario)
    net.sim.bus.subscribe(metrics.observe)
    attach_traffic(net)
    AttackRunner(net, discover_attacks(use_entry_points=False).attacks).schedule()
    net.sim.run(until_ns=4 * S)
    return metrics.report(now_ns=net.sim.now)


def origin_drops(report: Report) -> int:
    return sum(d.count for d in report.attacks[0].drops if d.node == "attacker")


@pytest.fixture(scope="module")
def with_rule_10() -> Report:
    return run_mvp(rule_10=True)


@pytest.fixture(scope="module")
def without_rule_10() -> Report:
    return run_mvp(rule_10=False)


def test_rule_10_drops_the_whole_flood_at_the_firewall(with_rule_10: Report) -> None:
    (attack,) = with_rule_10.attacks
    assert attack.sent > 7000
    assert attack.delivered == 0
    # every packet is dropped: at the attacker (ARP pending queue full) or by the ACL
    assert sum(d.count for d in attack.drops) == attack.sent
    assert {d.reason for d in attack.drops if d.node == "fw1"} == {"acl_deny"}


def test_report_shows_the_hits_of_rule_10(with_rule_10: Report) -> None:
    (attack,) = with_rule_10.attacks
    fw = with_rule_10.firewall
    rule_10 = next(r for r in fw.rules if r.rule_id == "10")
    # every attack packet that left the attacker hits rule 10
    assert rule_10.hits.attack == attack.sent - origin_drops(with_rule_10) > 7000
    assert (rule_10.hits.legit, fw.false_positives, fw.false_negatives) == (0, 0, 0)
    assert fw.attack_denied == fw.attack_decisions == rule_10.hits.attack
    assert [r.rule_id for r in fw.unused_rules] == ["901"]


def test_markdown_report_shows_the_hits_of_rule_10(with_rule_10: Report) -> None:
    rule_10 = next(r for r in with_rule_10.firewall.rules if r.rule_id == "10")
    text = render_markdown(with_rule_10)
    assert f"| fw1 | outside.in | 10 | deny | {rule_10.hits.attack} | 0 | 0 |" in text
    assert "- Block rate: **100.0 %**" in text
    assert "| web | during | 1s-2s |" in text


def test_without_rule_10_the_flood_is_a_false_negative(without_rule_10: Report) -> None:
    (attack,) = without_rule_10.attacks
    fw = without_rule_10.firewall
    rule_900 = next(r for r in fw.rules if r.rule_id == "900")
    rule_901 = next(r for r in fw.rules if r.rule_id == "901")
    assert rule_900.hits.attack == attack.sent - origin_drops(without_rule_10)
    # the attacker answers the echo replies with port unreachables: attack-caused, also permitted
    assert rule_901.hits.attack > 0
    assert fw.false_negatives == rule_900.hits.attack + rule_901.hits.attack
    assert (fw.attack_denied, fw.false_positives, fw.unused_rules) == (0, 0, [])


def test_availability_stays_full_with_rule_10(with_rule_10: Report) -> None:
    (web,) = with_rule_10.flows
    for w in web.windows:
        assert w.answered == w.sent - w.pending > 0


def test_without_rule_10_the_flood_starves_the_server(without_rule_10: Report) -> None:
    (attack,) = without_rule_10.attacks
    assert 0 < attack.delivered < attack.sent
    during = next(w for w in without_rule_10.flows[0].windows if w.window == "during")
    assert during.answered * 2 < during.sent
    cpu_drops = {(d.node, d.label_class) for d in without_rule_10.drops if d.reason == "cpu_queue_full"}
    assert cpu_drops == {("server", "attack"), ("server", "legit")}


def test_report_is_deterministic(with_rule_10: Report) -> None:
    assert run_mvp(rule_10=True).to_json() == with_rule_10.to_json()

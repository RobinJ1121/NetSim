from pathlib import Path
from typing import Any

import pytest
import yaml

from netsim.analysis import Metrics, Report, Window, attack_windows, label_class
from netsim.core import NS_PER_SECOND, TraceEvent, TraceKind, TraceValue
from netsim.topology import Scenario, parse_scenario

MVP = Path(__file__).parents[3] / "scenarios" / "mvp_dos.yaml"
S = NS_PER_SECOND
ATTACK = "attack:udp_flood"
IPV4_FRAME = bytes(12) + b"\x08\x00" + bytes(20)
ARP_FRAME = bytes(12) + b"\x08\x06" + bytes(28)


def scenario(attack: dict[str, Any] | None = None, **changes: Any) -> Scenario:
    data: dict[str, Any] = yaml.safe_load(MVP.read_text())
    data["duration"] = "4s"
    data["attacks"][0].update({"start": "1s", "duration": "1s", **(attack or {})})
    data.update(changes)
    return parse_scenario(data)


def ev(  # noqa: PLR0913 - mirrors the TraceEvent fields
    kind: TraceKind,
    node: str,
    label: str | None,
    *,
    t: int = 0,
    cause: int | None = None,
    frame: bytes | None = None,
    **data: TraceValue,
) -> TraceEvent:
    return TraceEvent(t, kind, node, label=label, trace_id=1, cause=cause, frame=frame, data=data)


def hit(label: str, action: str, rule_id: str | None = None, binding: str = "outside.in") -> TraceEvent:
    data: dict[str, TraceValue] = {"binding": binding, "action": action}
    if rule_id is not None:
        data["rule_id"] = rule_id
    return TraceEvent(0, TraceKind.ACL_HIT, "fw1", label=label, trace_id=1, data=data)


def feed(metrics: Metrics, *events: TraceEvent) -> Report:
    for event in events:
        metrics.observe(event)
    return metrics.report(now_ns=4 * S)


@pytest.mark.parametrize(
    ("label", "expected"),
    [("attack:x", "attack"), ("legit:web", "legit"), ("infra", "infra"), (None, "infra")],
)
def test_label_class(label: str | None, expected: str) -> None:
    assert label_class(label) == expected


def test_windows_around_the_attacks() -> None:
    assert attack_windows(scenario()) == [
        Window(name="before", start_ns=0, end_ns=S),
        Window(name="during", start_ns=S, end_ns=2 * S),
        Window(name="after", start_ns=2 * S, end_ns=None),
    ]


def test_windows_clip_the_attack_end_to_the_scenario() -> None:
    windows = attack_windows(scenario({"duration": "10s"}))
    assert windows[1] == Window(name="during", start_ns=S, end_ns=4 * S)


def test_one_total_window_without_attacks() -> None:
    assert attack_windows(scenario(attacks=[])) == [Window(name="total", start_ns=0, end_ns=None)]


def test_flows_are_split_by_window() -> None:
    metrics = Metrics(scenario())
    events = []
    for seq, t in enumerate([S // 2, 3 * S // 2, 5 * S // 2]):
        events.append(ev(TraceKind.FLOW_TX, "client", "legit:web", t=t, flow="web", seq=seq, timeout_ns=S))
    events.append(ev(TraceKind.FLOW_RX, "client", "legit:web", flow="web", seq=0, rtt_ns=5_000_000))
    report = feed(metrics, *events)
    (flow,) = report.flows
    assert [(w.window, w.sent, w.answered, w.lost) for w in flow.windows] == [
        ("before", 1, 1, 0),
        ("during", 1, 0, 1),
        ("after", 1, 0, 1),
    ]
    assert flow.windows[0].rtt_p50_ns == 5_000_000


def test_rule_hits_by_label_class_fp_fn_and_unused_rules() -> None:
    report = feed(
        Metrics(scenario()),
        hit(ATTACK, "deny", "10"),
        hit(ATTACK, "deny", "10"),
        hit("legit:web", "deny", "10"),  # false positive
        hit(ATTACK, "permit", "900"),  # false negative
        hit("legit:web", "permit", "900"),
        hit("infra", "deny"),  # default action
    )
    fw = report.firewall
    assert [(r.rule_id, r.action, r.hits.attack, r.hits.legit, r.hits.infra) for r in fw.rules] == [
        ("10", "deny", 2, 1, 0),
        ("900", "permit", 1, 1, 0),
        (None, "deny", 0, 0, 1),
    ]
    assert [r.rule_id for r in fw.unused_rules] == ["901"]
    assert (fw.false_positives, fw.false_negatives) == (1, 1)
    assert (fw.attack_denied, fw.attack_decisions) == (2, 3)


def test_rules_follow_the_acl_order_per_binding() -> None:
    sc = scenario(
        nodes={
            **yaml.safe_load(MVP.read_text())["nodes"],
            "fw1": {
                "type": "firewall",
                "ifaces": {"outside": "10.0.1.1/24", "inside": "10.0.2.1/24"},
                "acl": {
                    "outside.in": [{"id": 20, "action": "permit"}, {"id": 5, "action": "deny"}],
                    "inside.out": [{"id": 1, "action": "permit"}],
                },
            },
        }
    )
    report = feed(
        Metrics(sc),
        hit("legit:web", "deny"),  # default of outside.in, listed after its rules
        hit("legit:web", "deny", "5"),
        hit("legit:web", "permit", "20"),
        hit("legit:web", "permit", "1", binding="inside.out"),
    )
    fw = report.firewall
    assert [(r.binding, r.rule_id) for r in fw.rules] == [
        ("inside.out", "1"),
        ("outside.in", "20"),
        ("outside.in", "5"),
        ("outside.in", None),
    ]
    assert fw.unused_rules == []
    assert fw.false_positives == 2


def test_attack_sent_counts_own_ipv4_frames_and_drops_at_the_origin() -> None:
    report = feed(
        Metrics(scenario()),
        ev(TraceKind.FRAME_TX, "attacker", ATTACK, frame=IPV4_FRAME, iface="eth0"),
        ev(TraceKind.FRAME_TX, "attacker", ATTACK, frame=ARP_FRAME, iface="eth0"),  # ARP: not counted
        ev(TraceKind.DROP, "attacker", ATTACK, reason="queue_full", iface="eth0"),  # never sent
        ev(TraceKind.FRAME_TX, "fw1", ATTACK, cause=1, frame=IPV4_FRAME, iface="inside"),  # forwarded
        ev(TraceKind.DROP, "fw1", ATTACK, reason="acl_deny", iface="outside"),  # not at the origin
        ev(TraceKind.SERVICE_RX, "server", ATTACK, port=7),
    )
    (attack,) = report.attacks
    assert (attack.id, attack.sent, attack.delivered) == ("udp_flood", 2, 1)
    assert [(d.node, d.reason, d.count) for d in attack.drops] == [
        ("attacker", "queue_full", 1),
        ("fw1", "acl_deny", 1),
    ]
    assert (attack.start_ns, attack.end_ns, attack.view) == (S, 2 * S, "realistic")


def test_drops_by_node_reason_and_label_class() -> None:
    report = feed(
        Metrics(scenario()),
        ev(TraceKind.DROP, "server", ATTACK, reason="cpu_queue_full"),
        ev(TraceKind.DROP, "server", "legit:web", reason="cpu_queue_full"),
        ev(TraceKind.DROP, "server", "legit:web", reason="cpu_queue_full"),
    )
    assert [(d.node, d.reason, d.label_class, d.count) for d in report.drops] == [
        ("server", "cpu_queue_full", "attack", 1),
        ("server", "cpu_queue_full", "legit", 2),
    ]


def test_findings_and_god_view_marker() -> None:
    report = feed(
        Metrics(scenario({"view": "god"})),
        ev(
            TraceKind.FINDING,
            "attacker",
            ATTACK,
            t=7,
            attack="udp_flood",
            severity="high",
            title="T",
            detail="D",
        ),
    )
    assert report.god_view
    assert report.attacks[0].view == "god"
    assert [(f.time_ns, f.attack, f.severity, f.title, f.detail) for f in report.findings] == [
        (7, "udp_flood", "high", "T", "D")
    ]


def test_json_is_deterministic_and_round_trips() -> None:
    events = [hit(ATTACK, "deny", "10"), ev(TraceKind.DROP, "server", ATTACK, reason="cpu_queue_full")]
    first, second = feed(Metrics(scenario()), *events), feed(Metrics(scenario()), *events)
    assert first.to_json() == second.to_json()
    assert Report.from_json(first.to_json()) == first
    assert "." not in first.to_json().replace("outside.in", "")  # integers only, no floats

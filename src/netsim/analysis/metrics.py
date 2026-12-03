"""Metrics aggregation (ARCHITECTURE §8): counts trace events by ground-truth label.

Only counters are kept, no events or frames, so memory stays flat for long runs.
"""

from collections import Counter

from netsim.analysis.report import (
    AttackReport,
    DropCount,
    Finding,
    FirewallReport,
    FlowReport,
    FlowWindow,
    LabelClass,
    LabelCounts,
    LabelledDropCount,
    Report,
    RuleHits,
    RuleRef,
    Window,
)
from netsim.core import TraceEvent, TraceKind
from netsim.packets import EtherType
from netsim.topology import FirewallNode, Scenario
from netsim.traffic import FlowStats

_IPV4 = EtherType.IPV4.to_bytes(2, "big")

HitKey = tuple[str, str, str | None, str]  # node, binding, rule id (None = default), action


def label_class(label: str | None) -> LabelClass:
    """``attack:<id>`` → attack, ``legit:<flow>`` → legit, anything else → infra."""
    if label is not None and label.startswith("attack:"):
        return "attack"
    if label is not None and label.startswith("legit:"):
        return "legit"
    return "infra"


def attack_windows(scenario: Scenario) -> list[Window]:
    """before / during / after the attacks, or one ``total`` window if there are none.

    ``during`` is ``[earliest start, latest end)``, the end clipped to the scenario duration.
    """
    if not scenario.attacks:
        return [Window(name="total", start_ns=0, end_ns=None)]
    start = min(a.start for a in scenario.attacks)
    end = min(max(a.start + a.duration for a in scenario.attacks), scenario.duration)
    return [
        Window(name="before", start_ns=0, end_ns=start),
        Window(name="during", start_ns=start, end_ns=end),
        Window(name="after", start_ns=end, end_ns=None),
    ]


class Metrics:
    """EventBus subscriber: ``sim.bus.subscribe(metrics.observe)``, then :meth:`report`."""

    def __init__(self, scenario: Scenario) -> None:
        self.scenario = scenario
        self.flow_stats = FlowStats()
        self._controls = {a.attack_id: frozenset(a.controls) for a in scenario.attacks}
        self._hits: dict[HitKey, Counter[LabelClass]] = {}
        self._drops: Counter[tuple[str, str, LabelClass]] = Counter()
        self._attack_sent: Counter[str] = Counter()
        self._attack_delivered: Counter[str] = Counter()
        self._attack_drops: dict[str, Counter[tuple[str, str]]] = {}
        self._findings: list[Finding] = []

    def observe(self, event: TraceEvent) -> None:
        self.flow_stats.observe(event)
        cls = label_class(event.label)
        attack = event.label.removeprefix("attack:") if cls == "attack" and event.label else None
        kind = event.kind
        if kind == TraceKind.ACL_HIT:
            rule_id = event.data.get("rule_id")
            key = (
                event.node,
                str(event.data["binding"]),
                None if rule_id is None else str(rule_id),
                str(event.data["action"]),
            )
            self._hits.setdefault(key, Counter())[cls] += 1
        elif kind == TraceKind.DROP:
            reason = str(event.data["reason"])
            self._drops[event.node, reason, cls] += 1
            if attack is not None:
                self._attack_drops.setdefault(attack, Counter())[event.node, reason] += 1
                if self._at_origin(attack, event):
                    self._attack_sent[attack] += 1
        elif kind == TraceKind.FRAME_TX:
            if attack is not None and self._at_origin(attack, event) and _is_ipv4(event.frame):
                self._attack_sent[attack] += 1
        elif kind == TraceKind.SERVICE_RX:
            if attack is not None:
                self._attack_delivered[attack] += 1
        elif kind == TraceKind.FINDING:
            d = event.data
            self._findings.append(
                Finding(
                    time_ns=event.time_ns,
                    attack=str(d["attack"]),
                    severity=str(d["severity"]),
                    title=str(d["title"]),
                    detail=str(d.get("detail", "")),
                )
            )

    def _at_origin(self, attack: str, event: TraceEvent) -> bool:
        """The event belongs to a packet a controlled node created (not forwarded, not a reply)."""
        return event.cause is None and event.node in self._controls.get(attack, frozenset())

    # --- report ---------------------------------------------------------------------------------

    def report(self, now_ns: int) -> Report:
        """Build the report; requests still within their timeout at ``now_ns`` count as pending."""
        windows = attack_windows(self.scenario)
        return Report(
            scenario=self.scenario.name,
            seed=self.scenario.seed,
            duration_ns=self.scenario.duration,
            now_ns=now_ns,
            god_view=any(a.view == "god" for a in self.scenario.attacks),
            windows=windows,
            flows=self._flows(windows, now_ns),
            firewall=self._firewall(),
            attacks=self._attacks(),
            drops=[
                LabelledDropCount(node=node, reason=reason, label_class=cls, count=n)
                for (node, reason, cls), n in sorted(self._drops.items())
            ],
            findings=list(self._findings),
        )

    def _flows(self, windows: list[Window], now_ns: int) -> list[FlowReport]:
        flows = sorted({f.id for f in self.scenario.traffic} | set(self.flow_stats.flows))
        reports = []
        for flow in flows:
            rows = []
            for w in windows:
                s = self.flow_stats.summary(flow, now_ns=now_ns, start_ns=w.start_ns, end_ns=w.end_ns)
                rows.append(
                    FlowWindow(
                        window=w.name,
                        sent=s.sent,
                        answered=s.answered,
                        late=s.late,
                        lost=s.lost,
                        pending=s.pending,
                        rtt_p50_ns=s.rtt_p50_ns,
                        rtt_p95_ns=s.rtt_p95_ns,
                    )
                )
            reports.append(FlowReport(flow=flow, windows=rows))
        return reports

    def _firewall(self) -> FirewallReport:
        acl_order: dict[tuple[str, str, str], int] = {}
        for node, spec in self.scenario.nodes.items():
            if isinstance(spec, FirewallNode):
                for binding, acl in spec.acl.items():
                    for pos, rule in enumerate(acl):
                        acl_order[node, binding, str(rule.id)] = pos

        def order(key: HitKey) -> tuple[str, str, int, str, str]:
            node, binding, rule_id, action = key
            if rule_id is None:  # the default action comes after all rules
                return node, binding, len(acl_order) + 1, "", action
            return node, binding, acl_order.get((node, binding, rule_id), len(acl_order)), rule_id, action

        rules = [
            RuleHits(
                node=key[0],
                binding=key[1],
                rule_id=key[2],
                action=key[3],
                hits=LabelCounts(attack=counts["attack"], legit=counts["legit"], infra=counts["infra"]),
            )
            for key, counts in sorted(self._hits.items(), key=lambda item: order(item[0]))
        ]
        hit = {(r.node, r.binding, r.rule_id) for r in rules}
        unused = [
            RuleRef(node=node, binding=binding, rule_id=rule_id)
            for (node, binding, rule_id), _ in sorted(acl_order.items(), key=lambda i: (*i[0][:2], i[1]))
            if (node, binding, rule_id) not in hit
        ]
        denied = [r for r in rules if r.action == "deny"]
        permitted = [r for r in rules if r.action == "permit"]
        attack_denied = sum(r.hits.attack for r in denied)
        false_negatives = sum(r.hits.attack for r in permitted)
        return FirewallReport(
            rules=rules,
            unused_rules=unused,
            false_positives=sum(r.hits.legit for r in denied),
            false_negatives=false_negatives,
            attack_denied=attack_denied,
            attack_decisions=attack_denied + false_negatives,
        )

    def _attacks(self) -> list[AttackReport]:
        reports = []
        for spec in self.scenario.attacks:
            aid = spec.attack_id
            drops = self._attack_drops.get(aid, Counter())
            reports.append(
                AttackReport(
                    id=aid,
                    plugin=spec.plugin,
                    view=spec.view,
                    start_ns=spec.start,
                    end_ns=min(spec.start + spec.duration, self.scenario.duration),
                    sent=self._attack_sent[aid],
                    delivered=self._attack_delivered[aid],
                    drops=[
                        DropCount(node=node, reason=reason, count=n)
                        for (node, reason), n in sorted(drops.items())
                    ],
                )
            )
        return sorted(reports, key=lambda r: r.id)


def _is_ipv4(frame: bytes | None) -> bool:
    return frame is not None and frame[12:14] == _IPV4

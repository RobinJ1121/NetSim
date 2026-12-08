"""The run report (ARCHITECTURE §8): integer counts and ns only, rendered to JSON deterministically.

Ratios (availability, block rate) are derived when rendering, so the JSON holds no floats and two
runs with the same seed produce byte-identical reports.
"""

from typing import Literal

from pydantic import BaseModel, ConfigDict

LabelClass = Literal["attack", "legit", "infra"]
WindowName = Literal["before", "during", "after", "total"]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Window(_Model):
    """A half-open time window ``[start_ns, end_ns)``; ``end_ns=None`` means until the end."""

    name: WindowName
    start_ns: int
    end_ns: int | None


class FlowWindow(_Model):
    """A :class:`~netsim.traffic.FlowSummary` for one window."""

    window: WindowName
    sent: int
    answered: int
    late: int
    lost: int
    pending: int
    rtt_p50_ns: int | None
    rtt_p95_ns: int | None


class FlowReport(_Model):
    flow: str
    windows: list[FlowWindow]


class LabelCounts(_Model):
    attack: int = 0
    legit: int = 0
    infra: int = 0

    @property
    def total(self) -> int:
        return self.attack + self.legit + self.infra


class RuleHits(_Model):
    """ACL decisions of one rule; ``rule_id=None`` is the default action of the binding."""

    node: str
    binding: str
    rule_id: str | None
    action: str
    hits: LabelCounts


class RuleRef(_Model):
    node: str
    binding: str
    rule_id: str


class FirewallReport(_Model):
    """Counted per ACL decision: a packet passing two filtered bindings counts twice.

    - ``false_positives``: legitimate packets denied; ``false_negatives``: attack packets permitted.
    - Block rate = ``attack_denied / attack_decisions``.
    """

    rules: list[RuleHits]
    unused_rules: list[RuleRef]
    false_positives: int
    false_negatives: int
    attack_denied: int
    attack_decisions: int


class DropCount(_Model):
    node: str
    reason: str
    count: int


class LabelledDropCount(_Model):
    node: str
    reason: str
    label_class: LabelClass
    count: int


class AttackReport(_Model):
    """``sent``: IPv4 packets the controlled nodes sent or dropped themselves (ARP excluded).

    ``delivered``: ``service_rx`` events with the attack's label.
    """

    id: str
    plugin: str
    view: Literal["realistic", "god"]
    start_ns: int
    end_ns: int
    sent: int
    delivered: int
    drops: list[DropCount]


class Finding(_Model):
    time_ns: int
    attack: str
    severity: str
    title: str
    detail: str


class Report(_Model):
    scenario: str
    seed: int
    duration_ns: int | None
    """None: no ``duration``, the run lasted until no events were pending (or a cap)."""
    now_ns: int
    god_view: bool
    """True if any attack ran with ``view: god`` (full topology and ACLs)."""
    windows: list[Window]
    flows: list[FlowReport]
    firewall: FirewallReport
    attacks: list[AttackReport]
    drops: list[LabelledDropCount]
    findings: list[Finding]

    def to_json(self) -> str:
        """Deterministic JSON: field order of the models, lists already sorted, no floats."""
        return self.model_dump_json(indent=2) + "\n"

    @classmethod
    def from_json(cls, text: str) -> "Report":
        return cls.model_validate_json(text)

"""The ``RuleEngine`` protocol and the built-in stateless ACL (first match, implicit deny)."""

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from netsim.firewall.rules import Action, Direction, Rule
from netsim.packets import ParsedPacket


@dataclass(slots=True, frozen=True)
class Verdict:
    """What to do with a packet.

    ``rule_id`` is None if no rule decided (default action). ``filtered=False`` means no ACL
    applied at all (see :data:`UNFILTERED`); devices report no ``acl_hit`` for it.
    """

    action: Action
    rule_id: str | None = None
    filtered: bool = True


UNFILTERED = Verdict(Action.PERMIT, filtered=False)


@runtime_checkable
class RuleEngine(Protocol):
    """A firewall decision engine. Any class with this method fits; no subclassing needed."""

    def evaluate(self, pkt: ParsedPacket, iface: str, direction: Direction) -> Verdict: ...


@dataclass(slots=True, frozen=True)
class EngineConfig:
    """What a scenario firewall passes to its engine factory (``engine``, ``engine_params``)."""

    acl: Mapping[str, Sequence[Rule]]
    default_action: Action
    params: Mapping[str, Any]


# Builds an engine for one firewall; raises ValueError (or pydantic's ValidationError) on bad params.
EngineFactory = Callable[[EngineConfig], RuleEngine]


def parse_binding(binding: str) -> tuple[str, Direction]:
    """Split ``"<iface>.in"`` / ``"<iface>.out"`` into interface and direction."""
    iface, _, direction = binding.rpartition(".")
    if not iface or direction not in tuple(Direction):
        raise ValueError(f"invalid ACL binding {binding!r}, expected '<iface>.in' or '<iface>.out'")
    return iface, Direction(direction)


class StatelessAcl:
    """Rule lists bound per interface and direction, like Cisco ACLs.

    - The first matching rule decides; if none matches, ``default_action`` applies (default deny).
    - Interface/direction pairs without a bound list are not filtered.
    - Non-IPv4 frames (ARP) are always permitted, else an implicit deny would break ARP.

    ``hits`` counts decisions per ``(binding, rule_id)``; ``rule_id`` None is the default action.
    """

    def __init__(
        self,
        bindings: Mapping[str, Sequence[Rule]] | None = None,
        *,
        default_action: Action = Action.DENY,
    ) -> None:
        self.default_action = default_action
        self.hits: Counter[tuple[str, str | None]] = Counter()
        self._bindings: dict[tuple[str, Direction], tuple[Rule, ...]] = {}
        for binding, rules in (bindings or {}).items():
            self.bind(binding, rules)

    def bind(self, binding: str, rules: Sequence[Rule]) -> None:
        """Bind a rule list to ``"<iface>.in"`` or ``"<iface>.out"``."""
        key = parse_binding(binding)
        if key in self._bindings:
            raise ValueError(f"ACL binding {binding!r} is already set")
        ids = [rule.id for rule in rules]
        duplicates = sorted({i for i in ids if ids.count(i) > 1})
        if duplicates:
            raise ValueError(f"ACL {binding!r}: duplicate rule ids {duplicates}")
        self._bindings[key] = tuple(rules)

    def rules(self, iface: str, direction: Direction) -> tuple[Rule, ...] | None:
        return self._bindings.get((iface, direction))

    def evaluate(self, pkt: ParsedPacket, iface: str, direction: Direction) -> Verdict:
        rules = self._bindings.get((iface, direction))
        if rules is None or pkt.ip is None:
            return UNFILTERED
        binding = f"{iface}.{direction}"
        for rule in rules:
            if rule.matches(pkt):
                rule_id = str(rule.id)
                self.hits[(binding, rule_id)] += 1
                return Verdict(rule.action, rule_id)
        self.hits[(binding, None)] += 1
        return Verdict(self.default_action)


def stateless_acl(config: EngineConfig) -> StatelessAcl:
    """Factory of the built-in engine; it takes no ``engine_params``."""
    if config.params:
        raise ValueError(f"stateless_acl takes no engine_params, got {sorted(config.params)}")
    return StatelessAcl(config.acl, default_action=config.default_action)


DEFAULT_ENGINE = "stateless_acl"
BUILTIN_ENGINES: dict[str, EngineFactory] = {DEFAULT_ENGINE: stateless_acl}

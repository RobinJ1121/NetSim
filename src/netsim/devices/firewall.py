"""Firewall: a router with ACLs. The ingress ACL runs on the fast path, before the CPU queue."""

from netsim.core import TraceKind, TraceValue
from netsim.devices.node import DEFAULT_CPU_QUEUE_CAPACITY
from netsim.devices.router import Router
from netsim.firewall import Action, Direction, RuleEngine, StatelessAcl
from netsim.net import FrameContext
from netsim.packets import ParsedPacket, ParseError, parse_frame

FIREWALL_CPU_PPS = 50_000


class Firewall(Router):
    """A routing firewall. Default ``cpu_pps`` is 50 000 (ARCHITECTURE §4).

    - ``in`` ACLs are checked in :meth:`ingress_filter` (hardware path): denied and malformed
      frames never reach the CPU queue. They also apply to traffic addressed to the firewall.
    - ``out`` ACLs are checked after routing and only for forwarded packets; packets the
      firewall originates itself (ICMP replies and errors) are not filtered, as on Cisco.

    Every filtered decision emits ``acl_hit`` (``rule_id`` is missing for the default action);
    a deny additionally emits ``drop(acl_deny)``.
    """

    def __init__(
        self,
        ctx: FrameContext,
        name: str,
        *,
        engine: RuleEngine | None = None,
        cpu_pps: int | None = FIREWALL_CPU_PPS,
        cpu_queue_capacity: int = DEFAULT_CPU_QUEUE_CAPACITY,
    ) -> None:
        super().__init__(ctx, name, cpu_pps=cpu_pps, cpu_queue_capacity=cpu_queue_capacity)
        self.engine: RuleEngine = engine if engine is not None else StatelessAcl()

    def ingress_filter(self, iface: str, frame: bytes) -> bool:
        try:
            pkt = parse_frame(frame)
        except ParseError as exc:
            self.parse_error(iface, exc)
            return False
        return self._check(pkt, iface, Direction.IN)

    def _permit_out(self, pkt: ParsedPacket, iface: str) -> bool:
        return self._check(pkt, iface, Direction.OUT)

    def _check(self, pkt: ParsedPacket, iface: str, direction: Direction) -> bool:
        verdict = self.engine.evaluate(pkt, iface, direction)
        if not verdict.filtered:
            return True
        details: dict[str, TraceValue] = {"binding": f"{iface}.{direction}", "action": str(verdict.action)}
        if verdict.rule_id is not None:
            details["rule_id"] = verdict.rule_id
        self.trace(TraceKind.ACL_HIT, **details)
        if verdict.action is Action.PERMIT:
            return True
        self.drop("acl_deny", iface=iface, direction=str(direction))
        return False

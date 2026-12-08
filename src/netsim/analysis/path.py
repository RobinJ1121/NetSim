"""Path of a user action through the network, rebuilt from the ``cause`` chain (#60)."""

from collections.abc import Iterable

from netsim.core import TraceEvent, TraceKind
from netsim.packets import ICMP, UDP, ArpOp, IcmpType, IPv4, ParseError, parse_frame


class CauseTree:
    """The events below one or more root trace ids, collected in one pass over the trace.

    An event belongs to the tree if its ``trace_id`` already does (e.g. ``acl_hit``, ``drop`` or
    ``frame_rx`` for a frame in the tree) or if its ``cause`` does (a frame sent because of one in
    the tree). Causes always come before their effects, so one pass in trace order suffices.
    """

    __slots__ = ("_ids",)

    def __init__(self, *roots: int) -> None:
        self._ids: set[int] = set(roots)

    def add_root(self, trace_id: int) -> None:
        self._ids.add(trace_id)

    def accept(self, event: TraceEvent) -> bool:
        """True if ``event`` belongs to the tree; its ``trace_id`` then joins the tree."""
        if event.trace_id is None or not self._ids:
            return False
        if event.trace_id in self._ids:
            return True
        if event.cause not in self._ids:
            return False
        self._ids.add(event.trace_id)
        return True

    def __bool__(self) -> bool:
        return bool(self._ids)


class PathTracer:
    """EventBus subscriber collecting every event caused by one ``action`` event.

    The ``action`` event is the root of a :class:`CauseTree`; only the path's events are kept.
    """

    __slots__ = ("_tree", "action_id", "events")

    def __init__(self, action_id: str) -> None:
        self.action_id = action_id
        self.events: list[TraceEvent] = []
        self._tree = CauseTree()

    def __call__(self, event: TraceEvent) -> None:
        if event.kind == TraceKind.ACTION and event.data.get("id") == self.action_id:
            assert event.trace_id is not None
            self._tree.add_root(event.trace_id)
        if self._tree.accept(event):
            self.events.append(event)

    @property
    def found(self) -> bool:
        """True once the ``action`` event was seen."""
        return bool(self._tree)


def packet_path(events: Iterable[TraceEvent], action_id: str) -> list[TraceEvent]:
    """The events of :class:`PathTracer` for an already recorded trace, in trace order."""
    tracer = PathTracer(action_id)
    for event in events:
        tracer(event)
    return tracer.events


def describe(event: TraceEvent) -> str:
    """One-line summary of an event: the frame for ``frame_tx``, else its data as ``key=value``."""
    details = " ".join(f"{key}={value}" for key, value in sorted(event.data.items()))
    if event.frame is None:
        return details
    return f"{details} {_describe_frame(event.frame)}"


def _describe_frame(frame: bytes) -> str:
    try:
        pkt = parse_frame(frame)
    except ParseError as exc:
        return f"unparsable ({exc.layer})"
    if pkt.arp is not None:
        arp = pkt.arp
        if arp.op == ArpOp.REQUEST:
            return f"ARP who-has {arp.tpa} tell {arp.spa}"
        return f"ARP {arp.spa} is-at {arp.sha}"
    if pkt.ip is None:
        return f"ethertype 0x{pkt.eth.ethertype:04x}"
    return _describe_ip(pkt.ip, pkt.l4)


def _describe_ip(ip: IPv4, l4: ICMP | UDP | None) -> str:
    if isinstance(l4, ICMP):
        name = IcmpType(l4.type).name.lower().replace("_", "-") if l4.type in IcmpType else f"type {l4.type}"
        return f"{ip.src} > {ip.dst} ICMP {name}"
    if isinstance(l4, UDP):
        return f"{ip.src}:{l4.sport} > {ip.dst}:{l4.dport} UDP"
    return f"{ip.src} > {ip.dst} proto {ip.proto}"

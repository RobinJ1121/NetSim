"""Path of a user action through the network, rebuilt from the ``cause`` chain (#60)."""

from collections.abc import Iterable

from netsim.core import TraceEvent, TraceKind
from netsim.packets import ICMP, UDP, ArpOp, IcmpType, IPv4, ParseError, parse_frame


class PathTracer:
    """EventBus subscriber collecting every event caused by one ``action`` event.

    The ``action`` event is the root. An event belongs to the path if its ``trace_id`` already
    does (e.g. ``acl_hit``, ``drop`` or ``frame_rx`` for a frame on the path) or if its ``cause``
    does (a frame sent because of one on the path). Causes always come before their effects,
    so one pass suffices, and only the path's events are kept.
    """

    __slots__ = ("_ids", "action_id", "events")

    def __init__(self, action_id: str) -> None:
        self.action_id = action_id
        self.events: list[TraceEvent] = []
        self._ids: set[int] = set()

    def __call__(self, event: TraceEvent) -> None:
        if event.kind == TraceKind.ACTION and event.data.get("id") == self.action_id:
            assert event.trace_id is not None
            self._ids.add(event.trace_id)
        elif event.trace_id is None or not self._ids:
            return
        elif event.trace_id not in self._ids:
            if event.cause not in self._ids:
                return
            self._ids.add(event.trace_id)
        self.events.append(event)

    @property
    def found(self) -> bool:
        """True once the ``action`` event was seen."""
        return bool(self._ids)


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

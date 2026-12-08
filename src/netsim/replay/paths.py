"""Hops of a user action's path: one per frame (send attempt), from the ``cause`` chain (#61)."""

from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Literal, NamedTuple

from netsim.analysis import CauseTree
from netsim.core import TraceEvent, TraceKind

HopState = Literal["in_flight", "received", "dropped"]
_ENDS = (TraceKind.DROP, TraceKind.PARSE_ERROR)


class Port(NamedTuple):
    node: str
    iface: str


@dataclass(slots=True, frozen=True)
class Hop:
    """One frame on the path: a ``frame_tx`` and its ``frame_rx`` and ``drop`` (same ``trace_id``).

    A send attempt dropped before it reached the wire (``no_route``, ``queue_full``,
    ``arp_timeout``, …) has no ``frame_tx``: then ``src.iface`` may be empty, ``frame`` is None
    and ``start_index`` is the drop. A drop after ``rx_index`` happened in the receiving device
    (``not_for_me``, ``acl_deny``, or ``arp_timeout`` for a packet it sent because of this frame);
    only the first drop counts. ``parse_error`` counts as a drop with that reason.
    """

    trace_id: int
    src: Port
    start_index: int  # frame_tx, or the drop if the frame was never sent
    frame: bytes | None = None
    dst: Port | None = None
    rx_index: int | None = None
    drop_index: int | None = None
    drop_reason: str | None = None

    def state_at(self, k: int) -> HopState:
        """State after the first ``k`` events; the hop must have started (``start_index < k``)."""
        if self.drop_index is not None and self.drop_index < k:
            return "dropped"
        if self.rx_index is not None and self.rx_index < k:
            return "received"
        return "in_flight"


def find_action(events: Sequence[TraceEvent], action_id: str) -> int:
    """Index of the ``action`` event with ``action_id``; ``KeyError`` if there is none."""
    for i, event in enumerate(events):
        if event.kind == TraceKind.ACTION and event.data.get("id") == action_id:
            return i
    raise KeyError(action_id)


def hops_below(events: Sequence[TraceEvent], root: int) -> list[Hop]:
    """The hops of every frame caused, directly or not, by the event at index ``root``."""
    root_id = events[root].trace_id
    if root_id is None:
        return []
    tree = CauseTree(root_id)
    hops: dict[int, Hop] = {}
    for i in range(root + 1, len(events)):
        event = events[i]
        if not tree.accept(event):
            continue
        assert event.trace_id is not None  # accept() never takes events without one
        hop = hops.get(event.trace_id)
        if event.kind == TraceKind.FRAME_TX:
            hops[event.trace_id] = Hop(event.trace_id, _port(event), i, frame=event.frame)
        elif event.kind == TraceKind.FRAME_RX and hop is not None:
            hops[event.trace_id] = replace(hop, dst=_port(event), rx_index=i)
        elif event.kind in _ENDS and (hop is None or hop.drop_index is None):
            # Only the first drop ends the hop: a deferred packet (ICMP error, reply waiting for
            # ARP) keeps the received frame's trace_id and may be dropped again later.
            reason = str(event.data.get("reason", event.kind))
            if hop is None:
                hop = Hop(event.trace_id, _port(event), i)
            hops[event.trace_id] = replace(hop, drop_index=i, drop_reason=reason)
    return sorted(hops.values(), key=lambda h: h.start_index)


def _port(event: TraceEvent) -> Port:
    return Port(event.node, str(event.data.get("iface", "")))

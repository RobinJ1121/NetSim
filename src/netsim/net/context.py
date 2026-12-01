"""Frame metadata and label propagation (ARCHITECTURE §4.1)."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from netsim.core import Simulator, TraceEvent, TraceKind, TraceValue
from netsim.net.envelope import FrameMeta

INFRA = "infra"


@dataclass(slots=True, frozen=True, repr=False)
class CauseToken:
    """Opaque snapshot of the current cause. Device code may keep it but must not look inside."""

    _cause: FrameMeta | None
    _actor: str | None

    def __repr__(self) -> str:
        return "CauseToken(...)"


class FrameContext:
    """Assigns trace ids and knows the *current cause* for frames being sent.

    - While a frame is delivered to a device, frames that device sends inherit its label and get
      ``cause = <its trace_id>`` (forwarding, ICMP replies, ARP requests for a waiting packet).
    - Inside ``acting_as(label)``, frames get that label (traffic generator, attacks).
    - Otherwise frames are labelled ``infra``.
    """

    __slots__ = ("_actor", "_cause", "_next_trace_id", "sim")

    def __init__(self, sim: Simulator) -> None:
        self.sim = sim
        self._next_trace_id = 1
        self._cause: FrameMeta | None = None
        self._actor: str | None = None

    @property
    def current_cause(self) -> FrameMeta | None:
        """Metadata of the frame currently being delivered, if any (simulator side only)."""
        return self._cause

    def new_meta(self) -> FrameMeta:
        """Metadata for a frame that is being sent now."""
        trace_id = self._next_trace_id
        self._next_trace_id += 1
        if self._cause is not None:
            return FrameMeta(trace_id, self._cause.label, self._cause.trace_id)
        return FrameMeta(trace_id, self._actor or INFRA)

    @contextmanager
    def delivering(self, meta: FrameMeta) -> Iterator[None]:
        """Make ``meta`` the current cause while its frame is handed to a device."""
        saved = (self._cause, self._actor)
        self._cause, self._actor = meta, None
        try:
            yield
        finally:
            self._cause, self._actor = saved

    def snapshot(self) -> CauseToken:
        """Capture the current cause, e.g. for a packet that waits for ARP resolution."""
        return CauseToken(self._cause, self._actor)

    @contextmanager
    def restore(self, token: CauseToken) -> Iterator[None]:
        """Make a captured cause current again, so deferred frames keep their own label."""
        saved = (self._cause, self._actor)
        self._cause, self._actor = token._cause, token._actor
        try:
            yield
        finally:
            self._cause, self._actor = saved

    @contextmanager
    def acting_as(self, label: str) -> Iterator[None]:
        """Label frames sent in this block, e.g. ``acting_as("attack:flood1")`` in a timer."""
        saved = (self._cause, self._actor)
        self._cause, self._actor = None, label
        try:
            yield
        finally:
            self._cause, self._actor = saved

    def emit(
        self, kind: TraceKind, node: str, meta: FrameMeta, *, frame: bytes | None = None, **data: TraceValue
    ) -> None:
        """Emit a trace event for the frame described by ``meta``."""
        self.sim.bus.emit(
            TraceEvent(
                self.sim.now,
                kind,
                node,
                label=meta.label,
                trace_id=meta.trace_id,
                cause=meta.cause,
                frame=frame,
                data=data,
            )
        )

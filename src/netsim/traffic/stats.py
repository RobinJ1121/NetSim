"""Availability and latency of traffic flows, computed only from ``flow_tx`` / ``flow_rx`` events."""

from dataclasses import dataclass

from netsim.core import TraceEvent, TraceKind


@dataclass(slots=True, frozen=True)
class FlowSummary:
    """Requests in a time window, classified at time ``now``.

    - ``answered``: reply within the timeout; ``late``: reply after it; ``lost``: no reply and
      the timeout has passed; ``pending``: no reply yet, timeout not over (not counted below).
    """

    sent: int
    answered: int
    late: int
    lost: int
    pending: int
    rtt_p50_ns: int | None
    rtt_p95_ns: int | None

    @property
    def availability(self) -> float | None:
        """Share of decided requests answered in time; None if nothing is decided yet."""
        decided = self.sent - self.pending
        return self.answered / decided if decided else None


def percentile(values: list[int], p: int) -> int | None:
    """Nearest-rank percentile (integer only, no interpolation)."""
    if not values:
        return None
    if not 0 < p <= 100:
        raise ValueError(f"percentile must be in 1..100, got {p}")
    ordered = sorted(values)
    return ordered[(p * len(ordered) + 99) // 100 - 1]


class FlowStats:
    """EventBus subscriber: ``sim.bus.subscribe(stats.observe)``."""

    def __init__(self) -> None:
        self._requests: dict[str, dict[int, tuple[int, int]]] = {}  # flow -> seq -> (sent at, timeout)
        self._rtts: dict[str, dict[int, int]] = {}  # flow -> seq -> rtt of the first reply

    def observe(self, event: TraceEvent) -> None:
        if event.kind == TraceKind.FLOW_TX:
            flow, seq, timeout = (
                str(event.data["flow"]),
                int(event.data["seq"]),
                int(event.data["timeout_ns"]),
            )
            self._requests.setdefault(flow, {})[seq] = (event.time_ns, timeout)
        elif event.kind == TraceKind.FLOW_RX:
            flow, seq = str(event.data["flow"]), int(event.data["seq"])
            self._rtts.setdefault(flow, {}).setdefault(seq, int(event.data["rtt_ns"]))

    @property
    def flows(self) -> list[str]:
        return sorted(self._requests)

    def summary(self, flow: str, *, now_ns: int, start_ns: int = 0, end_ns: int | None = None) -> FlowSummary:
        """Requests sent in ``[start_ns, end_ns)``, judged with everything observed until ``now_ns``."""
        rtts = self._rtts.get(flow, {})
        answered: list[int] = []
        late = lost = pending = sent = 0
        for seq, (sent_at, timeout) in self._requests.get(flow, {}).items():
            if sent_at < start_ns or (end_ns is not None and sent_at >= end_ns):
                continue
            sent += 1
            rtt = rtts.get(seq)
            if rtt is not None and rtt <= timeout:
                answered.append(rtt)
            elif rtt is not None:
                late += 1
            elif sent_at + timeout <= now_ns:
                lost += 1
            else:
                pending += 1
        return FlowSummary(
            sent, len(answered), late, lost, pending, percentile(answered, 50), percentile(answered, 95)
        )

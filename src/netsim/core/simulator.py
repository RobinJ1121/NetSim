"""Discrete-event simulator: integer-nanosecond clock, heap-based event queue, derived RNGs."""

import heapq
import math
import random
from collections.abc import Callable
from typing import Literal

from netsim.core.bus import EventBus
from netsim.core.seeds import derive_rng
from netsim.core.simtime import NS_PER_SECOND

# Return values are ignored, so e.g. ``lambda: log.append(x)`` or ``sim.stop`` fit.
Callback = Callable[[], object]


def periodic_time(start_ns: int, k: int, interval_s: float) -> int:
    """Absolute time of the k-th tick of a periodic timer (ARCHITECTURE §2).

    Computing every tick from ``start`` instead of adding the interval repeatedly keeps
    rounding errors from accumulating (e.g. 1/3000 s is not a whole number of nanoseconds).
    """
    return start_ns + round(k * interval_s * NS_PER_SECOND)


class TimerHandle:
    """Handle for a scheduled callback. ``cancel()`` stops it; cancelling twice is a no-op."""

    __slots__ = ("_active", "_fn", "_interval_s", "_k", "_start_ns", "_until_ns")

    def __init__(
        self,
        fn: Callback,
        *,
        interval_s: float | None = None,
        start_ns: int = 0,
        until_ns: int | None = None,
    ) -> None:
        self._fn = fn
        self._active = True
        self._interval_s = interval_s
        self._start_ns = start_ns
        self._until_ns = until_ns
        self._k = 1

    @property
    def active(self) -> bool:
        """True while the callback may still fire."""
        return self._active

    def cancel(self) -> None:
        self._active = False


class Simulator:
    """Deterministic discrete-event simulator.

    Events at the same instant run in the order they were scheduled (sequence counter).
    Callbacks may schedule further events, including at the current instant.
    Observations go to ``bus`` as trace events.
    """

    def __init__(self, seed: int) -> None:
        self.seed = seed
        self.rng: random.Random = derive_rng(seed, "sim", "root")
        self.bus = EventBus()
        self._now = 0
        self._seq = 0
        self._queue: list[tuple[int, int, TimerHandle]] = []
        self._running = False
        self._stop_requested = False

    @property
    def now(self) -> int:
        """Current simulation time in nanoseconds."""
        return self._now

    def rng_for(self, scope: str, name: str) -> random.Random:
        """Isolated RNG for one component, e.g. ``rng_for("attack", "flood1")``."""
        return derive_rng(self.seed, scope, name)

    def at(self, time_ns: int, fn: Callback) -> TimerHandle:
        """Run ``fn`` at the absolute time ``time_ns``."""
        if time_ns < self._now:
            raise ValueError(f"cannot schedule in the past: {time_ns} < now={self._now}")
        handle = TimerHandle(fn)
        self._push(time_ns, handle)
        return handle

    def after(self, delay_ns: int, fn: Callback) -> TimerHandle:
        """Run ``fn`` once after ``delay_ns`` nanoseconds."""
        if delay_ns < 0:
            raise ValueError(f"delay must be non-negative, got {delay_ns}")
        return self.at(self._now + delay_ns, fn)

    def every(
        self,
        interval_s: float,
        fn: Callback,
        *,
        start_ns: int | None = None,
        until_ns: int | None = None,
    ) -> TimerHandle:
        """Run ``fn`` at ``start + round(k * interval_s * 1e9)`` for k = 1, 2, ...

        The interval is given in seconds because periods such as 1/3000 s are not whole
        nanoseconds. ``start_ns`` defaults to ``now``; ``until_ns`` is inclusive.
        """
        if not math.isfinite(interval_s) or interval_s * NS_PER_SECOND < 1:
            raise ValueError(f"interval must be at least 1 ns, got {interval_s!r} s")
        start = self._now if start_ns is None else start_ns
        if start < self._now:
            raise ValueError(f"cannot start in the past: {start} < now={self._now}")
        handle = TimerHandle(fn, interval_s=interval_s, start_ns=start, until_ns=until_ns)
        self._schedule_tick(handle)
        return handle

    def stop(self) -> None:
        """Stop :meth:`run` after the current callback returns."""
        self._stop_requested = True

    def step(self) -> bool:
        """Run the next live event. Returns False if the queue is empty."""
        return self.run(max_events=1) == 1

    def run(self, until_ns: int | None = None, max_events: int | None = None) -> int:
        """Process events and return how many ran.

        Events at exactly ``until_ns`` still run. If the run ends because no events up to
        ``until_ns`` remain, the clock is advanced to ``until_ns``.
        """
        if self._running:
            raise RuntimeError("run() cannot be called from inside a callback")
        count, exhausted = self._loop(until_ns, max_events)
        if exhausted and until_ns is not None:
            self._now = until_ns
        return count

    def run_until_idle(self, *, until_ns: int, max_events: int) -> Literal["time", "events"] | None:
        """Process events until none are pending, but none after ``until_ns`` and at most ``max_events``.

        Returns which limit stopped the run while live events were still pending, or None if
        the queue ran empty. Unlike :meth:`run`, an empty queue leaves the clock at the last
        event; only the time limit advances it to ``until_ns``. A :meth:`stop` from a callback
        while events are pending also counts as ``"events"``.
        """
        self._loop(until_ns, max_events)
        next_ns = self._next_live_ns()
        if next_ns is None:
            return None
        if next_ns > until_ns:
            self._now = until_ns
            return "time"
        return "events"

    def _loop(self, until_ns: int | None, max_events: int | None) -> tuple[int, bool]:
        """Fire events; returns how many ran and whether none up to ``until_ns`` remain."""
        if self._running:
            raise RuntimeError("run() cannot be called from inside a callback")
        if until_ns is not None and until_ns < self._now:
            raise ValueError(f"until_ns={until_ns} is before now={self._now}")
        self._running = True
        self._stop_requested = False
        count = 0
        exhausted = False
        try:
            while not self._stop_requested and (max_events is None or count < max_events):
                if not self._queue or (until_ns is not None and self._queue[0][0] > until_ns):
                    exhausted = True
                    break
                time_ns, _, handle = heapq.heappop(self._queue)
                if not handle._active:
                    continue
                self._now = time_ns
                self._fire(handle)
                count += 1
        finally:
            self._running = False
        return count, exhausted

    def _next_live_ns(self) -> int | None:
        """Time of the next event that will still fire; drops cancelled ones from the front."""
        while self._queue and not self._queue[0][2]._active:
            heapq.heappop(self._queue)
        return self._queue[0][0] if self._queue else None

    def _push(self, time_ns: int, handle: TimerHandle) -> None:
        heapq.heappush(self._queue, (time_ns, self._seq, handle))
        self._seq += 1

    def _schedule_tick(self, handle: TimerHandle) -> None:
        assert handle._interval_s is not None
        time_ns = periodic_time(handle._start_ns, handle._k, handle._interval_s)
        if handle._until_ns is not None and time_ns > handle._until_ns:
            handle._active = False
        else:
            self._push(time_ns, handle)

    def _fire(self, handle: TimerHandle) -> None:
        if handle._interval_s is None:
            handle._active = False
            handle._fn()
            return
        try:
            handle._fn()
        except BaseException:
            handle._active = False
            raise
        # The next tick is scheduled after the callback, so events the callback adds for
        # the same instant run before it.
        if handle._active:
            handle._k += 1
            self._schedule_tick(handle)

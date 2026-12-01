"""Synchronous event bus: the simulation emits trace events, observers subscribe."""

from collections.abc import Callable

from netsim.core.trace import TraceEvent

Subscriber = Callable[[TraceEvent], object]


class EventBus:
    """Delivers each event to all subscribers in subscription order.

    Subscribers are observers: emitting from inside a subscriber is an error, so every
    subscriber sees events in the same order. Exceptions from subscribers propagate.
    """

    __slots__ = ("_emitting", "_entries")

    def __init__(self) -> None:
        # One 1-tuple per subscription, so the same function can subscribe twice and each
        # subscription is removed by identity.
        self._entries: tuple[tuple[Subscriber], ...] = ()
        self._emitting = False

    def subscribe(self, fn: Subscriber) -> Callable[[], None]:
        """Register ``fn`` and return a function that unsubscribes it (idempotent)."""
        entry = (fn,)
        self._entries = (*self._entries, entry)

        def unsubscribe() -> None:
            self._entries = tuple(e for e in self._entries if e is not entry)

        return unsubscribe

    def emit(self, event: TraceEvent) -> None:
        if self._emitting:
            raise RuntimeError("subscribers must not emit events (they are observers)")
        self._emitting = True
        try:
            for (fn,) in self._entries:
                fn(event)
        finally:
            self._emitting = False

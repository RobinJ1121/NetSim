from functools import partial

import pytest

from netsim.core import EventBus, Simulator, TraceEvent, TraceHasher, TraceKind


def _event(t: int) -> TraceEvent:
    return TraceEvent(t, TraceKind.FRAME_RX, "h1")


def test_subscribers_run_in_subscription_order() -> None:
    bus = EventBus()
    log: list[tuple[str, int]] = []
    bus.subscribe(lambda e: log.append(("a", e.time_ns)))
    bus.subscribe(lambda e: log.append(("b", e.time_ns)))
    bus.emit(_event(1))
    bus.emit(_event(2))
    assert log == [("a", 1), ("b", 1), ("a", 2), ("b", 2)]


def test_unsubscribe_is_per_subscription_and_idempotent() -> None:
    bus = EventBus()
    seen: list[int] = []

    def record(e: TraceEvent) -> None:
        seen.append(e.time_ns)

    first = bus.subscribe(record)
    bus.subscribe(record)
    first()
    first()
    bus.emit(_event(7))
    assert seen == [7]


def test_emit_from_subscriber_is_rejected() -> None:
    bus = EventBus()
    bus.subscribe(lambda e: bus.emit(_event(e.time_ns + 1)))
    with pytest.raises(RuntimeError, match="observers"):
        bus.emit(_event(0))


def test_subscriber_exception_propagates_and_bus_recovers() -> None:
    bus = EventBus()
    calls: list[int] = []

    def flaky(e: TraceEvent) -> None:
        calls.append(e.time_ns)
        if e.time_ns == 0:
            raise ValueError("boom")

    bus.subscribe(flaky)
    with pytest.raises(ValueError, match="boom"):
        bus.emit(_event(0))
    bus.emit(_event(1))
    assert calls == [0, 1]


def _run_workload(seed: int) -> str:
    """Random workload whose events depend on the seed; returns the trace hash."""
    sim = Simulator(seed=seed)
    hasher = TraceHasher()
    sim.bus.subscribe(hasher)
    rng = sim.rng_for("test", "workload")

    def spawn(name: str) -> None:
        value = sim.rng.randrange(2**32)
        sim.bus.emit(TraceEvent(sim.now, TraceKind.SERVICE_RX, name, data={"value": value}))
        if hasher.count < 200:
            sim.after(rng.randrange(0, 1_000), partial(spawn, f"{name}+"))

    def tick() -> None:
        sim.bus.emit(TraceEvent(sim.now, TraceKind.FRAME_TX, "ticker", frame=rng.randbytes(8)))

    for i in range(5):
        sim.at(rng.randrange(0, 100), partial(spawn, f"r{i}"))
    sim.every(1 / 3000, tick, until_ns=50_000)
    sim.run(until_ns=1_000_000)
    assert hasher.count > 200
    return hasher.hexdigest()


def test_same_seed_gives_same_trace_hash() -> None:
    assert _run_workload(42) == _run_workload(42)
    assert _run_workload(42) != _run_workload(43)

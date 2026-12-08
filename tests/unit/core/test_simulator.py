from functools import partial

import pytest
from hypothesis import given
from hypothesis import strategies as st

from netsim.core import NS_PER_SECOND, Simulator, periodic_time


def test_events_run_in_time_order() -> None:
    sim = Simulator(seed=1)
    log: list[tuple[int, str]] = []
    sim.at(30, lambda: log.append((sim.now, "c")))
    sim.at(10, lambda: log.append((sim.now, "a")))
    sim.after(20, lambda: log.append((sim.now, "b")))
    assert sim.run() == 3
    assert log == [(10, "a"), (20, "b"), (30, "c")]


def test_same_instant_runs_in_scheduling_order() -> None:
    sim = Simulator(seed=1)
    log: list[str] = []
    for name in "abcde":
        sim.at(5, partial(log.append, name))
    sim.run()
    assert log == list("abcde")


@given(st.lists(st.integers(min_value=0, max_value=50), max_size=60))
def test_order_equals_stable_sort_by_time(times: list[int]) -> None:
    sim = Simulator(seed=1)
    log: list[int] = []
    for i, t in enumerate(times):
        sim.at(t, partial(log.append, i))
    sim.run()
    assert log == sorted(range(len(times)), key=lambda i: times[i])


def test_callback_can_schedule_at_current_instant() -> None:
    sim = Simulator(seed=1)
    log: list[str] = []
    sim.at(10, lambda: sim.after(0, lambda: log.append("inner")))
    sim.at(10, lambda: log.append("outer"))
    sim.run()
    assert log == ["outer", "inner"]
    assert sim.now == 10


def test_scheduling_in_the_past_is_rejected() -> None:
    sim = Simulator(seed=1)
    sim.run(until_ns=100)
    with pytest.raises(ValueError, match="past"):
        sim.at(99, lambda: None)
    with pytest.raises(ValueError, match="non-negative"):
        sim.after(-1, lambda: None)


def test_cancel_before_firing() -> None:
    sim = Simulator(seed=1)
    log: list[str] = []
    handle = sim.at(10, lambda: log.append("x"))
    handle.cancel()
    handle.cancel()
    assert not handle.active
    assert sim.run() == 0
    assert log == []


def test_one_shot_is_inactive_after_firing() -> None:
    sim = Simulator(seed=1)
    handle = sim.after(1, lambda: None)
    assert handle.active
    sim.run()
    assert not handle.active


def test_run_until_is_inclusive_and_advances_clock() -> None:
    sim = Simulator(seed=1)
    log: list[int] = []
    for t in (50, 100, 101):
        sim.at(t, lambda: log.append(sim.now))
    assert sim.run(until_ns=100) == 2
    assert log == [50, 100]
    assert sim.now == 100
    assert sim.run(until_ns=500) == 1
    assert sim.now == 500


def test_run_until_advances_clock_on_empty_queue() -> None:
    sim = Simulator(seed=1)
    assert sim.run(until_ns=1_000) == 0
    assert sim.now == 1_000
    with pytest.raises(ValueError, match="before now"):
        sim.run(until_ns=999)


def test_stop_and_max_events_keep_clock_at_last_event() -> None:
    sim = Simulator(seed=1)
    sim.at(10, sim.stop)
    sim.at(20, lambda: None)
    sim.at(30, lambda: None)
    assert sim.run(until_ns=1_000) == 1
    assert sim.now == 10
    assert sim.run(until_ns=1_000, max_events=1) == 1
    assert sim.now == 20
    assert sim.step()
    assert sim.now == 30
    assert not sim.step()


def test_run_is_not_reentrant() -> None:
    sim = Simulator(seed=1)
    sim.at(1, sim.run)
    with pytest.raises(RuntimeError, match="inside a callback"):
        sim.run()


def test_every_ticks_from_k_1_with_inclusive_until() -> None:
    sim = Simulator(seed=1)
    ticks: list[int] = []
    handle = sim.every(0.25, lambda: ticks.append(sim.now), until_ns=NS_PER_SECOND)
    sim.run()
    assert ticks == [250_000_000, 500_000_000, 750_000_000, 1_000_000_000]
    assert not handle.active


def test_every_with_start_in_the_future() -> None:
    sim = Simulator(seed=1)
    ticks: list[int] = []
    sim.every(1e-6, lambda: ticks.append(sim.now), start_ns=5_000, until_ns=8_000)
    sim.run()
    assert ticks == [6_000, 7_000, 8_000]


@pytest.mark.parametrize("bad", [0.0, -1.0, 1e-10, float("nan")])
def test_every_rejects_sub_nanosecond_interval(bad: float) -> None:
    with pytest.raises(ValueError, match="at least 1 ns"):
        Simulator(seed=1).every(bad, lambda: None)


def test_every_can_cancel_itself() -> None:
    sim = Simulator(seed=1)
    ticks: list[int] = []

    def tick() -> None:
        ticks.append(sim.now)
        if len(ticks) == 3:
            handle.cancel()

    handle = sim.every(1e-6, tick)
    sim.run(until_ns=NS_PER_SECOND)
    assert ticks == [1_000, 2_000, 3_000]


def test_next_tick_is_scheduled_after_the_callback() -> None:
    sim = Simulator(seed=1)
    log: list[str] = []

    def tick() -> None:
        log.append(f"tick@{sim.now}")
        if sim.now == 1_000:
            sim.at(2_000, lambda: log.append("other@2000"))

    sim.every(1e-6, tick, until_ns=2_000)
    sim.run()
    assert log == ["tick@1000", "other@2000", "tick@2000"]


def test_failing_periodic_callback_deactivates_timer() -> None:
    sim = Simulator(seed=1)

    def boom() -> None:
        raise ZeroDivisionError

    handle = sim.every(1e-6, boom)
    with pytest.raises(ZeroDivisionError):
        sim.run()
    assert not handle.active
    assert sim.run(until_ns=NS_PER_SECOND) == 0


def test_timer_has_no_drift_at_3000_pps() -> None:
    sim = Simulator(seed=1)
    interval = 1 / 3000
    ticks: list[int] = []
    sim.every(interval, lambda: ticks.append(sim.now), until_ns=NS_PER_SECOND)
    sim.run()
    assert len(ticks) == 3000
    assert ticks == [periodic_time(0, k, interval) for k in range(1, 3001)]
    assert ticks[-1] == 1_000_000_000
    # Adding the rounded period (333_333 ns) up would end 1 µs early.
    assert 3000 * round(interval * NS_PER_SECOND) == 999_999_000


def test_run_until_idle_keeps_clock_at_last_event() -> None:
    sim = Simulator(seed=1)
    sim.at(10, lambda: sim.after(5, lambda: None))
    late = sim.at(500, lambda: None)
    late.cancel()  # a cancelled timer is not a pending event
    assert sim.run_until_idle(until_ns=1_000, max_events=2) is None  # exactly the last allowed event
    assert sim.now == 15


def test_run_until_idle_time_cap_advances_clock() -> None:
    sim = Simulator(seed=1)
    ticks: list[int] = []
    sim.every(1e-6, lambda: ticks.append(sim.now))
    assert sim.run_until_idle(until_ns=3_000, max_events=100) == "time"
    assert (ticks, sim.now) == ([1_000, 2_000, 3_000], 3_000)


def test_run_until_idle_event_cap_keeps_clock_at_last_event() -> None:
    sim = Simulator(seed=1)
    sim.every(1e-6, lambda: None)
    assert sim.run_until_idle(until_ns=10**9, max_events=4) == "events"
    assert sim.now == 4_000

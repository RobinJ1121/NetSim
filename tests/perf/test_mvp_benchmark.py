"""Benchmark (ARCHITECTURE §10.2): events per second of the full MVP run.

Reuses the run of the acceptance test when both run in one session. Only a loose floor is
asserted so slow CI runners do not fail; the measured value is in the test report
(`record_property`) and printed with `pytest -s`.
"""

from collections.abc import Callable

import pytest

from helpers.mvp import full_mvp_run

pytestmark = pytest.mark.slow

MIN_EVENTS_PER_SECOND = 10_000


def test_mvp_events_per_second(record_property: Callable[[str, object], None]) -> None:
    run = full_mvp_run()
    rate = run.result.events / run.seconds
    record_property("events", run.result.events)
    record_property("seconds", round(run.seconds, 3))
    record_property("events_per_second", round(rate))
    print(f"MVP: {run.result.events} events in {run.seconds:.2f} s = {rate:,.0f} events/s")
    assert rate > MIN_EVENTS_PER_SECOND

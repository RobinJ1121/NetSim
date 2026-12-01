"""Simulation time: integer nanoseconds internally, seconds at the API boundary."""

import math

NS_PER_SECOND = 1_000_000_000


def seconds_to_ns(seconds: float) -> int:
    """Convert a non-negative duration or instant in seconds to integer nanoseconds."""
    if not math.isfinite(seconds) or seconds < 0:
        raise ValueError(f"time must be a finite, non-negative number of seconds, got {seconds!r}")
    return round(seconds * NS_PER_SECOND)


def ns_to_seconds(ns: int) -> float:
    """Convert integer nanoseconds to seconds (for display and the SDK, never for scheduling)."""
    return ns / NS_PER_SECOND

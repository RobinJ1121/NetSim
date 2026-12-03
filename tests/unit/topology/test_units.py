import pytest
from hypothesis import given
from hypothesis import strategies as st

from netsim.topology import format_bandwidth, format_duration, parse_bandwidth, parse_duration


@pytest.mark.parametrize(
    ("text", "ns"),
    [
        ("20s", 20 * 10**9),
        ("1ms", 10**6),
        ("0.5ms", 500_000),
        ("0.1ms", 100_000),
        (" 250 us ", 250_000),
        ("0s", 0),
    ],
)
def test_parse_duration(text: str, ns: int) -> None:
    assert parse_duration(text) == ns


@pytest.mark.parametrize(
    ("text", "bps"), [("100Mbps", 10**8), ("1Gbps", 10**9), ("1.5Gbps", 1_500_000_000), ("64kbps", 64_000)]
)
def test_parse_bandwidth(text: str, bps: int) -> None:
    assert parse_bandwidth(text) == bps


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("20", "with a unit"),
        (20, "with a unit"),
        (2.5, "with a unit"),
        ("-1s", "with a unit"),
        ("1 sec", "with a unit"),
        ("1.5ns", "not a whole number of ns"),
    ],
)
def test_invalid_durations(value: object, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        parse_duration(value)


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("100mbps", "with a unit"),
        ("100Mbit", "with a unit"),
        ("0bps", "greater than zero"),
        ("0.5bps", "whole"),
    ],
)
def test_invalid_bandwidths(value: object, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        parse_bandwidth(value)


def test_format_uses_the_largest_exact_unit() -> None:
    assert [format_duration(n) for n in (0, 500_000, 1_500_000, 20 * 10**9)] == [
        "0s",
        "500us",
        "1500us",
        "20s",
    ]
    assert [format_bandwidth(n) for n in (10**9, 1_500_000_000, 1)] == ["1Gbps", "1500Mbps", "1bps"]


@given(st.integers(min_value=0, max_value=10**15))
def test_duration_roundtrip(ns: int) -> None:
    assert parse_duration(format_duration(ns)) == ns


@given(st.integers(min_value=1, max_value=10**12))
def test_bandwidth_roundtrip(bps: int) -> None:
    assert parse_bandwidth(format_bandwidth(bps)) == bps

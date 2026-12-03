import pytest

from netsim.core import TraceEvent, TraceKind, TraceValue
from netsim.traffic import FlowStats, FlowSummary, percentile

MS = 1_000_000


@pytest.mark.parametrize(
    ("values", "p", "expected"),
    [
        ([], 50, None),
        ([7], 50, 7),
        ([7], 95, 7),
        ([1, 2, 3, 4], 50, 2),
        ([4, 3, 2, 1], 95, 4),
        (list(range(1, 101)), 95, 95),
        (list(range(1, 101)), 100, 100),
        (list(range(1, 21)), 95, 19),
    ],
)
def test_nearest_rank_percentile(values: list[int], p: int, expected: int | None) -> None:
    assert percentile(values, p) == expected


def test_percentile_range() -> None:
    with pytest.raises(ValueError, match=r"1\.\.100"):
        percentile([1], 0)


def tx(time_ms: int, seq: int, flow: str = "web", timeout_ms: int = 100) -> TraceEvent:
    data: dict[str, TraceValue] = {"flow": flow, "seq": seq, "timeout_ns": timeout_ms * MS}
    return TraceEvent(time_ms * MS, TraceKind.FLOW_TX, "client", data=data)


def rx(time_ms: int, seq: int, rtt_ms: int, flow: str = "web") -> TraceEvent:
    return TraceEvent(
        time_ms * MS, TraceKind.FLOW_RX, "client", data={"flow": flow, "seq": seq, "rtt_ns": rtt_ms * MS}
    )


def test_classification() -> None:
    stats = FlowStats()
    events = [
        tx(0, 0), rx(10, 0, 10),  # answered
        tx(20, 1), rx(30, 1, 10), rx(31, 1, 11),  # answered once despite a duplicate reply
        tx(40, 2), rx(200, 2, 160),  # late
        tx(60, 3),  # lost: timeout over at 160 ms
        tx(250, 4),  # pending at 300 ms
        tx(0, 0, flow="other"),
        TraceEvent(0, TraceKind.DROP, "fw1", data={"reason": "acl_deny"}),  # ignored
    ]  # fmt: skip
    for event in events:
        stats.observe(event)
    summary = stats.summary("web", now_ns=300 * MS)
    assert summary == FlowSummary(
        sent=5, answered=2, late=1, lost=1, pending=1, rtt_p50_ns=10 * MS, rtt_p95_ns=10 * MS
    )
    assert summary.availability == 0.5
    assert stats.flows == ["other", "web"]


def test_windows_and_empty_results() -> None:
    stats = FlowStats()
    for event in [tx(0, 0), rx(5, 0, 5), tx(100, 1), tx(200, 2), rx(207, 2, 7)]:
        stats.observe(event)
    during = stats.summary("web", now_ns=1000 * MS, start_ns=50 * MS, end_ns=200 * MS)
    assert (during.sent, during.answered, during.lost, during.availability) == (1, 0, 1, 0.0)
    after = stats.summary("web", now_ns=1000 * MS, start_ns=200 * MS)
    assert (after.sent, after.answered, after.rtt_p50_ns) == (1, 1, 7 * MS)
    nothing = stats.summary("missing", now_ns=0)
    assert (nothing.sent, nothing.availability, nothing.rtt_p95_ns) == (0, None, None)
    only_pending = stats.summary("web", now_ns=201 * MS, start_ns=150 * MS)
    assert only_pending.availability == 1.0  # seq 2 already answered; nothing pending

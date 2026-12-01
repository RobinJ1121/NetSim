import hashlib
import io
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from netsim.core import JsonlTraceWriter, TraceEvent, TraceHasher, TraceKind, trace_header

GOLDEN_EVENTS = [
    TraceEvent(
        0,
        TraceKind.FRAME_TX,
        "h1",
        label="legit:web",
        trace_id=1,
        frame=bytes(range(6)),
        data={"iface": "eth0"},
    ),
    TraceEvent(
        1500,
        TraceKind.DROP,
        "fw1",
        label="attack:flood1",
        trace_id=2,
        cause=1,
        data={"reason": "acl_deny", "len": 60, "spoofed": True},
    ),
]


def _hash(events: list[TraceEvent]) -> str:
    hasher = TraceHasher()
    for event in events:
        hasher(event)
    return hasher.hexdigest()


def test_canonical_json_is_sorted_compact_and_omits_none() -> None:
    assert GOLDEN_EVENTS[1].to_json() == (
        '{"cause":1,"data":{"len":60,"reason":"acl_deny","spoofed":true},'
        '"kind":"drop","label":"attack:flood1","node":"fw1","time_ns":1500,"trace_id":2}'
    )
    assert TraceEvent(5, TraceKind.DEVICE_CRASH, "r1").to_json() == (
        '{"kind":"device_crash","node":"r1","time_ns":5}'
    )


def test_golden_trace_hash() -> None:
    # Pinned: a change here means the canonical trace format changed.
    assert _hash(GOLDEN_EVENTS) == "a9b7882d85e7ec413232c429330cfa95ccde9bc8890ffd977e69422c303c1263"


def test_hash_detects_changed_field_bytes_and_order() -> None:
    base = _hash(GOLDEN_EVENTS)
    first, second = GOLDEN_EVENTS
    assert _hash([first, second]) == base
    assert _hash([second, first]) != base
    assert (
        _hash([TraceEvent(1, first.kind, first.node, first.label, 1, None, first.frame, first.data), second])
        != base
    )
    assert (
        _hash([TraceEvent(0, first.kind, first.node, first.label, 1, None, b"\x00", first.data), second])
        != base
    )
    assert _hash(GOLDEN_EVENTS[:1]) != base


@pytest.mark.parametrize("bad", [1.5, 0.0, [1], {"a": 1}, None])
def test_non_exact_data_values_are_rejected(bad: Any) -> None:
    event = TraceEvent(0, TraceKind.DROP, "h1", data={"x": bad})
    with pytest.raises(TypeError, match="str, int or bool"):
        event.to_json()


def test_float_time_is_rejected() -> None:
    with pytest.raises(TypeError, match="time_ns"):
        TraceEvent(1.0, TraceKind.DROP, "h1").to_json()  # type: ignore[arg-type]


events = st.builds(
    TraceEvent,
    time_ns=st.integers(min_value=0, max_value=2**63),
    kind=st.sampled_from(TraceKind),
    node=st.text(max_size=8),
    label=st.none() | st.text(max_size=12),
    trace_id=st.none() | st.integers(min_value=0, max_value=2**40),
    cause=st.none() | st.integers(min_value=0, max_value=2**40),
    frame=st.none() | st.binary(max_size=64),
    data=st.dictionaries(
        st.text(max_size=6), st.text(max_size=6) | st.integers() | st.booleans(), max_size=4
    ),
)


@given(events)
def test_json_roundtrip(event: TraceEvent) -> None:
    assert TraceEvent.from_json(event.to_json()) == event


def test_jsonl_writer_header_lines_and_hash() -> None:
    buf = io.StringIO()
    writer = JsonlTraceWriter(buf)
    for event in GOLDEN_EVENTS:
        writer(event)
    header, body = buf.getvalue().split("\n", 1)
    assert header == trace_header() == '{"format":"netsim-trace","version":1}'
    lines = body.splitlines()
    assert [TraceEvent.from_json(line) for line in lines] == GOLDEN_EVENTS
    assert hashlib.sha256(body.encode("ascii")).hexdigest() == _hash(GOLDEN_EVENTS)


def test_hasher_counts_events() -> None:
    hasher = TraceHasher()
    for event in GOLDEN_EVENTS:
        hasher(event)
    assert hasher.count == 2

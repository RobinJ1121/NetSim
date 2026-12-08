from netsim.core import TraceEvent, TraceKind, TraceValue
from netsim.replay import Port, Replay


def event(
    kind: TraceKind, node: str, trace_id: int, cause: int | None = None, **data: TraceValue
) -> TraceEvent:
    frame = b"\x00" * 14 if kind == TraceKind.FRAME_TX else None
    return TraceEvent(0, kind, node, trace_id=trace_id, cause=cause, frame=frame, data=data)


ACTION = event(TraceKind.ACTION, "h1", 1, id="a", type="ping", dst="10.0.0.9")


def test_only_the_first_drop_ends_a_hop() -> None:
    replay = Replay(
        [
            ACTION,
            event(TraceKind.FRAME_TX, "h1", 2, 1, iface="eth0"),
            event(TraceKind.FRAME_RX, "r1", 2, iface="eth0"),
            event(TraceKind.DROP, "r1", 2, reason="ttl_exceeded"),
            event(TraceKind.DROP, "r1", 2, reason="arp_timeout"),  # its ICMP error, seconds later
        ]
    )
    [hop] = replay.path("a")
    assert (hop.src, hop.dst, hop.rx_index, hop.drop_index, hop.drop_reason) == (
        Port("h1", "eth0"),
        Port("r1", "eth0"),
        2,
        3,
        "ttl_exceeded",
    )
    assert [hop.state_at(k) for k in (2, 3, 4, 5)] == ["in_flight", "received", "dropped", "dropped"]


def test_parse_error_and_drops_before_the_wire() -> None:
    replay = Replay(
        [
            ACTION,
            event(TraceKind.FRAME_TX, "h1", 2, 1, iface="eth0"),
            event(TraceKind.DROP, "h1", 3, 1, reason="queue_full", iface="eth0"),
            event(TraceKind.FRAME_RX, "h2", 2, iface="eth0"),
            event(TraceKind.PARSE_ERROR, "h2", 2, iface="eth0", layer="ipv4", offset=14, detail="short"),
            event(TraceKind.FRAME_TX, "h9", 7, iface="eth0"),  # not caused by the action
        ]
    )
    sent, queued = replay.path("a")
    assert (sent.drop_reason, sent.state_at(len(replay))) == ("parse_error", "dropped")
    assert (queued.src, queued.frame, queued.dst, queued.start_index) == (Port("h1", "eth0"), None, None, 2)
    assert queued.drop_reason == "queue_full"
    assert [h.trace_id for h in replay.hops_at("a", 2)] == [2]

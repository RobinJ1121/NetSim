from ipaddress import IPv4Interface

import pytest

from netsim.core import Simulator, TraceEvent, TraceHasher, TraceKind
from netsim.net import INFRA, FrameContext, Interface, Link
from netsim.packets import MacAddress

MBPS_100 = 100_000_000
LATENCY = 5_000


def _setup(
    *, queue_capacity: int = 64, mtu: int = 1500, latency_ns: int = LATENCY
) -> tuple[Simulator, FrameContext, Interface, Interface, list[TraceEvent]]:
    sim = Simulator(seed=1)
    events: list[TraceEvent] = []
    sim.bus.subscribe(events.append)
    ctx = FrameContext(sim)
    a = Interface(
        ctx, "h1", "eth0", MacAddress.parse("02:00:00:00:00:01"), queue_capacity=queue_capacity, mtu=mtu
    )
    b = Interface(ctx, "h2", "eth0", MacAddress.parse("02:00:00:00:00:02"), ip=IPv4Interface("10.0.0.2/24"))
    Link(a, b, bandwidth_bps=MBPS_100, latency_ns=latency_ns)
    return sim, ctx, a, b, events


def _kinds(events: list[TraceEvent]) -> list[tuple[int, str, str, int | None]]:
    return [(e.time_ns, e.kind, e.node, e.trace_id) for e in events]


def test_serialization_plus_latency() -> None:
    sim, _, a, b, events = _setup()
    received: list[tuple[int, str, bytes]] = []
    b.receiver = lambda iface, frame: received.append((sim.now, iface, frame))
    assert a.send(bytes(1514))
    sim.run()
    # 1514 bytes at 100 Mbit/s = 121 120 ns, plus 5 000 ns latency.
    assert received == [(126_120, "eth0", bytes(1514))]
    assert _kinds(events) == [(0, "frame_tx", "h1", 1), (126_120, "frame_rx", "h2", 1)]
    assert events[0].frame == bytes(1514)
    assert events[0].data == {"iface": "eth0"}


def test_serialization_rounds_in_integers() -> None:
    _, _, a, _, _ = _setup()
    assert a.link is not None
    assert a.link.serialization_ns(1500) == 120_000
    slow = Link(
        Interface(a.ctx, "x", "e0", MacAddress(bytes(6))),
        Interface(a.ctx, "y", "e0", MacAddress(bytes(6))),
        bandwidth_bps=3,
        latency_ns=0,
    )
    assert slow.serialization_ns(1) == 2_666_666_667  # 8/3 s, rounded half up


def test_back_to_back_frames_queue_in_fifo_order() -> None:
    sim, _, a, b, _ = _setup(latency_ns=0)
    arrivals: list[tuple[int, bytes]] = []
    b.receiver = lambda _iface, frame: arrivals.append((sim.now, frame))
    for i in range(3):
        a.send(bytes([i]) * 125)  # 125 bytes = 10 000 ns each
    assert a.queue_len == 2
    sim.run()
    assert arrivals == [(10_000, b"\x00" * 125), (20_000, b"\x01" * 125), (30_000, b"\x02" * 125)]
    assert a.queue_len == 0


def test_queue_overflow_drops_with_queue_full() -> None:
    sim, _, a, _, events = _setup(queue_capacity=2)
    results = [a.send(bytes(100)) for _ in range(5)]
    # One frame on the wire, two waiting, two dropped.
    assert results == [True, True, True, False, False]
    drops = [e for e in events if e.kind == TraceKind.DROP]
    assert [(e.trace_id, e.data["reason"]) for e in drops] == [(4, "queue_full"), (5, "queue_full")]
    sim.run()
    assert sum(e.kind == TraceKind.FRAME_RX for e in events) == 3


def test_mtu_and_missing_link_drops() -> None:
    _, ctx, a, _, events = _setup(mtu=100)
    assert a.send(bytes(114))
    assert not a.send(bytes(115))
    lonely = Interface(ctx, "h3", "eth0", MacAddress(bytes(6)))
    assert not lonely.send(b"x")
    drops = [(e.node, e.data["reason"]) for e in events if e.kind == TraceKind.DROP]
    assert drops == [("h1", "mtu_exceeded"), ("h3", "no_link")]


def test_full_duplex_directions_are_independent() -> None:
    sim, _, a, b, _ = _setup(latency_ns=0)
    times: dict[str, int] = {}
    a.receiver = lambda _i, _f: times.setdefault("at_a", sim.now)
    b.receiver = lambda _i, _f: times.setdefault("at_b", sim.now)
    a.send(bytes(125))
    b.send(bytes(125))
    sim.run()
    assert times == {"at_a": 10_000, "at_b": 10_000}


def test_reply_inherits_label_and_cause() -> None:
    sim, ctx, a, b, events = _setup()
    b.receiver = lambda _iface, frame: b.send(b"reply:" + frame)
    a.receiver = lambda _iface, _frame: None
    with ctx.acting_as("attack:flood1"):
        a.send(b"probe")
    a.send(b"keepalive")
    sim.run()
    tx = [(e.trace_id, e.label, e.cause, e.frame) for e in events if e.kind == TraceKind.FRAME_TX]
    assert tx == [
        (1, "attack:flood1", None, b"probe"),
        (2, INFRA, None, b"keepalive"),
        (3, "attack:flood1", 1, b"reply:probe"),
        (4, INFRA, 2, b"reply:keepalive"),
    ]


def test_receiver_gets_only_bytes() -> None:
    sim, _, a, b, _ = _setup()
    seen: list[tuple[type, type]] = []
    b.receiver = lambda iface, frame: seen.append((type(iface), type(frame)))
    a.send(b"x")
    sim.run()
    assert seen == [(str, bytes)]


def test_link_validation() -> None:
    _, ctx, a, b, _ = _setup()
    fresh = Interface(ctx, "h9", "eth0", MacAddress(bytes(6)))
    with pytest.raises(ValueError, match="already connected"):
        Link(a, fresh, bandwidth_bps=1, latency_ns=0)
    with pytest.raises(ValueError, match="two different"):
        Link(fresh, fresh, bandwidth_bps=1, latency_ns=0)
    other = Interface(ctx, "h8", "eth0", MacAddress(bytes(6)))
    with pytest.raises(ValueError, match="invalid bandwidth"):
        Link(fresh, other, bandwidth_bps=0, latency_ns=0)
    with pytest.raises(ValueError, match="invalid mtu"):
        Interface(ctx, "h7", "eth0", MacAddress(bytes(6)), mtu=0)
    assert "h1:eth0" in repr(a)
    assert b.ip == IPv4Interface("10.0.0.2/24")


def _ping_pong_hash(seed: int) -> str:
    sim = Simulator(seed=seed)
    hasher = TraceHasher()
    sim.bus.subscribe(hasher)
    ctx = FrameContext(sim)
    a = Interface(ctx, "h1", "eth0", MacAddress(bytes(6)), queue_capacity=3)
    b = Interface(ctx, "h2", "eth0", MacAddress(bytes(6)))
    Link(a, b, bandwidth_bps=MBPS_100, latency_ns=1_000)
    b.receiver = lambda _i, frame: b.send(frame[::-1])
    rng = sim.rng_for("test", "sizes")
    with ctx.acting_as("legit:flow"):
        for _ in range(10):
            a.send(rng.randbytes(rng.randrange(60, 1500)))
    sim.run()
    return hasher.hexdigest()


def test_same_seed_same_trace_hash() -> None:
    assert _ping_pong_hash(7) == _ping_pong_hash(7)
    assert _ping_pong_hash(7) != _ping_pong_hash(8)

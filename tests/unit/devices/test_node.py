import pytest

from netsim.core import Simulator, TraceEvent, TraceHasher, TraceKind
from netsim.devices import Node
from netsim.net import FrameContext, Interface, Link
from netsim.packets import MacAddress

GBPS = 1_000_000_000


class EchoNode(Node):
    """Test device: records processing times and echoes every frame back."""

    def __init__(
        self, ctx: FrameContext, *, cpu_pps: int | None, capacity: int = 2, blocked: bytes = b""
    ) -> None:
        super().__init__(ctx, "srv", cpu_pps=cpu_pps, cpu_queue_capacity=capacity)
        self.blocked = blocked
        self.processed: list[tuple[int, bytes]] = []
        self.add_interface("eth0")

    def ingress_filter(self, iface: str, frame: bytes) -> bool:
        if self.blocked and frame.startswith(self.blocked):
            self.drop("acl_deny", iface=iface)
            return False
        return True

    def process(self, iface: str, frame: bytes) -> None:
        self.processed.append((self.sim.now, frame))
        self.interfaces[iface].send(b"echo:" + frame)


def _lab(
    *, cpu_pps: int | None = 1000, capacity: int = 2, blocked: bytes = b"", seed: int = 1
) -> tuple[Simulator, FrameContext, Interface, EchoNode, list[TraceEvent]]:
    sim = Simulator(seed=seed)
    events: list[TraceEvent] = []
    sim.bus.subscribe(events.append)
    ctx = FrameContext(sim)
    node = EchoNode(ctx, cpu_pps=cpu_pps, capacity=capacity, blocked=blocked)
    client = Interface(ctx, "client", "eth0", MacAddress(bytes(6)))
    client.receiver = lambda _i, _f: None
    Link(client, node.interfaces["eth0"], bandwidth_bps=GBPS, latency_ns=0)
    return sim, ctx, client, node, events


def test_cpu_service_time_and_fifo() -> None:
    sim, _, client, node, _ = _lab(cpu_pps=1000)
    for i in range(3):
        client.send(bytes([i]))
    sim.run()
    # Frames arrive after 8 ns each; the CPU needs 1 ms per frame.
    assert node.processed == [(1_000_008, b"\x00"), (2_000_008, b"\x01"), (3_000_008, b"\x02")]


def test_cpu_queue_overflow_drops() -> None:
    sim, _, client, node, events = _lab(cpu_pps=1000, capacity=2)
    for i in range(5):
        client.send(bytes([i]))
    sim.run(until_ns=200)  # all five arrived, the first is in service
    assert node.cpu_queue_len == 2
    sim.run()
    assert [frame for _, frame in node.processed] == [b"\x00", b"\x01", b"\x02"]
    drops = [(e.node, e.trace_id, e.data["reason"]) for e in events if e.kind == TraceKind.DROP]
    assert drops == [("srv", 4, "cpu_queue_full"), ("srv", 5, "cpu_queue_full")]


def test_without_cpu_frames_are_processed_on_arrival() -> None:
    sim, _, client, node, _ = _lab(cpu_pps=None)
    client.send(b"x")
    sim.run()
    assert node.processed == [(8, b"x")]


def test_ingress_filter_runs_before_the_cpu() -> None:
    sim, _, client, node, events = _lab(cpu_pps=1000, capacity=0, blocked=b"bad")
    client.send(b"ok-1")
    for _ in range(3):
        client.send(b"bad")
    sim.run()
    assert [frame for _, frame in node.processed] == [b"ok-1"]
    reasons = [e.data["reason"] for e in events if e.kind == TraceKind.DROP]
    assert reasons == ["acl_deny", "acl_deny", "acl_deny"]  # never cpu_queue_full


def test_label_and_cause_survive_the_cpu_queue() -> None:
    sim, ctx, client, _, events = _lab(cpu_pps=1000, capacity=4)
    with ctx.acting_as("attack:flood1"):
        client.send(b"a")
    with ctx.acting_as("legit:web"):
        client.send(b"b")
    sim.run()
    replies = [
        (e.label, e.cause, e.frame) for e in events if e.kind == TraceKind.FRAME_TX and e.node == "srv"
    ]
    assert replies == [("attack:flood1", 1, b"echo:a"), ("legit:web", 2, b"echo:b")]


def test_trace_outside_processing_gets_own_trace_id_and_current_label() -> None:
    _, ctx, _, node, events = _lab()
    node.drop("spontaneous")
    with ctx.acting_as("legit:web"):
        node.drop("from_timer")
    assert [(e.trace_id, e.label, e.cause, e.data["reason"]) for e in events] == [
        (1, "infra", None, "spontaneous"),
        (2, "legit:web", None, "from_timer"),
    ]


def test_node_validation() -> None:
    sim = Simulator(seed=1)
    ctx = FrameContext(sim)
    with pytest.raises(ValueError, match="invalid cpu_pps"):
        Node(ctx, "n", cpu_pps=0)
    node = Node(ctx, "n")
    node.add_interface("eth0")
    with pytest.raises(ValueError, match="already has"):
        node.add_interface("eth0")
    with pytest.raises(NotImplementedError):
        node.process("eth0", b"")
    assert repr(node) == "Node('n', ifaces=['eth0'])"


def _hash(seed: int) -> str:
    sim, ctx, client, _, _ = _lab(cpu_pps=3000, capacity=3, seed=seed)
    hasher = TraceHasher()
    sim.bus.subscribe(hasher)
    rng = sim.rng_for("test", "burst")
    with ctx.acting_as("legit:burst"):
        for _ in range(8):
            client.send(rng.randbytes(rng.randrange(1, 64)))
    sim.run()
    return hasher.hexdigest()


def test_same_seed_same_trace_hash() -> None:
    assert _hash(5) == _hash(5)
    assert _hash(5) != _hash(6)

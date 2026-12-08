import pytest

from netsim.core import Simulator, TraceEvent, TraceKind
from netsim.devices import Hub
from netsim.net import FrameContext, Interface, Link
from netsim.packets import Ethernet, MacAddress

GBPS = 1_000_000_000
MAC = {name: MacAddress.parse(f"02:00:00:00:00:0{i}") for i, name in enumerate(["h1", "h2", "h3"], start=1)}


class Lab:
    """Three endpoints on hub ports p1..p3, p4 without a link; records raw frames per endpoint."""

    def __init__(self) -> None:
        self.sim = Simulator(seed=3)
        self.events: list[TraceEvent] = []
        self.sim.bus.subscribe(self.events.append)
        self.ctx = FrameContext(self.sim)
        self.hub = Hub(self.ctx, "hub1", ports=4)
        self.hosts: dict[str, Interface] = {}
        self.received: list[tuple[str, bytes]] = []
        for i, name in enumerate(["h1", "h2", "h3"], start=1):
            iface = Interface(self.ctx, name, "eth0", MAC[name])
            iface.receiver = lambda _i, frame, n=name: self.received.append((n, frame))
            Link(iface, self.hub.interfaces[f"p{i}"], bandwidth_bps=GBPS, latency_ns=0)
            self.hosts[name] = iface

    def send(self, src: str, frame: bytes) -> list[tuple[str, bytes]]:
        self.received.clear()
        self.hosts[src].send(frame)
        self.sim.run()
        return sorted(self.received)


def test_unicast_is_repeated_to_every_other_linked_port_every_time() -> None:
    lab = Lab()
    to_h2 = Ethernet(MAC["h2"], MAC["h1"], 0x88B5, b"1").pack()
    back = Ethernet(MAC["h1"], MAC["h2"], 0x88B5, b"2").pack()
    assert lab.send("h1", to_h2) == [("h2", to_h2), ("h3", to_h2)]
    # No learning: the reply and a repeated request are still sent everywhere.
    assert lab.send("h2", back) == [("h1", back), ("h3", back)]
    assert lab.send("h1", to_h2) == [("h2", to_h2), ("h3", to_h2)]
    hub_tx = [e.data["iface"] for e in lab.events if e.kind == TraceKind.FRAME_TX and e.node == "hub1"]
    assert hub_tx == ["p2", "p3", "p1", "p3", "p2", "p3"]  # never p4, which has no link


def test_malformed_bytes_are_repeated_without_parsing() -> None:
    lab = Lab()
    garbage = b"\xff" * 5  # far too short for an Ethernet header
    assert lab.send("h3", garbage) == [("h1", garbage), ("h2", garbage)]
    assert {e.kind for e in lab.events if e.node == "hub1"} == {TraceKind.FRAME_RX, TraceKind.FRAME_TX}


def test_hub_has_no_cpu_queue() -> None:
    lab = Lab()
    assert lab.hub.cpu_pps is None
    for i in range(3):
        lab.send("h1", Ethernet(MAC["h2"], MAC["h1"], 0x88B5, bytes([i])).pack())
    hub = [(e.kind, e.time_ns) for e in lab.events if e.node == "hub1"]
    rx = [t for kind, t in hub if kind == TraceKind.FRAME_RX]
    tx = [t for kind, t in hub if kind == TraceKind.FRAME_TX]
    assert tx == [t for t in rx for _ in range(2)]  # repeated at the instant of reception


def test_invalid_port_count() -> None:
    with pytest.raises(ValueError, match="invalid port count 0"):
        Hub(FrameContext(Simulator(seed=1)), "hub1", ports=0)

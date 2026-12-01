import pytest

from netsim.core import NS_PER_SECOND, Simulator, TraceEvent, TraceKind
from netsim.devices import Switch, derive_mac
from netsim.net import FrameContext, Interface, Link
from netsim.packets import BROADCAST, Ethernet, MacAddress

GBPS = 1_000_000_000
MAC = {name: MacAddress.parse(f"02:00:00:00:00:0{i}") for i, name in enumerate(["h1", "h2", "h3"], start=1)}


class Lab:
    """Three endpoints on switch ports p1..p3; records which endpoint received which payload."""

    def __init__(self, *, mac_aging_ns: int = 300 * NS_PER_SECOND) -> None:
        self.sim = Simulator(seed=3)
        self.events: list[TraceEvent] = []
        self.sim.bus.subscribe(self.events.append)
        self.ctx = FrameContext(self.sim)
        self.sw = Switch(self.ctx, "sw1", ports=4, mac_aging_ns=mac_aging_ns)
        self.hosts: dict[str, Interface] = {}
        self.received: list[tuple[str, bytes]] = []
        for i, name in enumerate(["h1", "h2", "h3"], start=1):
            iface = Interface(self.ctx, name, "eth0", MAC[name])
            iface.receiver = lambda _i, frame, n=name: self.received.append(
                (n, Ethernet.unpack(frame).payload)
            )
            Link(iface, self.sw.interfaces[f"p{i}"], bandwidth_bps=GBPS, latency_ns=0)
            self.hosts[name] = iface

    def send(self, src: str, dst: MacAddress, payload: bytes) -> list[tuple[str, bytes]]:
        self.received.clear()
        self.hosts[src].send(Ethernet(dst, MAC[src], 0x88B5, payload).pack())
        self.sim.run()
        return sorted(self.received)


def test_golden_mac_learning() -> None:
    lab = Lab()
    # Unknown destination: flooded to every other connected port (p4 has no link).
    assert lab.send("h1", MAC["h2"], b"1") == [("h2", b"1"), ("h3", b"1")]
    assert lab.sw.mac_table == {MAC["h1"]: "p1"}
    # h1 was learned: the reply goes only to h1.
    assert lab.send("h2", MAC["h1"], b"2") == [("h1", b"2")]
    assert lab.sw.mac_table == {MAC["h1"]: "p1", MAC["h2"]: "p2"}
    # Now h2 is known as well: no more flooding.
    assert lab.send("h1", MAC["h2"], b"3") == [("h2", b"3")]
    assert not any(e.kind == TraceKind.DROP for e in lab.events)


def test_broadcast_is_always_flooded_and_not_learned_as_source() -> None:
    lab = Lab()
    lab.send("h2", MAC["h1"], b"learn")
    assert lab.send("h1", BROADCAST, b"b") == [("h2", b"b"), ("h3", b"b")]
    lab.received.clear()
    lab.hosts["h3"].send(Ethernet(MAC["h1"], BROADCAST, 0x88B5, b"x").pack())
    lab.sim.run()
    assert BROADCAST not in lab.sw.mac_table


def test_destination_on_ingress_port_is_filtered() -> None:
    lab = Lab()
    lab.send("h1", MAC["h2"], b"learn h1")
    assert lab.send("h1", MAC["h1"], b"loop") == []
    drops = [e.data for e in lab.events if e.kind == TraceKind.DROP]
    assert drops == [{"reason": "same_port", "iface": "p1"}]


def test_mac_entries_age_out() -> None:
    lab = Lab(mac_aging_ns=NS_PER_SECOND)
    lab.send("h1", MAC["h2"], b"learn")
    # The clock is now at the last delivery; aging counts from the frame's arrival at the switch.
    learned_at = next(e.time_ns for e in lab.events if e.kind == TraceKind.FRAME_RX and e.node == "sw1")
    lab.sim.run(until_ns=learned_at + NS_PER_SECOND)
    assert lab.sw.mac_table == {MAC["h1"]: "p1"}
    lab.sim.run(until_ns=learned_at + NS_PER_SECOND + 1)
    assert lab.sw.mac_table == {}
    assert lab.send("h2", MAC["h1"], b"flood again") == [("h1", b"flood again"), ("h3", b"flood again")]


def test_invalid_frame_is_a_parse_error() -> None:
    lab = Lab()
    lab.hosts["h1"].send(b"short")
    lab.sim.run()
    errors = [e for e in lab.events if e.kind == TraceKind.PARSE_ERROR]
    assert len(errors) == 1
    assert (errors[0].node, errors[0].data["layer"], errors[0].data["iface"]) == ("sw1", "ethernet", "p1")
    assert lab.received == []


def test_forwarded_frames_inherit_label_and_cause() -> None:
    lab = Lab()
    with lab.ctx.acting_as("legit:web"):
        lab.send("h1", MAC["h2"], b"x")
    tx = [(e.node, e.trace_id, e.label, e.cause) for e in lab.events if e.kind == TraceKind.FRAME_TX]
    assert tx == [("h1", 1, "legit:web", None), ("sw1", 2, "legit:web", 1), ("sw1", 3, "legit:web", 1)]


def test_derived_macs_are_deterministic_unicast_and_local() -> None:
    mac = derive_mac(42, "sw1", "p1")
    assert mac == derive_mac(42, "sw1", "p1")
    assert mac != derive_mac(42, "sw1", "p2")
    assert not mac.is_multicast
    assert mac.packed[0] & 0x02
    sim = Simulator(seed=42)
    assert Switch(FrameContext(sim), "sw1").interfaces["p1"].mac == mac
    with pytest.raises(ValueError, match="invalid port count"):
        Switch(FrameContext(sim), "sw2", ports=0)

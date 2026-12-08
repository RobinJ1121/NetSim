from ipaddress import IPv4Address, IPv4Interface

from netsim.core import NS_PER_SECOND, Simulator, TraceEvent, TraceKind
from netsim.devices import Node
from netsim.net import FrameContext, Interface, Link
from netsim.packets import ARP, ArpOp, IPv4, MacAddress, parse_frame
from netsim.stack import Arp

A = IPv4Address("10.0.0.1")
B = IPv4Address("10.0.0.2")
GBPS = 1_000_000_000


class ArpNode(Node):
    """Test device: ARP plus a log of received IPv4 payloads."""

    def __init__(self, ctx: FrameContext, name: str, ip: str) -> None:
        super().__init__(ctx, name)
        self.arp = Arp(self)
        self.eth0 = self.add_interface("eth0", ip=IPv4Interface(ip))
        self.ip_received: list[bytes] = []

    def process(self, iface: str, frame: bytes) -> None:
        parsed = parse_frame(frame)
        if parsed.arp is not None:
            self.arp.handle(self.interfaces[iface], parsed.arp)
        elif parsed.ip is not None:
            self.ip_received.append(parsed.ip.payload)


def _packet(payload: bytes) -> bytes:
    return IPv4(A, B, 253, payload).pack()


class Lab:
    def __init__(self, *, peer: bool = True) -> None:
        self.sim = Simulator(seed=1)
        self.events: list[TraceEvent] = []
        self.sim.bus.subscribe(self.events.append)
        self.ctx = FrameContext(self.sim)
        self.a = ArpNode(self.ctx, "a", "10.0.0.1/24")
        if peer:
            self.b: ArpNode | None = ArpNode(self.ctx, "b", "10.0.0.2/24")
            other = self.b.eth0
        else:
            self.b = None
            other = Interface(self.ctx, "silent", "eth0", MacAddress(bytes(6)))  # never answers
        Link(self.a.eth0, other, bandwidth_bps=GBPS, latency_ns=1_000)

    def send(self, payload: bytes, label: str) -> None:
        with self.ctx.acting_as(label):
            self.a.arp.send_ip(self.a.eth0, B, _packet(payload))

    def tx(self) -> list[tuple[str, int | None, str | None, int | None, str]]:
        out = []
        for e in self.events:
            if e.kind == TraceKind.FRAME_TX:
                assert e.frame is not None
                kind = "arp" if parse_frame(e.frame).arp is not None else "ip"
                out.append((e.node, e.trace_id, e.label, e.cause, kind))
        return out

    def drops(self) -> list[tuple[int, str | None, object]]:
        return [(e.time_ns, e.label, e.data["reason"]) for e in self.events if e.kind == TraceKind.DROP]


def test_resolution_releases_waiting_packets_with_their_own_labels() -> None:
    lab = Lab()
    lab.send(b"p1", "legit:web")
    lab.send(b"p2", "attack:flood1")
    lab.sim.run()
    assert lab.b is not None
    assert lab.b.ip_received == [b"p1", b"p2"]
    assert lab.tx() == [
        ("a", 1, "legit:web", None, "arp"),  # request, triggered by p1
        ("b", 2, "legit:web", 1, "arp"),  # reply, caused by the request
        ("a", 3, "legit:web", None, "ip"),  # p1 keeps its own label, not the reply's cause
        ("a", 4, "attack:flood1", None, "ip"),
    ]
    assert lab.a.arp.lookup("eth0", B) == lab.b.eth0.mac
    assert lab.b.arp.lookup("eth0", A) == lab.a.eth0.mac  # learned from the request for us


def test_cached_entry_is_used_directly_and_expires() -> None:
    lab = Lab()
    lab.send(b"p1", "legit:web")
    lab.sim.run()
    lab.events.clear()
    lab.send(b"p2", "legit:web")
    lab.sim.run()
    assert [kind for *_, kind in lab.tx()] == ["ip"]
    learned_at = lab.sim.now
    lab.sim.run(until_ns=learned_at + 61 * NS_PER_SECOND)
    assert lab.a.arp.lookup("eth0", B) is None
    lab.events.clear()
    lab.send(b"p3", "legit:web")
    lab.sim.run()
    assert [kind for *_, kind in lab.tx()] == ["arp", "arp", "ip"]


def test_retries_then_timeout_drops_each_packet_with_its_label() -> None:
    lab = Lab(peer=False)
    lab.send(b"p1", "legit:web")
    lab.send(b"p2", "attack:flood1")
    lab.sim.run(until_ns=10 * NS_PER_SECOND)
    requests = [(e.time_ns, e.label) for e in lab.events if e.kind == TraceKind.FRAME_TX]
    assert requests == [(0, "legit:web"), (NS_PER_SECOND, "legit:web"), (2 * NS_PER_SECOND, "legit:web")]
    assert lab.drops() == [
        (3 * NS_PER_SECOND, "legit:web", "arp_timeout"),
        (3 * NS_PER_SECOND, "attack:flood1", "arp_timeout"),
    ]


def test_pending_queue_overflow() -> None:
    lab = Lab(peer=False)
    for i in range(4):
        lab.send(bytes([i]), f"legit:{i}")
    assert lab.drops() == [(0, "legit:3", "arp_queue_full")]


def test_third_party_messages_only_update_existing_entries() -> None:
    lab = Lab()
    mac_x = MacAddress.parse("02:00:00:00:00:99")
    x, y = IPv4Address("10.0.0.99"), IPv4Address("10.0.0.50")
    lab.a.arp.handle(lab.a.eth0, ARP(ArpOp.REQUEST, mac_x, x, MacAddress(bytes(6)), y))
    assert lab.a.arp.lookup("eth0", x) is None
    lab.a.arp.handle(lab.a.eth0, ARP(ArpOp.REQUEST, mac_x, IPv4Address(0), MacAddress(bytes(6)), A))
    assert lab.a.arp.lookup("eth0", IPv4Address(0)) is None  # probes are not learned
    assert lab.events == []  # nothing was answered


def test_cause_token_is_opaque_and_restores() -> None:
    lab = Lab()
    with lab.ctx.acting_as("legit:web"):
        token = lab.ctx.snapshot()
    assert repr(token) == "CauseToken(...)"
    with lab.ctx.restore(token):
        assert lab.ctx.new_meta().label == "legit:web"
    assert lab.ctx.new_meta().label == "infra"


def table_events(lab: Lab) -> list[tuple[int, str, dict[str, object]]]:
    return [(e.time_ns, e.node, dict(e.data)) for e in lab.events if e.kind == TraceKind.ARP_UPDATE]


def test_learning_reports_new_and_updated_entries() -> None:
    lab = Lab()
    lab.send(b"p1", "legit:web")
    lab.sim.run()
    assert lab.b is not None
    mac_a, mac_b = str(lab.a.eth0.mac), str(lab.b.eth0.mac)
    ttl = 60 * NS_PER_SECOND
    (t_b, _, new_b), (t_a, _, new_a) = table_events(lab)
    assert new_b == {"change": "new", "iface": "eth0", "ip": str(A), "mac": mac_a, "expires_ns": t_b + ttl}
    assert new_a == {"change": "new", "iface": "eth0", "ip": str(B), "mac": mac_b, "expires_ns": t_a + ttl}
    assert [e.trace_id for e in lab.events if e.kind == TraceKind.ARP_UPDATE] == [1, 2]  # request, reply
    lab.events.clear()
    # A refresh is reported (new expiry); a different MAC also names the old one (e.g. spoofing).
    spoofed = MacAddress.parse("02:00:00:00:00:66")
    lab.a.arp.handle(lab.a.eth0, ARP(ArpOp.REPLY, lab.b.eth0.mac, B, lab.a.eth0.mac, A))
    lab.a.arp.handle(lab.a.eth0, ARP(ArpOp.REPLY, spoofed, B, lab.a.eth0.mac, A))
    now = lab.sim.now
    common = {"change": "updated", "iface": "eth0", "ip": str(B), "expires_ns": now + ttl}
    assert table_events(lab) == [
        (now, "a", {**common, "mac": mac_b}),
        (now, "a", {**common, "mac": str(spoofed), "old_mac": mac_b}),
    ]


def test_expiry_is_reported_when_the_data_path_drops_the_entry() -> None:
    lab = Lab()
    lab.send(b"p1", "legit:web")
    lab.sim.run()
    lab.sim.run(until_ns=lab.sim.now + 61 * NS_PER_SECOND)
    lab.events.clear()
    # Reading is free of side effects: the expired entry stays stored and nothing is reported.
    assert lab.a.arp.lookup("eth0", B) is None
    assert (("eth0", B)) in lab.a.arp.entries
    assert lab.events == []
    lab.send(b"p2", "legit:web")
    assert lab.b is not None
    first = lab.events[0]
    assert (first.kind, first.node, first.label, dict(first.data)) == (
        TraceKind.ARP_UPDATE,
        "a",
        "legit:web",
        {"change": "expired", "iface": "eth0", "ip": str(B), "mac": str(lab.b.eth0.mac)},
    )
    assert ("eth0", B) not in lab.a.arp.entries
    lab.sim.run()
    assert [e.data["change"] for e in lab.events if e.kind == TraceKind.ARP_UPDATE and e.node == "a"] == [
        "expired",
        "new",
    ]


def test_an_expired_but_stored_entry_is_updated_in_place() -> None:
    lab = Lab()
    lab.send(b"p1", "legit:web")
    lab.sim.run()
    lab.sim.run(until_ns=lab.sim.now + 61 * NS_PER_SECOND)
    lab.events.clear()
    assert lab.b is not None
    # A third-party message still finds the stored entry (RFC 826 merge): updated, no "expired".
    other = IPv4Address("10.0.0.50")
    lab.a.arp.handle(lab.a.eth0, ARP(ArpOp.REQUEST, lab.b.eth0.mac, B, MacAddress(bytes(6)), other))
    assert [e.data["change"] for e in lab.events] == ["updated"]
    assert lab.a.arp.lookup("eth0", B) == lab.b.eth0.mac

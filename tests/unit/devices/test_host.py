from ipaddress import IPv4Address, IPv4Interface

import pytest

from netsim.core import Simulator, TraceEvent, TraceKind
from netsim.devices import Host, Switch
from netsim.net import FrameContext, Link
from netsim.packets import ICMP, UDP, Ethernet, EtherType, IcmpType, IpProto, IPv4, MacAddress, parse_frame

MBPS_100 = 100_000_000
MS = 1_000_000
IP = {name: IPv4Address(f"10.0.0.{i}") for i, name in enumerate(["h1", "h2", "h3"], start=1)}


class Lab:
    """h1, h2, h3 on one switch: 100 Mbit/s, 1 ms latency, default host CPU (2000 pps)."""

    def __init__(self, *, gateway: IPv4Address | None = None) -> None:
        self.sim = Simulator(seed=11)
        self.events: list[TraceEvent] = []
        self.sim.bus.subscribe(self.events.append)
        self.ctx = FrameContext(self.sim)
        sw = Switch(self.ctx, "sw1", ports=4)
        self.hosts: dict[str, Host] = {}
        self.icmp: dict[str, list[tuple[int, int, int]]] = {}
        for i, name in enumerate(["h1", "h2", "h3"], start=1):
            host = Host(self.ctx, name, gateway=gateway)
            host.add_interface("eth0", ip=IPv4Interface(f"{IP[name]}/24"))
            log = self.icmp[name] = []
            host.on_icmp = lambda _ip, icmp, log=log: log.append((self.sim.now, icmp.type, icmp.code))
            Link(host.interfaces["eth0"], sw.interfaces[f"p{i}"], bandwidth_bps=MBPS_100, latency_ns=MS)
            self.hosts[name] = host

    def tx(self) -> list[tuple[int, str, int | None, str | None, int | None, str]]:
        rows = []
        for e in self.events:
            if e.kind == TraceKind.FRAME_TX:
                assert e.frame is not None
                p = parse_frame(e.frame)
                what = "arp" if p.arp else f"icmp{p.l4.type}" if isinstance(p.l4, ICMP) else "other"
                rows.append((e.time_ns, e.node, e.trace_id, e.label, e.cause, what))
        return rows

    def drops(self) -> list[tuple[str, object]]:
        return [(e.node, e.data["reason"]) for e in self.events if e.kind == TraceKind.DROP]


def test_golden_ping_same_subnet() -> None:
    lab = Lab()
    with lab.ctx.acting_as("legit:ping"):
        lab.hosts["h1"].ping(IP["h2"], ident=1, seq=1, data=b"ping")
    lab.sim.run()
    # ARP frame 42 B = 3 360 ns, echo frame 46 B = 3 680 ns on the wire; 1 ms per link; 0.5 ms host CPU.
    assert lab.tx() == [
        (0, "h1", 1, "legit:ping", None, "arp"),  # who-has 10.0.0.2
        (1_003_360, "sw1", 2, "legit:ping", 1, "arp"),  # unknown destination: flooded to h2 ...
        (1_003_360, "sw1", 3, "legit:ping", 1, "arp"),  # ... and h3
        (2_506_720, "h2", 4, "legit:ping", 2, "arp"),  # reply after 0.5 ms CPU
        (3_510_080, "sw1", 5, "legit:ping", 4, "arp"),  # h1 already learned: no flooding
        (5_013_440, "h1", 6, "legit:ping", None, "icmp8"),  # waiting echo request keeps its own label
        (6_017_120, "sw1", 7, "legit:ping", 6, "icmp8"),
        (7_520_800, "h2", 8, "legit:ping", 7, "icmp0"),  # echo reply, h2 learned h1 from the request
        (8_524_480, "sw1", 9, "legit:ping", 8, "icmp0"),
    ]
    assert lab.icmp["h1"] == [(10_028_160, IcmpType.ECHO_REPLY, 0)]
    # h3 got the flooded ARP request; it is not for h3's IP, so h3 neither learns nor answers.
    assert lab.hosts["h3"].arp.lookup("eth0", IP["h1"]) is None
    assert lab.drops() == []


def test_udp_socket_and_reply() -> None:
    lab = Lab()
    got: list[tuple[str, IPv4Address, int, bytes]] = []
    h1, h2 = lab.hosts["h1"], lab.hosts["h2"]

    def echo(src: IPv4Address, sport: int, payload: bytes) -> None:
        got.append(("h2", src, sport, payload))
        h2.send_udp(src, sport, payload.upper(), sport=7)

    h2.bind_udp(7, echo)
    h1.bind_udp(49152, lambda src, sport, payload: got.append(("h1", src, sport, payload)))
    h1.unbind_udp(49152)
    h1.bind_udp(49152, lambda src, sport, payload: got.append(("h1", src, sport, payload)))
    assert h1.send_udp(IP["h2"], 7, b"hello")  # ephemeral 49152 is bound, so 49153 is used
    lab.sim.run()
    assert got == [("h2", IP["h1"], 49153, b"hello")]
    assert lab.icmp["h2"] == [(lab.icmp["h2"][0][0], IcmpType.DEST_UNREACHABLE, 3)]  # 49153 is closed on h1
    with pytest.raises(ValueError, match="already bound"):
        h2.bind_udp(7, echo)


def test_closed_port_answers_icmp_port_unreachable_with_quote() -> None:
    lab = Lab()
    quotes: list[bytes] = []
    lab.hosts["h1"].on_icmp = lambda _ip, icmp: quotes.append(icmp.payload)
    lab.hosts["h1"].send_udp(IP["h2"], 9999, b"x" * 20, sport=5000)
    lab.sim.run()
    quoted = IPv4.unpack(quotes[0][:20] + bytes(8 + 20))  # header + 8 bytes are quoted
    assert (quoted.src, quoted.dst, quoted.proto) == (IP["h1"], IP["h2"], IpProto.UDP)
    assert quotes[0][20:22] == (5000).to_bytes(2, "big")


def test_spoofed_source_and_routes() -> None:
    lab = Lab(gateway=IPv4Address("10.0.0.254"))
    seen: list[IPv4Address] = []
    lab.hosts["h2"].bind_udp(7, lambda src, _sport, _payload: seen.append(src))
    lab.hosts["h1"].send_udp(IP["h2"], 7, b"x", src=IPv4Address("6.6.6.6"))
    lab.hosts["h1"].send_udp(IPv4Address("192.168.1.1"), 7, b"via gateway")
    lab.sim.run()
    assert seen == [IPv4Address("6.6.6.6")]
    arp_targets = [
        parse_frame(e.frame).arp.tpa  # type: ignore[union-attr, arg-type]
        for e in lab.events
        if e.kind == TraceKind.FRAME_TX and e.node == "h1" and parse_frame(e.frame).arp  # type: ignore[arg-type]
    ]
    assert IPv4Address("10.0.0.254") in arp_targets  # off-subnet traffic goes to the gateway

    no_gw = Lab()
    assert not no_gw.hosts["h1"].send_udp(IPv4Address("192.168.1.1"), 7, b"x")
    assert not no_gw.hosts["h1"].ping(IPv4Address("192.168.1.1"), 1, 1)
    assert no_gw.drops() == [("h1", "no_route"), ("h1", "no_route")]


def _raw(lab: Lab, dst_mac: MacAddress, ip: IPv4) -> None:
    """Send a hand-made frame from h1 (h2's MAC must be learned for unicast delivery)."""
    eth0 = lab.hosts["h1"].interfaces["eth0"]
    eth0.send(Ethernet(dst_mac, eth0.mac, EtherType.IPV4, ip.pack()).pack())


def test_receive_side_drops() -> None:
    lab = Lab()
    lab.hosts["h1"].ping(IP["h2"], 1, 1)  # resolve so the switch knows every MAC involved
    lab.sim.run()
    lab.events.clear()
    h1_mac = lab.hosts["h1"].interfaces["eth0"].mac
    h2_mac = lab.hosts["h2"].interfaces["eth0"].mac
    icmp = ICMP.echo_request(1, 2).pack()
    _raw(lab, h2_mac, IPv4(IP["h1"], IP["h2"], IpProto.ICMP, icmp, checksum=0x1234))
    _raw(lab, h2_mac, IPv4(IP["h1"], IP["h2"], IpProto.ICMP, icmp, flags=0b001))
    _raw(lab, h2_mac, IPv4(IP["h1"], IPv4Address("10.0.0.77"), IpProto.ICMP, icmp))
    _raw(lab, h2_mac, IPv4(IP["h1"], IP["h2"], IpProto.TCP, b"syn"))
    _raw(lab, MacAddress.parse("02:aa:aa:aa:aa:aa"), IPv4(IP["h1"], IP["h2"], IpProto.ICMP, icmp))
    lab.hosts["h1"].interfaces["eth0"].send(Ethernet(h2_mac, h1_mac, EtherType.IPV4, b"junk").pack())
    lab.hosts["h1"].interfaces["eth0"].send(Ethernet(h2_mac, h1_mac, 0x88B5, b"lldp").pack())
    lab.sim.run()
    assert sorted(lab.drops()) == sorted(
        [
            ("h2", "bad_checksum"),
            ("h2", "fragment_unsupported"),
            ("h2", "not_for_me"),  # foreign IP
            ("h2", "proto_unsupported"),
            ("h2", "unsupported_ethertype"),
            ("h2", "not_for_me"),  # unknown MAC flooded to h2 ...
            ("h3", "not_for_me"),  # ... and h3
        ]
    )
    assert [e.data["layer"] for e in lab.events if e.kind == TraceKind.PARSE_ERROR] == ["ipv4"]


def test_ephemeral_ports_wrap_and_udp_pseudo_header_uses_real_source() -> None:
    lab = Lab()
    h1 = lab.hosts["h1"]
    h1._next_port = 65535
    assert [h1.ephemeral_port(), h1.ephemeral_port()] == [65535, 49152]
    raw = UDP(1, 2, b"z").pack(IP["h1"], IP["h2"])
    assert UDP.unpack(raw, IP["h1"], IP["h2"]).checksum_valid

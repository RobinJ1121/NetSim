from ipaddress import IPv4Address, IPv4Interface

import pytest

from netsim.core import Simulator, TraceEvent, TraceKind
from netsim.devices import Host, Router, Switch
from netsim.net import FrameContext, Link
from netsim.packets import ICMP, IcmpType, IpProto, IPv4, UnreachableCode, parse_frame

MBPS_100 = 100_000_000
MS = 1_000_000
H1, H2, H3 = IPv4Address("10.0.1.1"), IPv4Address("10.0.2.1"), IPv4Address("10.0.4.1")
R1_LAN1, R1_LAN2, R2_UPLINK = IPv4Address("10.0.1.254"), IPv4Address("10.0.2.254"), IPv4Address("10.0.3.2")


class Lab:
    """h1 ─ sw1 ─ r1 ─ sw2 ─ h2, and r1 ─ r2 ─ h3 over a /30 transfer net (10.0.3.0/30)."""

    def __init__(self, seed: int = 7) -> None:
        self.sim = Simulator(seed=seed)
        self.events: list[TraceEvent] = []
        self.sim.bus.subscribe(self.events.append)
        self.ctx = FrameContext(self.sim)
        self.r1 = Router(self.ctx, "r1")
        self.r2 = Router(self.ctx, "r2")
        self.icmp: dict[str, list[tuple[IPv4, ICMP]]] = {}
        self.hosts: dict[str, Host] = {}
        r1_ports = {
            "eth0": "10.0.1.254/24",
            "eth1": "10.0.2.254/24",
            "eth2": "10.0.3.1/30",
        }
        for port, cidr in r1_ports.items():
            self.r1.add_interface(port, ip=IPv4Interface(cidr))
        self.r2.add_interface("eth0", ip=IPv4Interface("10.0.3.2/30"))
        self.r2.add_interface("eth1", ip=IPv4Interface("10.0.4.254/24"))
        self.r1.add_route("10.0.4.0/24", via=R2_UPLINK)
        self.r2.add_route("0.0.0.0/0", via=IPv4Address("10.0.3.1"))
        self._link(self.r1, "eth2", self.r2, "eth0")
        for i, (name, ip) in enumerate([("h1", H1), ("h2", H2)]):
            sw = Switch(self.ctx, f"sw{i + 1}", ports=2)
            self._host(name, ip)
            self._link(self.hosts[name], "eth0", sw, "p1")
            self._link(self.r1, f"eth{i}", sw, "p2")
        self._host("h3", H3)
        self._link(self.hosts["h3"], "eth0", self.r2, "eth1")

    def _host(self, name: str, ip: IPv4Address) -> None:
        host = self.hosts[name] = Host(self.ctx, name, gateway=IPv4Address(int(ip) + 253))
        host.add_interface("eth0", ip=IPv4Interface(f"{ip}/24"))
        log = self.icmp[name] = []
        host.on_icmp = lambda ip_, icmp: log.append((ip_, icmp))

    def _link(self, a: Host | Router | Switch, a_port: str, b: Router | Switch, b_port: str) -> None:
        Link(a.interfaces[a_port], b.interfaces[b_port], bandwidth_bps=MBPS_100, latency_ns=MS)

    def received(self, host: str) -> list[tuple[IPv4Address, int, int]]:
        return [(ip.src, icmp.type, icmp.code) for ip, icmp in self.icmp[host]]

    def drops(self) -> list[tuple[str, object]]:
        return [(e.node, e.data["reason"]) for e in self.events if e.kind == TraceKind.DROP]

    def forwarded_ttls(self, node: str) -> list[int]:
        ttls = []
        for e in self.events:
            if e.kind == TraceKind.FRAME_TX and e.node == node and e.frame is not None:
                ip = parse_frame(e.frame).ip
                if ip is not None:
                    ttls.append(ip.ttl)
        return ttls


def test_golden_ping_across_router() -> None:
    lab = Lab()
    with lab.ctx.acting_as("legit:ping"):
        lab.hosts["h1"].ping(H2, ident=1, seq=1, data=b"ping")
    lab.sim.run()
    assert lab.received("h1") == [(H2, IcmpType.ECHO_REPLY, 0)]
    assert lab.forwarded_ttls("r1") == [63, 63]  # request to h2, reply to h1
    assert lab.forwarded_ttls("h2") == [64]
    assert lab.r1.arp.lookup("eth0", H1) is not None
    assert lab.r1.arp.lookup("eth1", H2) is not None
    assert lab.hosts["h1"].arp.lookup("eth0", R1_LAN1) is not None
    assert lab.drops() == []
    assert {e.label for e in lab.events if e.kind == TraceKind.FRAME_TX} == {"legit:ping"}


def test_ping_two_hops_via_static_route() -> None:
    lab = Lab()
    lab.hosts["h1"].ping(H3, ident=1, seq=1)
    lab.sim.run()
    assert lab.received("h1") == [(H3, IcmpType.ECHO_REPLY, 0)]
    assert lab.forwarded_ttls("r1") == [63, 62]  # request h1 64 → r1 63; reply h3 64 → r2 63 → r1 62
    assert lab.forwarded_ttls("r2") == [62, 63]


def test_router_answers_ping_to_its_far_interface() -> None:
    lab = Lab()
    lab.hosts["h1"].ping(R1_LAN2, ident=1, seq=1)
    lab.sim.run()
    assert lab.received("h1") == [(R1_LAN2, IcmpType.ECHO_REPLY, 0)]


def test_ttl_expiry_sends_time_exceeded_with_quote() -> None:
    lab = Lab()
    request = ICMP.echo_request(1, 1).pack()
    h1 = lab.hosts["h1"]
    h1.arp.send_ip(h1.interfaces["eth0"], R1_LAN1, IPv4(H1, H3, IpProto.ICMP, request, ttl=2).pack())
    lab.sim.run()
    assert lab.received("h1") == [(R2_UPLINK, IcmpType.TIME_EXCEEDED, 0)]  # source: r2's ingress
    quoted = IPv4.unpack(lab.icmp["h1"][0][1].payload)
    assert (quoted.src, quoted.dst, quoted.ttl) == (H1, H3, 1)
    assert lab.drops() == [("r2", "ttl_exceeded")]


def test_no_route_sends_net_unreachable() -> None:
    lab = Lab()
    lab.hosts["h1"].ping(IPv4Address("8.8.8.8"), ident=1, seq=1)
    lab.sim.run()
    assert lab.received("h1") == [(R1_LAN1, IcmpType.DEST_UNREACHABLE, UnreachableCode.NET)]
    assert lab.drops() == [("r1", "no_route")]


@pytest.mark.parametrize(
    ("proto", "code"), [(IpProto.UDP, UnreachableCode.PORT), (99, UnreachableCode.PROTOCOL)]
)
def test_router_rejects_non_icmp_to_itself(proto: int, code: UnreachableCode) -> None:
    lab = Lab()
    if proto == IpProto.UDP:
        lab.hosts["h1"].send_udp(R1_LAN1, 53, b"q")
    else:
        lab.hosts["h1"].send_ip(R1_LAN1, proto, b"raw")
    lab.sim.run()
    assert lab.received("h1") == [(R1_LAN1, IcmpType.DEST_UNREACHABLE, code)]


def test_no_icmp_error_about_icmp_error() -> None:
    lab = Lab()
    error = ICMP.unreachable(UnreachableCode.PORT, IPv4(H2, H1, IpProto.UDP, bytes(8)).pack())
    lab.hosts["h1"].send_ip(IPv4Address("8.8.8.8"), IpProto.ICMP, error.pack())  # no route at r1
    lab.sim.run()
    assert lab.drops() == [("r1", "no_route")]
    assert lab.received("h1") == []


def test_add_route_validation() -> None:
    lab = Lab()
    with pytest.raises(ValueError, match="not in a connected network"):
        lab.r1.add_route("172.16.0.0/12", via=IPv4Address("192.0.2.1"))
    with pytest.raises(ValueError, match="no interface"):
        lab.r1.add_route("172.16.0.0/12", iface="eth9")
    with pytest.raises(ValueError, match="duplicate"):
        lab.r1.add_route("10.0.2.0/24", iface="eth1")


def test_same_seed_same_trace() -> None:
    def run() -> list[str]:
        lab = Lab(seed=3)
        lab.hosts["h1"].ping(H3, ident=1, seq=1)
        lab.hosts["h2"].ping(H1, ident=2, seq=1)
        lab.sim.run()
        return [e.to_json() for e in lab.events]

    assert run() == run()

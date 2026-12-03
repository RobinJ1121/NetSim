from ipaddress import IPv4Address, IPv4Interface
from typing import Any

from netsim.core import NS_PER_SECOND, Simulator, TraceEvent, TraceKind
from netsim.devices import Firewall, Host, Switch
from netsim.firewall import Rule, StatelessAcl
from netsim.net import FrameContext, Link
from netsim.packets import IcmpType

MBPS_100 = 100_000_000
MS = 1_000_000
ATTACKER, CLIENT, SERVER = IPv4Address("10.0.1.66"), IPv4Address("10.0.1.20"), IPv4Address("10.0.2.10")
FW_OUTSIDE, FW_INSIDE = IPv4Address("10.0.1.1"), IPv4Address("10.0.2.1")

DENY_ATTACKER = {"id": 10, "action": "deny", "src": "10.0.1.66/32"}
PERMIT_SERVER_UDP = {"id": 900, "action": "permit", "proto": "udp", "dst": "10.0.2.10/32"}
PERMIT_ICMP = {"id": 901, "action": "permit", "proto": "icmp"}


def acl(**bindings: list[dict[str, Any]]) -> StatelessAcl:
    return StatelessAcl(
        {name.replace("_", "."): [Rule.model_validate(r) for r in rules] for name, rules in bindings.items()}
    )


class Lab:
    """attacker, client ─ sw1 ─ fw1 (outside | inside) ─ server; the MVP topology of §5."""

    def __init__(self, engine: StatelessAcl, *, fw_cpu_pps: int = 50_000, fw_queue: int = 128) -> None:
        self.sim = Simulator(seed=5)
        self.events: list[TraceEvent] = []
        self.sim.bus.subscribe(self.events.append)
        self.ctx = FrameContext(self.sim)
        self.fw = Firewall(self.ctx, "fw1", engine=engine, cpu_pps=fw_cpu_pps, cpu_queue_capacity=fw_queue)
        self.fw.add_interface("outside", ip=IPv4Interface("10.0.1.1/24"))
        self.fw.add_interface("inside", ip=IPv4Interface("10.0.2.1/24"))
        sw = Switch(self.ctx, "sw1", ports=3)
        self.hosts: dict[str, Host] = {}
        self.icmp: list[tuple[IPv4Address, int]] = []
        for i, (name, ip, gw) in enumerate(
            [
                ("attacker", ATTACKER, FW_OUTSIDE),
                ("client", CLIENT, FW_OUTSIDE),
                ("server", SERVER, FW_INSIDE),
            ]
        ):
            host = self.hosts[name] = Host(self.ctx, name, gateway=gw)
            host.add_interface("eth0", ip=IPv4Interface(f"{ip}/24"))
            peer = self.fw.interfaces["inside"] if name == "server" else sw.interfaces[f"p{i + 1}"]
            Link(host.interfaces["eth0"], peer, bandwidth_bps=MBPS_100, latency_ns=MS)
        Link(sw.interfaces["p3"], self.fw.interfaces["outside"], bandwidth_bps=MBPS_100, latency_ns=MS)
        self.hosts["client"].on_icmp = lambda ip, icmp: self.icmp.append((ip.src, icmp.type))

    def drops(self, node: str = "fw1") -> list[str]:
        return [str(e.data["reason"]) for e in self.events if e.kind == TraceKind.DROP and e.node == node]

    def acl_hits(self) -> list[dict[str, object]]:
        return [dict(e.data) for e in self.events if e.kind == TraceKind.ACL_HIT]


def run_flood(engine: StatelessAcl) -> tuple[Lab, int]:
    """Attacker floods UDP at 5000 pps for 100 ms; the client sends 10 echo requests (UDP 7)."""
    lab = Lab(engine, fw_cpu_pps=1000, fw_queue=16)
    server, client, attacker = lab.hosts["server"], lab.hosts["client"], lab.hosts["attacker"]
    server.bind_udp(7, lambda src, sport, data: server.send_udp(src, sport, data, sport=7))
    server.bind_udp(9, lambda *_: None)
    replies: list[bytes] = []
    client.bind_udp(5000, lambda _src, _sport, data: replies.append(data))

    def flood() -> None:
        with lab.ctx.acting_as("attack:flood"):
            attacker.send_udp(SERVER, 9, bytes(64))

    def request() -> None:
        with lab.ctx.acting_as("legit:web"):
            client.send_udp(SERVER, 7, b"hello", sport=5000)

    lab.sim.every(1 / 5000, flood, until_ns=100 * MS)
    lab.sim.every(1 / 100, request, until_ns=100 * MS)  # 10 ms, 20 ms, ..., 100 ms
    lab.sim.run(until_ns=NS_PER_SECOND)
    return lab, len(replies)


def test_deny_rule_relieves_cpu_queue() -> None:
    without, replies = run_flood(acl(outside_in=[PERMIT_SERVER_UDP]))
    assert "cpu_queue_full" in without.drops()
    assert replies < 10  # the flood starves the client

    lab, replies = run_flood(acl(outside_in=[DENY_ATTACKER, PERMIT_SERVER_UDP]))
    assert "cpu_queue_full" not in lab.drops()
    assert replies == 10
    attacker_ip_frames = sum(
        1
        for e in lab.events
        if e.kind == TraceKind.FRAME_TX
        and e.node == "attacker"
        and e.frame is not None
        and e.frame[12:14] == b"\x08\x00"
    )
    assert attacker_ip_frames > 0
    assert lab.drops().count("acl_deny") == attacker_ip_frames
    assert isinstance(lab.fw.engine, StatelessAcl)
    assert lab.fw.engine.hits[("outside.in", "10")] == attacker_ip_frames


def test_ping_through_firewall_reports_acl_hits() -> None:
    lab = Lab(acl(outside_in=[PERMIT_SERVER_UDP, PERMIT_ICMP]))
    lab.hosts["client"].ping(SERVER, ident=1, seq=1)
    lab.sim.run()
    assert lab.icmp == [(SERVER, IcmpType.ECHO_REPLY)]
    # Only the request passes a bound ACL; the reply enters on inside, which has none.
    assert lab.acl_hits() == [{"binding": "outside.in", "action": "permit", "rule_id": "901"}]
    assert lab.drops() == []


def test_implicit_deny_also_protects_the_firewall_but_not_arp() -> None:
    lab = Lab(acl(outside_in=[PERMIT_SERVER_UDP]))
    lab.hosts["client"].ping(FW_OUTSIDE, ident=1, seq=1)
    lab.sim.run()
    assert lab.icmp == []
    assert lab.acl_hits() == [{"binding": "outside.in", "action": "deny"}]  # default action: no rule_id
    assert lab.drops() == ["acl_deny"]
    assert lab.hosts["client"].arp.lookup("eth0", FW_OUTSIDE) == lab.fw.interfaces["outside"].mac


def test_out_acl_filters_forwarded_but_not_own_packets() -> None:
    lab = Lab(acl(inside_out=[], outside_out=[]))
    client = lab.hosts["client"]
    client.ping(SERVER, ident=1, seq=1)
    client.ping(FW_OUTSIDE, ident=1, seq=2)
    client.send_ip(FW_OUTSIDE, 99, b"unknown protocol")
    lab.sim.run()
    # The forwarded request dies on inside.out; the firewall's own reply and ICMP error pass outside.out.
    assert sorted(lab.icmp) == [(FW_OUTSIDE, IcmpType.ECHO_REPLY), (FW_OUTSIDE, IcmpType.DEST_UNREACHABLE)]
    assert lab.acl_hits() == [{"binding": "inside.out", "action": "deny"}]
    assert [e.data for e in lab.events if e.kind == TraceKind.DROP] == [
        {"reason": "acl_deny", "iface": "inside", "direction": "out"}
    ]


def test_malformed_frame_is_dropped_on_the_fast_path() -> None:
    lab = Lab(acl())
    attacker = lab.hosts["attacker"].interfaces["eth0"]
    fw_mac = lab.fw.interfaces["outside"].mac
    attacker.send(fw_mac.packed + attacker.mac.packed + b"\x08\x00" + b"\x45\x00")  # truncated IPv4
    lab.sim.run()
    rx = [e.time_ns for e in lab.events if e.kind == TraceKind.FRAME_RX and e.node == "fw1"]
    errors = [e for e in lab.events if e.kind == TraceKind.PARSE_ERROR and e.node == "fw1"]
    assert len(errors) == 1
    assert errors[0].time_ns == rx[0]  # on arrival, no CPU service time
    assert errors[0].data["layer"] == "ipv4"


def test_same_seed_same_trace() -> None:
    def trace() -> list[str]:
        lab, _ = run_flood(acl(outside_in=[DENY_ATTACKER, PERMIT_SERVER_UDP]))
        return [e.to_json() for e in lab.events]

    assert trace() == trace()

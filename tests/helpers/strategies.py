"""Hypothesis strategies for packet headers and small scenarios, reused across tests."""

from ipaddress import IPv4Address, IPv4Network
from typing import Any

from hypothesis import strategies as st

from netsim.packets import ARP, ICMP, UDP, ArpOp, Ethernet, EtherType, IpProto, IPv4, MacAddress

macs = st.binary(min_size=6, max_size=6).map(MacAddress)
ipv4s = st.integers(min_value=0, max_value=2**32 - 1).map(IPv4Address)
ipv4_networks = st.builds(
    lambda addr, length: IPv4Network((addr, length), strict=False),
    ipv4s,
    st.integers(min_value=0, max_value=32),
)
ethertypes = st.integers(min_value=0x0600, max_value=0xFFFF)

ethernets = st.builds(Ethernet, dst=macs, src=macs, ethertype=ethertypes, payload=st.binary(max_size=64))
arps = st.builds(ARP, op=st.sampled_from(ArpOp), sha=macs, spa=ipv4s, tha=macs, tpa=ipv4s)

ipv4_packets = st.builds(
    IPv4,
    src=ipv4s,
    dst=ipv4s,
    proto=st.integers(min_value=0, max_value=255),
    payload=st.binary(max_size=64),
    ttl=st.integers(min_value=0, max_value=255),
    tos=st.integers(min_value=0, max_value=255),
    ident=st.integers(min_value=0, max_value=0xFFFF),
    flags=st.integers(min_value=0, max_value=0b111),
    frag_offset=st.integers(min_value=0, max_value=0x1FFF),
    options=st.integers(min_value=0, max_value=10).flatmap(
        lambda n: st.binary(min_size=4 * n, max_size=4 * n)
    ),
)
icmps = st.builds(
    ICMP,
    type=st.integers(min_value=0, max_value=255),
    code=st.integers(min_value=0, max_value=255),
    rest=st.integers(min_value=0, max_value=2**32 - 1),
    payload=st.binary(max_size=64),
)
udps = st.builds(
    UDP,
    sport=st.integers(min_value=0, max_value=0xFFFF),
    dport=st.integers(min_value=0, max_value=0xFFFF),
    payload=st.binary(max_size=64),
)


@st.composite
def frames(draw: st.DrawFn) -> bytes:
    """Valid Ethernet frames: ARP, IPv4 with ICMP, UDP or another protocol, or an unknown EtherType."""
    src_mac, dst_mac = draw(macs), draw(macs)
    kind = draw(st.sampled_from(["arp", "icmp", "udp", "other_ip", "other_eth"]))
    if kind == "arp":
        return Ethernet(dst_mac, src_mac, EtherType.ARP, draw(arps).pack()).pack()
    if kind == "other_eth":
        ethertype = draw(ethertypes.filter(lambda t: t not in (EtherType.ARP, EtherType.IPV4)))
        return Ethernet(dst_mac, src_mac, ethertype, draw(st.binary(max_size=64))).pack()
    src, dst = draw(ipv4s), draw(ipv4s)
    if kind == "icmp":
        proto, payload = int(IpProto.ICMP), draw(icmps).pack()
    elif kind == "udp":
        proto, payload = int(IpProto.UDP), draw(udps).pack(src, dst)
    else:
        proto = draw(st.integers(min_value=0, max_value=255).filter(lambda p: p not in (1, 17)))
        payload = draw(st.binary(max_size=64))
    ip = IPv4(src, dst, proto, payload, ttl=draw(st.integers(min_value=0, max_value=255)))
    return Ethernet(dst_mac, src_mac, EtherType.IPV4, ip.pack()).pack()


_LINK = {"bandwidth": "100Mbps", "latency": "1ms"}


@st.composite
def lan_scenarios(draw: st.DrawFn) -> dict[str, Any]:
    """Scenario data: 2-4 PCs on a switch or hub, optionally a router to a server behind a second
    switch, and 1-8 pings spread over 400 s.

    The spread exceeds the ARP TTL (60 s), so ARP entries also get ``updated`` and ``expired``,
    not only ``new``. ARP refreshes switch entries before the default MAC aging (300 s) runs out;
    reaching ``aged`` needs a shorter aging on the built switches. Ping targets include an unused
    address, which ends in ARP retries and ``arp_timeout``.
    """
    pcs = draw(st.integers(min_value=2, max_value=4))
    routed = draw(st.booleans())
    nodes: dict[str, Any] = {
        f"h{i}": {"type": "pc", "ifaces": {"eth0": f"10.0.1.{10 + i}/24"}, "gateway": "10.0.1.1"}
        for i in range(1, pcs + 1)
    }
    nodes["sw1"] = {"type": draw(st.sampled_from(["switch", "hub"])), "ports": pcs + 1}
    links = [{"a": f"h{i}.eth0", "b": f"sw1.p{i}", **_LINK} for i in range(1, pcs + 1)]
    targets = [f"10.0.1.{10 + i}" for i in range(1, pcs + 1)] + ["10.0.1.99"]
    if routed:
        nodes["r1"] = {"type": "router", "ifaces": {"eth0": "10.0.1.1/24", "eth1": "10.0.2.1/24"}}
        nodes["sw2"] = {"type": "switch", "ports": 2}
        nodes["s1"] = {"type": "server", "ifaces": {"eth0": "10.0.2.10/24"}, "gateway": "10.0.2.1"}
        links += [
            {"a": f"sw1.p{pcs + 1}", "b": "r1.eth0", **_LINK},
            {"a": "r1.eth1", "b": "sw2.p1", **_LINK},
            {"a": "sw2.p2", "b": "s1.eth0", **_LINK},
        ]
        targets += ["10.0.1.1", "10.0.2.10"]
    senders = sorted(name for name, spec in nodes.items() if spec["type"] in ("pc", "server"))
    pings = draw(
        st.lists(
            st.tuples(st.sampled_from(senders), st.sampled_from(targets), st.integers(0, 400)),
            min_size=1,
            max_size=8,
        )
    )
    actions = [
        {"id": f"ping{i}", "type": "ping", "from": src, "to": dst, "at": f"{at}s"}
        for i, (src, dst, at) in enumerate(pings)
    ]
    return {"name": "lan", "seed": 1, "duration": "420s", "nodes": nodes, "links": links, "actions": actions}

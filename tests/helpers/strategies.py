"""Hypothesis strategies for packet headers, reused by later protocol tests."""

from ipaddress import IPv4Address, IPv4Network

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

"""Hypothesis strategies for packet headers, reused by later protocol tests."""

from ipaddress import IPv4Address

from hypothesis import strategies as st

from netsim.packets import ARP, ICMP, ArpOp, Ethernet, IPv4, MacAddress

macs = st.binary(min_size=6, max_size=6).map(MacAddress)
ipv4s = st.integers(min_value=0, max_value=2**32 - 1).map(IPv4Address)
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

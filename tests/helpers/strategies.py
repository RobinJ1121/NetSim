"""Hypothesis strategies for packet headers, reused by later protocol tests."""

from ipaddress import IPv4Address

from hypothesis import strategies as st

from netsim.packets import ARP, ArpOp, Ethernet, MacAddress

macs = st.binary(min_size=6, max_size=6).map(MacAddress)
ipv4s = st.integers(min_value=0, max_value=2**32 - 1).map(IPv4Address)
ethertypes = st.integers(min_value=0x0600, max_value=0xFFFF)

ethernets = st.builds(Ethernet, dst=macs, src=macs, ethertype=ethertypes, payload=st.binary(max_size=64))
arps = st.builds(ARP, op=st.sampled_from(ArpOp), sha=macs, spa=ipv4s, tha=macs, tpa=ipv4s)

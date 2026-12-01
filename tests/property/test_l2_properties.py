import contextlib

from hypothesis import given
from hypothesis import strategies as st

from helpers.strategies import arps, ethernets
from netsim.packets import ARP, Ethernet, ParseError


@given(ethernets)
def test_ethernet_roundtrip(frame: Ethernet) -> None:
    assert Ethernet.unpack(frame.pack()) == frame


@given(arps)
def test_arp_roundtrip(msg: ARP) -> None:
    assert ARP.unpack(msg.pack()) == msg


@given(st.binary(max_size=80))
def test_arbitrary_bytes_only_raise_parse_error(data: bytes) -> None:
    for parser in (Ethernet.unpack, ARP.unpack):
        with contextlib.suppress(ParseError):
            parser(data)

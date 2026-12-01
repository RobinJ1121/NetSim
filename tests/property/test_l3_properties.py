import contextlib

from hypothesis import given
from hypothesis import strategies as st

from helpers.strategies import icmps, ipv4_packets
from netsim.packets import ICMP, IPv4, ParseError, internet_checksum


@given(ipv4_packets)
def test_ipv4_roundtrip_with_valid_checksum(ip: IPv4) -> None:
    raw = ip.pack()
    parsed = IPv4.unpack(raw)
    assert parsed == ip
    assert parsed.checksum_valid
    assert internet_checksum(raw[: ip.header_len]) == 0


@given(icmps)
def test_icmp_roundtrip_with_valid_checksum(msg: ICMP) -> None:
    parsed = ICMP.unpack(msg.pack())
    assert parsed == msg
    assert parsed.checksum_valid


@given(st.binary(max_size=80))
def test_arbitrary_bytes_only_raise_parse_error(data: bytes) -> None:
    for parser in (IPv4.unpack, ICMP.unpack):
        with contextlib.suppress(ParseError):
            parser(data)


@given(st.binary(min_size=1, max_size=40))
def test_checksum_over_data_with_its_checksum_is_zero(data: bytes) -> None:
    padded = data + b"\x00" * (len(data) % 2)
    checksum = internet_checksum(padded)
    assert internet_checksum(padded + checksum.to_bytes(2, "big")) == 0

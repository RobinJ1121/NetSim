from ipaddress import IPv4Address

import pytest

from netsim.packets import (
    FLAG_DF,
    FLAG_MF,
    ICMP,
    IcmpType,
    IpProto,
    IPv4,
    ParseError,
    UnreachableCode,
    internet_checksum,
)

# Well-known example header (192.168.0.1 -> 192.168.0.199, UDP, DF) with checksum 0xb861.
GOLDEN_IPV4_HEADER = bytes.fromhex("4500 0073 0000 4000 4011 b861 c0a8 0001 c0a8 00c7")
A = IPv4Address("10.0.0.1")
B = IPv4Address("10.0.0.2")


def test_internet_checksum_rfc1071_example() -> None:
    assert internet_checksum(bytes.fromhex("0001f203f4f5f6f7")) == 0x220D
    assert internet_checksum(b"\x01") == internet_checksum(b"\x01\x00")


def test_golden_ipv4_header() -> None:
    payload = bytes(0x73 - 20)
    ip = IPv4.unpack(GOLDEN_IPV4_HEADER + payload)
    assert ip.src == IPv4Address("192.168.0.1")
    assert ip.dst == IPv4Address("192.168.0.199")
    assert (ip.proto, ip.ttl, ip.df, ip.mf, ip.is_fragment) == (IpProto.UDP, 64, True, False, False)
    assert (ip.checksum, ip.checksum_valid) == (0xB861, True)
    assert IPv4(ip.src, ip.dst, IpProto.UDP, payload, flags=FLAG_DF).pack()[:20] == GOLDEN_IPV4_HEADER


def test_bad_ipv4_checksum_is_flagged_not_raised() -> None:
    raw = bytearray(GOLDEN_IPV4_HEADER + bytes(0x73 - 20))
    raw[10:12] = b"\x00\x00"
    ip = IPv4.unpack(bytes(raw))
    assert (ip.checksum, ip.checksum_valid) == (0, False)


def test_fixed_checksum_is_sent_as_is() -> None:
    raw = IPv4(A, B, IpProto.ICMP, checksum=0xDEAD).pack()
    assert raw[10:12] == b"\xde\xad"
    assert not IPv4.unpack(raw).checksum_valid


def test_options_padding_and_fragments() -> None:
    ip = IPv4(A, B, IpProto.UDP, b"data", options=b"\x01\x01\x01\x00", flags=FLAG_MF, frag_offset=0)
    raw = ip.pack()
    assert raw[0] == 0x46
    parsed = IPv4.unpack(raw + bytes(10))  # trailing Ethernet padding is ignored
    assert parsed == ip
    assert parsed.payload == b"data"
    assert parsed.is_fragment
    assert IPv4(A, B, IpProto.UDP, frag_offset=1).is_fragment


def _ip_patched(offset: int, value: bytes) -> bytes:
    raw = bytearray(IPv4(A, B, IpProto.UDP, b"payload!").pack())
    raw[offset : offset + len(value)] = value
    return bytes(raw)


@pytest.mark.parametrize(
    ("data", "offset", "reason"),
    [
        (bytes(19), 19, "truncated header"),
        (_ip_patched(0, b"\x65"), 0, "version 6"),
        (_ip_patched(0, b"\x44"), 0, "IHL 4"),
        (_ip_patched(0, b"\x4f"), 28, r"truncated header \(28 < 60"),
        (_ip_patched(2, b"\x00\x13"), 2, "total length 19 < header length 20"),
        (_ip_patched(2, b"\x00\x1d"), 2, "total length 29 exceeds 28"),
    ],
)
def test_ipv4_parse_errors(data: bytes, offset: int, reason: str) -> None:
    with pytest.raises(ParseError, match=reason) as exc:
        IPv4.unpack(data)
    assert (exc.value.layer, exc.value.offset) == ("ipv4", offset)


@pytest.mark.parametrize(
    "ip",
    [
        IPv4(A, B, 1, options=b"\x01"),
        IPv4(A, B, 1, flags=8),
        IPv4(A, B, 1, frag_offset=0x2000),
        IPv4(A, B, 256),
        IPv4(A, B, 1, checksum=0x10000),
        IPv4(A, B, 1, bytes(65516)),
    ],
)
def test_building_invalid_ipv4_is_a_value_error(ip: IPv4) -> None:
    with pytest.raises(ValueError):  # noqa: PT011 - several distinct messages
        ip.pack()


def test_echo_request_and_reply() -> None:
    req = ICMP.echo_request(0x1234, 7, b"ping")
    raw = req.pack()
    assert raw[:2] == b"\x08\x00"
    assert internet_checksum(raw) == 0
    parsed = ICMP.unpack(raw)
    assert parsed == req
    assert (parsed.ident, parsed.seq, parsed.checksum_valid) == (0x1234, 7, True)
    reply = ICMP.echo_reply(parsed.ident, parsed.seq, parsed.payload)
    assert ICMP.unpack(reply.pack()).type == IcmpType.ECHO_REPLY
    with pytest.raises(ValueError, match="16 bits"):
        ICMP.echo_request(0x10000, 0)


def test_unreachable_and_time_exceeded_quote_header_plus_8_bytes() -> None:
    original = IPv4(A, B, IpProto.UDP, bytes(range(30)), options=bytes(4)).pack()
    unreachable = ICMP.unreachable(UnreachableCode.PORT, original)
    assert (unreachable.type, unreachable.code) == (IcmpType.DEST_UNREACHABLE, 3)
    assert unreachable.payload == original[: 24 + 8]
    assert ICMP.time_exceeded(original).payload == original[:32]
    assert ICMP.time_exceeded(b"").payload == b""


def test_icmp_bad_checksum_unknown_type_and_truncation() -> None:
    raw = bytearray(ICMP(42, 1, 5, b"x").pack())
    assert ICMP.unpack(bytes(raw)).type == 42
    raw[2] ^= 0xFF
    assert not ICMP.unpack(bytes(raw)).checksum_valid
    with pytest.raises(ParseError, match="truncated header") as exc:
        ICMP.unpack(bytes(7))
    assert (exc.value.layer, exc.value.offset) == ("icmp", 7)
    with pytest.raises(ValueError, match="out of range"):
        ICMP(256).pack()
    with pytest.raises(ValueError, match="16 bits"):
        ICMP(8, checksum=-1).pack()

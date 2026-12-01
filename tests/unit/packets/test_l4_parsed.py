from ipaddress import IPv4Address

import pytest

from netsim.packets import (
    ARP,
    BROADCAST,
    FLAG_MF,
    ICMP,
    UDP,
    ArpOp,
    Ethernet,
    EtherType,
    IpProto,
    IPv4,
    MacAddress,
    ParseError,
    fix_checksums,
    internet_checksum,
    parse_frame,
    udp_checksum,
)

A = IPv4Address("10.0.0.1")
B = IPv4Address("10.0.0.2")
MAC_A = MacAddress.parse("02:00:00:00:00:01")
MAC_B = MacAddress.parse("02:00:00:00:00:02")


def _ip_frame(proto: int, payload: bytes, flags: int = 0) -> bytes:
    ip = IPv4(A, B, proto, payload, flags=flags)
    return Ethernet(MAC_B, MAC_A, EtherType.IPV4, ip.pack()).pack()


def test_udp_roundtrip_and_pseudo_header_checksum() -> None:
    udp = UDP(5000, 53, b"query")
    raw = udp.pack(A, B)
    assert raw[:6] == bytes.fromhex("1388 0035 000d")
    pseudo = A.packed + B.packed + bytes((0, 17)) + len(raw).to_bytes(2, "big")
    assert internet_checksum(pseudo + raw) == 0
    parsed = UDP.unpack(raw + b"pad", A, B)
    assert parsed == udp
    assert parsed.checksum_valid
    # The pseudo header binds the checksum to the IP addresses.
    assert not UDP.unpack(raw, A, IPv4Address("10.0.0.3")).checksum_valid


def test_udp_zero_checksum_means_none_and_computed_zero_is_sent_as_ffff() -> None:
    parsed = UDP.unpack(UDP(1, 2, b"x", checksum=0).pack(A, B), A, IPv4Address("1.2.3.4"))
    assert (parsed.checksum, parsed.checksum_valid) == (0, True)
    # Find a payload whose computed checksum is 0; it must go on the wire as 0xFFFF.
    base = UDP(1, 2, b"\x00\x00").pack(A, B)
    target = udp_checksum(A, B, base[:6] + b"\x00\x00" + base[8:])
    payload = (0xFFFF - (~target & 0xFFFF)).to_bytes(2, "big")
    raw = UDP(1, 2, payload).pack(A, B)
    assert raw[6:8] == b"\xff\xff"
    assert UDP.unpack(raw, A, B).checksum_valid


@pytest.mark.parametrize(
    ("data", "offset", "reason"),
    [
        (bytes(7), 7, "truncated header"),
        (bytes.fromhex("0001 0002 0007 0000"), 4, "length 7 < 8"),
        (bytes.fromhex("0001 0002 0010 0000"), 4, "length 16 exceeds 8"),
    ],
)
def test_udp_parse_errors(data: bytes, offset: int, reason: str) -> None:
    with pytest.raises(ParseError, match=reason) as exc:
        UDP.unpack(data, A, B)
    assert (exc.value.layer, exc.value.offset) == ("udp", offset)


def test_building_invalid_udp_is_a_value_error() -> None:
    with pytest.raises(ValueError, match="out of range"):
        UDP(70000, 1).pack(A, B)
    with pytest.raises(ValueError, match="16 bits"):
        UDP(1, 1, checksum=-1).pack(A, B)
    with pytest.raises(ValueError, match="exceeds 65535"):
        UDP(1, 1, bytes(65528)).pack(A, B)


def test_parse_frame_layers() -> None:
    arp = ARP(ArpOp.REQUEST, MAC_A, A, MacAddress(bytes(6)), B)
    p = parse_frame(Ethernet(BROADCAST, MAC_A, EtherType.ARP, arp.pack()).pack())
    assert (p.arp, p.ip, p.l4, p.payload) == (arp, None, None, b"")

    p = parse_frame(_ip_frame(IpProto.ICMP, ICMP.echo_request(1, 2, b"hi").pack()))
    assert isinstance(p.l4, ICMP)
    assert (p.l4.seq, p.payload, p.checksums_valid) == (2, b"hi", True)

    p = parse_frame(_ip_frame(IpProto.UDP, UDP(9, 7, b"echo").pack(A, B)))
    assert isinstance(p.l4, UDP)
    assert (p.l4.dport, p.payload) == (7, b"echo")

    p = parse_frame(_ip_frame(IpProto.TCP, b"tcp-bytes"))
    assert (p.l4, p.payload) == (None, b"tcp-bytes")

    p = parse_frame(_ip_frame(IpProto.UDP, b"frag", flags=FLAG_MF))
    assert p.ip is not None
    assert (p.ip.is_fragment, p.l4, p.payload) == (True, None, b"frag")

    p = parse_frame(Ethernet(MAC_B, MAC_A, 0x88B5, b"lldp?").pack())
    assert (p.ip, p.payload) == (None, b"lldp?")


def test_parse_frame_rejects_any_invalid_layer() -> None:
    with pytest.raises(ParseError) as exc:
        parse_frame(_ip_frame(IpProto.UDP, bytes(5)))
    assert exc.value.layer == "udp"


def test_bad_checksum_and_fix_checksums() -> None:
    frame = bytearray(_ip_frame(IpProto.UDP, UDP(9, 7, b"echo").pack(A, B)))
    frame[-1] ^= 0xFF  # mutate the UDP payload
    frame[14 + 8] = 1  # mutate the TTL
    broken = parse_frame(bytes(frame))
    assert broken.ip is not None
    assert broken.l4 is not None
    assert not broken.ip.checksum_valid
    assert not broken.l4.checksum_valid
    assert not broken.checksums_valid

    fixed = fix_checksums(bytes(frame))
    repaired = parse_frame(fixed)
    assert repaired.checksums_valid
    assert repaired.ip is not None
    assert repaired.ip.ttl == 1
    assert repaired.payload == b"ech" + bytes([ord("o") ^ 0xFF])


def test_fix_checksums_leaves_non_ip_and_fragments_alone() -> None:
    arp_frame = Ethernet(BROADCAST, MAC_A, EtherType.ARP, bytes(28)).pack()
    assert fix_checksums(arp_frame) == arp_frame
    assert fix_checksums(b"short") == b"short"
    bad_version = bytearray(_ip_frame(IpProto.UDP, UDP(1, 2).pack(A, B)))
    bad_version[14] = 0x65
    assert fix_checksums(bytes(bad_version)) == bytes(bad_version)
    bad_udp_len = bytearray(_ip_frame(IpProto.UDP, UDP(1, 2).pack(A, B)))
    bad_udp_len[14 + 20 + 4 : 14 + 20 + 6] = b"\x00\x40"  # UDP length beyond the packet
    udp_before = bytes(bad_udp_len[14 + 20 :])
    fixed_len = fix_checksums(bytes(bad_udp_len))
    assert fixed_len[14 + 20 :] == udp_before  # UDP left alone, IPv4 header still fixed
    assert internet_checksum(fixed_len[14 : 14 + 20]) == 0
    frag = bytearray(_ip_frame(IpProto.UDP, UDP(1, 2).pack(A, B), flags=FLAG_MF))
    frag[-1] ^= 0xFF  # corrupt the UDP checksum; fragments keep their L4 bytes
    fixed = fix_checksums(bytes(frag))
    assert fixed[14 + 20 :] == bytes(frag[14 + 20 :])
    assert parse_frame(fixed).checksums_valid

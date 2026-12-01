from ipaddress import IPv4Address

import pytest

from netsim.packets import ARP, BROADCAST, ArpOp, Ethernet, EtherType, MacAddress, ParseError

H1 = MacAddress.parse("02:00:00:00:00:01")
ZERO = MacAddress(bytes(6))

# who-has 10.0.0.2 tell 10.0.0.1, as a broadcast frame (checked field by field against RFC 826)
GOLDEN_ARP_FRAME = bytes.fromhex(
    " ".join(
        [
            "ffffffffffff 020000000001 0806",  # Ethernet: dst (broadcast), src, EtherType ARP
            "0001 0800 06 04 0001",  # htype, ptype, hlen, plen, op=request
            "020000000001 0a000001",  # sender MAC, sender IP 10.0.0.1
            "000000000000 0a000002",  # target MAC (unknown), target IP 10.0.0.2
        ]
    )
)
REQUEST = ARP(ArpOp.REQUEST, H1, IPv4Address("10.0.0.1"), ZERO, IPv4Address("10.0.0.2"))


def test_golden_arp_request_frame() -> None:
    frame = Ethernet(BROADCAST, H1, EtherType.ARP, REQUEST.pack())
    assert frame.pack() == GOLDEN_ARP_FRAME
    eth = Ethernet.unpack(GOLDEN_ARP_FRAME)
    assert eth == frame
    assert eth.ethertype == EtherType.ARP
    assert ARP.unpack(eth.payload) == REQUEST


def test_mac_parse_and_format() -> None:
    mac = MacAddress.parse("AA-bb-CC-dd-EE-01")
    assert str(mac) == "aa:bb:cc:dd:ee:01"
    assert repr(mac) == "MacAddress('aa:bb:cc:dd:ee:01')"
    assert mac.is_multicast is False
    assert MacAddress.parse("01:00:5e:00:00:01").is_multicast
    assert BROADCAST.is_broadcast
    assert BROADCAST.is_multicast
    assert not H1.is_broadcast


@pytest.mark.parametrize(
    "bad", ["", "02:00:00:00:00", "02:00:00:00:00:0g", "2:00:00:00:00:001", "+f:00:00:00:00:00"]
)
def test_mac_parse_rejects_invalid(bad: str) -> None:
    with pytest.raises(ValueError, match="invalid MAC"):
        MacAddress.parse(bad)


def test_mac_requires_six_bytes() -> None:
    with pytest.raises(ValueError, match="6 bytes"):
        MacAddress(b"\x00" * 5)


def test_unknown_ethertype_and_trailing_arp_padding_are_accepted() -> None:
    eth = Ethernet.unpack(bytes(12) + b"\x88\xb5" + b"payload")
    assert eth.ethertype == 0x88B5
    assert eth.payload == b"payload"
    assert ARP.unpack(REQUEST.pack() + bytes(18)) == REQUEST


@pytest.mark.parametrize(
    ("data", "offset", "reason"),
    [
        (bytes(13), 13, "truncated header"),
        (bytes(12) + b"\x05\xdc", 12, "802.3 length field"),
    ],
)
def test_ethernet_parse_errors(data: bytes, offset: int, reason: str) -> None:
    with pytest.raises(ParseError, match=reason) as exc:
        Ethernet.unpack(data)
    assert (exc.value.layer, exc.value.offset) == ("ethernet", offset)


def _patched(offset: int, value: bytes) -> bytes:
    raw = bytearray(REQUEST.pack())
    raw[offset : offset + len(value)] = value
    return bytes(raw)


@pytest.mark.parametrize(
    ("data", "offset", "reason"),
    [
        (bytes(27), 27, "truncated message"),
        (_patched(0, b"\x00\x06"), 0, "hardware type 6"),
        (_patched(2, b"\x86\xdd"), 2, "protocol type 0x86dd"),
        (_patched(4, b"\x08"), 4, "hardware address length 8"),
        (_patched(5, b"\x10"), 5, "protocol address length 16"),
        (_patched(6, b"\x00\x03"), 6, "unsupported operation 3"),
    ],
)
def test_arp_parse_errors(data: bytes, offset: int, reason: str) -> None:
    with pytest.raises(ParseError, match=reason) as exc:
        ARP.unpack(data)
    assert (exc.value.layer, exc.value.offset) == ("arp", offset)


def test_building_invalid_packets_is_a_value_error() -> None:
    with pytest.raises(ValueError, match="EtherType"):
        Ethernet(BROADCAST, H1, 0x05DC).pack()
    with pytest.raises(ValueError, match="ArpOp"):
        ARP(3, H1, IPv4Address("10.0.0.1"), ZERO, IPv4Address("10.0.0.2")).pack()  # type: ignore[arg-type]

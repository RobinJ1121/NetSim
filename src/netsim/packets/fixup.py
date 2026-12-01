"""Checksum repair for the fuzzer: mutated frames get past the checksum check into the parsers."""

from ipaddress import IPv4Address

from netsim.packets.checksum import internet_checksum
from netsim.packets.ethernet import ETH_HEADER_LEN, EtherType
from netsim.packets.ipv4 import IPV4_MIN_HEADER_LEN, IpProto
from netsim.packets.udp import UDP_HEADER_LEN, udp_checksum

_IP = ETH_HEADER_LEN  # offset of the IPv4 header in the frame


def fix_checksums(frame: bytes) -> bytes:
    """Recompute the IPv4, ICMP and UDP checksums wherever their headers can be located.

    Works on raw bytes and never raises: every other byte, including mutated fields, is kept.
    """
    raw = bytearray(frame)
    if len(raw) < _IP + IPV4_MIN_HEADER_LEN or int.from_bytes(raw[12:14], "big") != EtherType.IPV4:
        return frame
    header_len = (raw[_IP] & 0x0F) * 4
    if raw[_IP] >> 4 != 4 or header_len < IPV4_MIN_HEADER_LEN or len(raw) < _IP + header_len:
        return frame
    total = int.from_bytes(raw[_IP + 2 : _IP + 4], "big")
    end = _IP + total if header_len <= total <= len(raw) - _IP else len(raw)
    is_fragment = int.from_bytes(raw[_IP + 6 : _IP + 8], "big") & 0x3FFF  # MF bit or offset
    if not is_fragment:
        _fix_l4(raw, _IP + header_len, end)
    _store(raw, _IP + 10, 0)
    _store(raw, _IP + 10, internet_checksum(bytes(raw[_IP : _IP + header_len])))
    return bytes(raw)


def _fix_l4(raw: bytearray, start: int, end: int) -> None:
    proto = raw[_IP + 9]
    if end - start < 8:
        return
    if proto == IpProto.ICMP:
        _store(raw, start + 2, 0)
        _store(raw, start + 2, internet_checksum(bytes(raw[start:end])))
    elif proto == IpProto.UDP:
        length = int.from_bytes(raw[start + 4 : start + 6], "big")
        if not UDP_HEADER_LEN <= length <= end - start:
            return
        src = IPv4Address(bytes(raw[_IP + 12 : _IP + 16]))
        dst = IPv4Address(bytes(raw[_IP + 16 : _IP + 20]))
        _store(raw, start + 6, 0)
        _store(raw, start + 6, udp_checksum(src, dst, bytes(raw[start : start + length])) or 0xFFFF)


def _store(raw: bytearray, offset: int, value: int) -> None:
    raw[offset : offset + 2] = value.to_bytes(2, "big")

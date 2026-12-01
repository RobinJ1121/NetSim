"""UDP datagrams (RFC 768) with the IPv4 pseudo-header checksum."""

import struct
from dataclasses import dataclass, field
from ipaddress import IPv4Address

from netsim.packets.checksum import internet_checksum
from netsim.packets.errors import ParseError
from netsim.packets.ipv4 import IpProto

UDP_HEADER_LEN = 8
_HEADER = struct.Struct("!HHHH")


def udp_checksum(src: IPv4Address, dst: IPv4Address, segment: bytes) -> int:
    """Internet checksum over the pseudo header (src, dst, protocol, length) and the segment.

    With the checksum field set to 0 this computes the checksum; over a segment that carries a
    correct checksum the result is 0.
    """
    pseudo = src.packed + dst.packed + bytes((0, IpProto.UDP)) + len(segment).to_bytes(2, "big")
    return internet_checksum(pseudo + segment)


@dataclass(slots=True, frozen=True)
class UDP:
    """UDP datagram. The length field is derived from ``payload``.

    Checksum handling is the same as for IPv4/ICMP, plus RFC 768: a received checksum of 0 means
    "no checksum" and counts as valid; a computed 0 is sent as 0xFFFF.
    """

    sport: int
    dport: int
    payload: bytes = b""
    checksum: int | None = field(default=None, compare=False)
    checksum_valid: bool = field(default=True, compare=False)

    def pack(self, src: IPv4Address, dst: IPv4Address) -> bytes:
        """Pack for the given IP addresses, which the pseudo-header checksum covers."""
        length = UDP_HEADER_LEN + len(self.payload)
        if length > 0xFFFF:
            raise ValueError(f"UDP length {length} exceeds 65535")
        if self.checksum is not None and not 0 <= self.checksum <= 0xFFFF:
            raise ValueError(f"checksum must fit in 16 bits, got {self.checksum}")
        try:
            segment = _HEADER.pack(self.sport, self.dport, length, 0) + self.payload
        except struct.error as exc:
            raise ValueError(f"UDP field out of range: {exc}") from exc
        checksum = self.checksum
        if checksum is None:
            checksum = udp_checksum(src, dst, segment) or 0xFFFF
        return segment[:6] + checksum.to_bytes(2, "big") + segment[8:]

    @classmethod
    def unpack(cls, data: bytes, src: IPv4Address, dst: IPv4Address) -> "UDP":
        """Parse a datagram (the IPv4 payload); bytes after the length field's end are ignored."""
        if len(data) < UDP_HEADER_LEN:
            raise ParseError("udp", len(data), f"truncated header ({len(data)} < {UDP_HEADER_LEN} bytes)")
        sport, dport, length, checksum = _HEADER.unpack_from(data)
        if length < UDP_HEADER_LEN:
            raise ParseError("udp", 4, f"length {length} < {UDP_HEADER_LEN}")
        if length > len(data):
            raise ParseError("udp", 4, f"length {length} exceeds {len(data)} available bytes")
        segment = bytes(data[:length])
        return cls(
            sport=sport,
            dport=dport,
            payload=segment[UDP_HEADER_LEN:],
            checksum=checksum,
            checksum_valid=checksum == 0 or udp_checksum(src, dst, segment) == 0,
        )

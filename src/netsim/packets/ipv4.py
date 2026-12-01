"""IPv4 header (RFC 791). Options are carried as raw bytes; fragments are parsed, not reassembled."""

import struct
from dataclasses import dataclass, field
from enum import IntEnum
from ipaddress import IPv4Address

from netsim.packets.checksum import internet_checksum
from netsim.packets.errors import ParseError

IPV4_MIN_HEADER_LEN = 20
_HEADER = struct.Struct("!BBHHHBBH4s4s")
FLAG_DF = 0b010
FLAG_MF = 0b001


class IpProto(IntEnum):
    ICMP = 1
    TCP = 6
    UDP = 17


@dataclass(slots=True, frozen=True)
class IPv4:
    """IPv4 packet. ``total_length`` and the IHL are derived from ``options`` and ``payload``.

    ``checksum=None`` lets :meth:`pack` compute it; a fixed value is sent as is (attacks, fuzzing).
    After :meth:`unpack`, ``checksum`` holds the received value and ``checksum_valid`` the result
    of the check. Devices drop invalid ones (``drop(bad_checksum)``); it is not a parse error.
    """

    src: IPv4Address
    dst: IPv4Address
    proto: int
    payload: bytes = b""
    ttl: int = 64
    tos: int = 0
    ident: int = 0
    flags: int = 0  # 3 bits: reserved, DF, MF
    frag_offset: int = 0  # in units of 8 bytes
    options: bytes = b""
    checksum: int | None = field(default=None, compare=False)
    checksum_valid: bool = field(default=True, compare=False)

    @property
    def header_len(self) -> int:
        return IPV4_MIN_HEADER_LEN + len(self.options)

    @property
    def df(self) -> bool:
        return bool(self.flags & FLAG_DF)

    @property
    def mf(self) -> bool:
        return bool(self.flags & FLAG_MF)

    @property
    def is_fragment(self) -> bool:
        return self.mf or self.frag_offset != 0

    def pack(self) -> bytes:
        if len(self.options) % 4 or len(self.options) > 40:
            raise ValueError(f"options must be a multiple of 4 bytes and at most 40, got {len(self.options)}")
        if not 0 <= self.flags <= 0b111 or not 0 <= self.frag_offset <= 0x1FFF:
            raise ValueError(f"invalid flags {self.flags} or fragment offset {self.frag_offset}")
        if self.checksum is not None and not 0 <= self.checksum <= 0xFFFF:
            raise ValueError(f"checksum must fit in 16 bits, got {self.checksum}")
        total = self.header_len + len(self.payload)
        if total > 0xFFFF:
            raise ValueError(f"total length {total} exceeds 65535")
        try:
            header = (
                _HEADER.pack(
                    0x40 | (self.header_len // 4),
                    self.tos,
                    total,
                    self.ident,
                    (self.flags << 13) | self.frag_offset,
                    self.ttl,
                    self.proto,
                    0,
                    self.src.packed,
                    self.dst.packed,
                )
                + self.options
            )
        except struct.error as exc:
            raise ValueError(f"IPv4 field out of range: {exc}") from exc
        checksum = internet_checksum(header) if self.checksum is None else self.checksum
        return header[:10] + checksum.to_bytes(2, "big") + header[12:] + self.payload

    @classmethod
    def unpack(cls, data: bytes) -> "IPv4":
        """Parse a packet; bytes after ``total_length`` (Ethernet padding) are ignored."""
        if len(data) < IPV4_MIN_HEADER_LEN:
            raise ParseError("ipv4", len(data), f"truncated header ({len(data)} < 20 bytes)")
        ver_ihl, tos, total, ident, flags_frag, ttl, proto, checksum, src, dst = _HEADER.unpack_from(data)
        if ver_ihl >> 4 != 4:
            raise ParseError("ipv4", 0, f"version {ver_ihl >> 4} != 4")
        header_len = (ver_ihl & 0x0F) * 4
        if header_len < IPV4_MIN_HEADER_LEN:
            raise ParseError("ipv4", 0, f"IHL {ver_ihl & 0x0F} < 5")
        if len(data) < header_len:
            raise ParseError("ipv4", len(data), f"truncated header ({len(data)} < {header_len} bytes)")
        if total < header_len:
            raise ParseError("ipv4", 2, f"total length {total} < header length {header_len}")
        if total > len(data):
            raise ParseError("ipv4", 2, f"total length {total} exceeds {len(data)} available bytes")
        return cls(
            src=IPv4Address(src),
            dst=IPv4Address(dst),
            proto=proto,
            payload=bytes(data[header_len:total]),
            ttl=ttl,
            tos=tos,
            ident=ident,
            flags=flags_frag >> 13,
            frag_offset=flags_frag & 0x1FFF,
            options=bytes(data[IPV4_MIN_HEADER_LEN:header_len]),
            checksum=checksum,
            checksum_valid=internet_checksum(data[:header_len]) == 0,
        )

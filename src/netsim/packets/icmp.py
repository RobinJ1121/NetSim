"""ICMP messages (RFC 792). Unknown types are kept, so ACLs and the fuzzer can use them."""

import struct
from dataclasses import dataclass, field
from enum import IntEnum

from netsim.packets.checksum import internet_checksum
from netsim.packets.errors import ParseError

ICMP_HEADER_LEN = 8
_HEADER = struct.Struct("!BBHI")


class IcmpType(IntEnum):
    ECHO_REPLY = 0
    DEST_UNREACHABLE = 3
    ECHO_REQUEST = 8
    TIME_EXCEEDED = 11


class UnreachableCode(IntEnum):
    NET = 0
    HOST = 1
    PROTOCOL = 2
    PORT = 3
    ADMIN_PROHIBITED = 13


@dataclass(slots=True, frozen=True)
class ICMP:
    """ICMP message: ``rest`` is the 4-byte field after the checksum (for echo: ident and seq).

    Checksum handling is the same as for :class:`~netsim.packets.ipv4.IPv4`.
    """

    type: int
    code: int = 0
    rest: int = 0
    payload: bytes = b""
    checksum: int | None = field(default=None, compare=False)
    checksum_valid: bool = field(default=True, compare=False)

    @classmethod
    def echo_request(cls, ident: int, seq: int, data: bytes = b"") -> "ICMP":
        return cls(IcmpType.ECHO_REQUEST, 0, _echo_rest(ident, seq), data)

    @classmethod
    def echo_reply(cls, ident: int, seq: int, data: bytes = b"") -> "ICMP":
        return cls(IcmpType.ECHO_REPLY, 0, _echo_rest(ident, seq), data)

    @classmethod
    def unreachable(cls, code: UnreachableCode, original: bytes) -> "ICMP":
        """Destination unreachable, quoting the original IP header plus 8 bytes."""
        return cls(IcmpType.DEST_UNREACHABLE, code, 0, _quote(original))

    @classmethod
    def time_exceeded(cls, original: bytes) -> "ICMP":
        """TTL exceeded in transit (code 0), quoting the original IP header plus 8 bytes."""
        return cls(IcmpType.TIME_EXCEEDED, 0, 0, _quote(original))

    @property
    def ident(self) -> int:
        return self.rest >> 16

    @property
    def seq(self) -> int:
        return self.rest & 0xFFFF

    def pack(self) -> bytes:
        if self.checksum is not None and not 0 <= self.checksum <= 0xFFFF:
            raise ValueError(f"checksum must fit in 16 bits, got {self.checksum}")
        try:
            message = _HEADER.pack(self.type, self.code, 0, self.rest) + self.payload
        except struct.error as exc:
            raise ValueError(f"ICMP field out of range: {exc}") from exc
        checksum = internet_checksum(message) if self.checksum is None else self.checksum
        return message[:2] + checksum.to_bytes(2, "big") + message[4:]

    @classmethod
    def unpack(cls, data: bytes) -> "ICMP":
        """Parse a whole ICMP message (the IPv4 payload)."""
        if len(data) < ICMP_HEADER_LEN:
            raise ParseError("icmp", len(data), f"truncated header ({len(data)} < {ICMP_HEADER_LEN} bytes)")
        icmp_type, code, checksum, rest = _HEADER.unpack_from(data)
        return cls(
            type=icmp_type,
            code=code,
            rest=rest,
            payload=bytes(data[ICMP_HEADER_LEN:]),
            checksum=checksum,
            checksum_valid=internet_checksum(data) == 0,
        )


def _echo_rest(ident: int, seq: int) -> int:
    if not 0 <= ident <= 0xFFFF or not 0 <= seq <= 0xFFFF:
        raise ValueError(f"echo ident and seq must fit in 16 bits, got {ident}, {seq}")
    return (ident << 16) | seq


def _quote(original: bytes) -> bytes:
    header_len = (original[0] & 0x0F) * 4 if original else 0
    return bytes(original[: header_len + 8])

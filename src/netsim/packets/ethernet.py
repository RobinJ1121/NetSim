"""Ethernet II frames (no FCS, no padding to 60 bytes)."""

import struct
from dataclasses import dataclass
from enum import IntEnum

from netsim.packets.addr import MacAddress
from netsim.packets.errors import ParseError

ETH_HEADER_LEN = 14
# Values below 0x0600 are an 802.3 length field, not an EtherType.
_MIN_ETHERTYPE = 0x0600
_HEADER = struct.Struct("!6s6sH")


class EtherType(IntEnum):
    IPV4 = 0x0800
    ARP = 0x0806


@dataclass(slots=True, frozen=True)
class Ethernet:
    """Ethernet II frame. ``ethertype`` stays an ``int`` so unknown types survive a round trip."""

    dst: MacAddress
    src: MacAddress
    ethertype: int
    payload: bytes = b""

    def pack(self) -> bytes:
        if not _MIN_ETHERTYPE <= self.ethertype <= 0xFFFF:
            raise ValueError(f"EtherType must be in 0x0600..0xffff, got {self.ethertype:#x}")
        return _HEADER.pack(self.dst.packed, self.src.packed, self.ethertype) + self.payload

    @classmethod
    def unpack(cls, data: bytes) -> "Ethernet":
        if len(data) < ETH_HEADER_LEN:
            raise ParseError(
                "ethernet", len(data), f"truncated header ({len(data)} < {ETH_HEADER_LEN} bytes)"
            )
        dst, src, ethertype = _HEADER.unpack_from(data)
        if ethertype < _MIN_ETHERTYPE:
            raise ParseError("ethernet", 12, f"802.3 length field {ethertype:#06x} is not supported")
        return cls(MacAddress(dst), MacAddress(src), ethertype, bytes(data[ETH_HEADER_LEN:]))

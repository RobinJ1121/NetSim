"""ARP for Ethernet/IPv4 (RFC 826). Other hardware or protocol types are rejected."""

import struct
from dataclasses import dataclass
from enum import IntEnum
from ipaddress import IPv4Address

from netsim.packets.addr import MacAddress
from netsim.packets.errors import ParseError

ARP_LEN = 28
_HTYPE_ETHERNET = 1
_PTYPE_IPV4 = 0x0800
_FORMAT = struct.Struct("!HHBBH6s4s6s4s")


class ArpOp(IntEnum):
    REQUEST = 1
    REPLY = 2


@dataclass(slots=True, frozen=True)
class ARP:
    """ARP message: sender/target hardware (``sha``/``tha``) and protocol (``spa``/``tpa``) addresses."""

    op: ArpOp
    sha: MacAddress
    spa: IPv4Address
    tha: MacAddress
    tpa: IPv4Address

    def pack(self) -> bytes:
        op = ArpOp(self.op)  # ValueError for unsupported operations
        return _FORMAT.pack(
            _HTYPE_ETHERNET,
            _PTYPE_IPV4,
            6,
            4,
            op,
            self.sha.packed,
            self.spa.packed,
            self.tha.packed,
            self.tpa.packed,
        )

    @classmethod
    def unpack(cls, data: bytes) -> "ARP":
        """Parse the first 28 bytes; trailing bytes (Ethernet padding) are ignored."""
        if len(data) < ARP_LEN:
            raise ParseError("arp", len(data), f"truncated message ({len(data)} < {ARP_LEN} bytes)")
        htype, ptype, hlen, plen, op, sha, spa, tha, tpa = _FORMAT.unpack_from(data)
        if htype != _HTYPE_ETHERNET:
            raise ParseError("arp", 0, f"unsupported hardware type {htype}")
        if ptype != _PTYPE_IPV4:
            raise ParseError("arp", 2, f"unsupported protocol type {ptype:#06x}")
        if hlen != 6:
            raise ParseError("arp", 4, f"hardware address length {hlen} != 6")
        if plen != 4:
            raise ParseError("arp", 5, f"protocol address length {plen} != 4")
        if op not in _OPS:
            raise ParseError("arp", 6, f"unsupported operation {op}")
        return cls(ArpOp(op), MacAddress(sha), IPv4Address(spa), MacAddress(tha), IPv4Address(tpa))


_OPS = frozenset(int(op) for op in ArpOp)

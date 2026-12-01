"""Internet checksum (RFC 1071), shared by IPv4, ICMP and UDP."""

import struct


def internet_checksum(data: bytes) -> int:
    """One's complement of the one's complement sum of all big-endian 16-bit words.

    Over data that already contains a correct checksum, the result is 0.
    """
    if len(data) % 2:
        data += b"\x00"
    total: int = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF

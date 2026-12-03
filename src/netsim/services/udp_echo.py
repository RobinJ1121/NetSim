"""UDP echo (RFC 862): every datagram is sent back unchanged."""

from ipaddress import IPv4Address
from typing import ClassVar

from netsim.services.base import Service


class UdpEcho(Service):
    kind: ClassVar[str] = "udp_echo"

    def handle(self, src: IPv4Address, sport: int, payload: bytes) -> bytes:
        return payload

"""Application-layer services bound to ports."""

from netsim.services.base import Service
from netsim.services.udp_echo import UdpEcho

SERVICES: dict[str, type[Service]] = {UdpEcho.kind: UdpEcho}


def create_service(kind: str, port: int) -> Service:
    """Build a built-in service by its scenario name, e.g. ``create_service("udp_echo", 7)``."""
    try:
        cls = SERVICES[kind]
    except KeyError:
        raise ValueError(f"unknown service kind {kind!r}, known: {sorted(SERVICES)}") from None
    return cls(port)


__all__ = ["SERVICES", "Service", "UdpEcho", "create_service"]

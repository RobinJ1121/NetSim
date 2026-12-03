"""Base class for application services on hosts (UDP until TCP arrives in phase 2a)."""

from abc import ABC, abstractmethod
from ipaddress import IPv4Address
from typing import ClassVar

from netsim.core import TraceKind
from netsim.devices import Host


class Service(ABC):
    """A service bound to a UDP port of a host.

    Subclasses set :attr:`kind` and implement :meth:`handle`. The base class emits
    ``service_rx`` for every datagram and, if :meth:`handle` returns bytes, sends them back to
    the sender from the service port and emits ``service_tx``. Both events carry the label
    of the request.
    """

    kind: ClassVar[str]

    def __init__(self, port: int) -> None:
        if not 0 < port <= 0xFFFF:
            raise ValueError(f"service port must be 1-65535, got {port}")
        self.port = port
        self.host: Host | None = None

    @abstractmethod
    def handle(self, src: IPv4Address, sport: int, payload: bytes) -> bytes | None:
        """Process one request; return the reply payload or None for no reply."""

    def install(self, host: Host) -> None:
        """Bind the service port on ``host``. Raises ``ValueError`` if the port is taken."""
        if self.host is not None:
            raise ValueError(f"{self.kind} on port {self.port} is already installed on {self.host.name}")
        host.bind_udp(self.port, self._receive)
        self.host = host

    def uninstall(self) -> None:
        if self.host is not None:
            self.host.unbind_udp(self.port)
            self.host = None

    def _receive(self, src: IPv4Address, sport: int, payload: bytes) -> None:
        host = self.host
        assert host is not None  # the port is only bound while installed
        host.trace(TraceKind.SERVICE_RX, **self._details(src, sport, payload))
        reply = self.handle(src, sport, payload)
        if reply is not None and host.send_udp(src, sport, reply, sport=self.port):
            host.trace(TraceKind.SERVICE_TX, **self._details(src, sport, reply))

    def _details(self, peer: IPv4Address, sport: int, payload: bytes) -> dict[str, str | int]:
        return {
            "service": self.kind,
            "port": self.port,
            "peer": str(peer),
            "sport": sport,
            "size": len(payload),
        }

    def __repr__(self) -> str:
        return f"{type(self).__name__}(port={self.port})"

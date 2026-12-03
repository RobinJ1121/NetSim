from ipaddress import IPv4Address, IPv4Interface
from typing import ClassVar

import pytest

from netsim.core import Simulator, TraceEvent, TraceKind
from netsim.devices import Host, Switch
from netsim.net import FrameContext, Link
from netsim.packets import IcmpType
from netsim.services import SERVICES, Service, UdpEcho, create_service

CLIENT, SERVER = IPv4Address("10.0.0.1"), IPv4Address("10.0.0.2")


class Lab:
    """client and server on one switch."""

    def __init__(self) -> None:
        self.sim = Simulator(seed=9)
        self.events: list[TraceEvent] = []
        self.sim.bus.subscribe(self.events.append)
        self.ctx = FrameContext(self.sim)
        sw = Switch(self.ctx, "sw1", ports=2)
        self.client, self.server = Host(self.ctx, "client"), Host(self.ctx, "server")
        for i, (host, ip) in enumerate([(self.client, CLIENT), (self.server, SERVER)]):
            host.add_interface("eth0", ip=IPv4Interface(f"{ip}/24"))
            Link(
                host.interfaces["eth0"],
                sw.interfaces[f"p{i + 1}"],
                bandwidth_bps=100_000_000,
                latency_ns=1_000_000,
            )
        self.replies: list[tuple[IPv4Address, int, bytes]] = []
        self.client.bind_udp(5000, lambda src, sport, data: self.replies.append((src, sport, data)))
        self.icmp: list[int] = []
        self.client.on_icmp = lambda _ip, icmp: self.icmp.append(icmp.type)

    def request(self, dport: int, payload: bytes) -> None:
        with self.ctx.acting_as("legit:web"):
            self.client.send_udp(SERVER, dport, payload, sport=5000)
        self.sim.run()

    def service_events(self) -> list[tuple[TraceKind, str | None, dict[str, object]]]:
        kinds = (TraceKind.SERVICE_RX, TraceKind.SERVICE_TX)
        return [(e.kind, e.label, dict(e.data)) for e in self.events if e.kind in kinds]


def test_udp_echo_roundtrip() -> None:
    lab = Lab()
    UdpEcho(7).install(lab.server)
    lab.request(7, b"hello")
    assert lab.replies == [(SERVER, 7, b"hello")]
    details = {"service": "udp_echo", "port": 7, "peer": str(CLIENT), "sport": 5000, "size": 5}
    assert lab.service_events() == [
        (TraceKind.SERVICE_RX, "legit:web", details),
        (TraceKind.SERVICE_TX, "legit:web", details),
    ]
    tx = next(e for e in lab.events if e.kind == TraceKind.SERVICE_TX)
    assert tx.node == "server"


class Sink(Service):
    kind: ClassVar[str] = "sink"

    def __init__(self, port: int) -> None:
        super().__init__(port)
        self.seen: list[bytes] = []

    def handle(self, src: IPv4Address, sport: int, payload: bytes) -> None:
        self.seen.append(payload)


def test_service_without_reply() -> None:
    lab = Lab()
    sink = Sink(9)
    sink.install(lab.server)
    lab.request(9, b"x" * 100)
    assert sink.seen == [b"x" * 100]
    assert lab.replies == []
    assert [kind for kind, _, _ in lab.service_events()] == [TraceKind.SERVICE_RX]


def test_uninstall_closes_the_port() -> None:
    lab = Lab()
    echo = UdpEcho(7)
    echo.install(lab.server)
    echo.uninstall()
    assert echo.host is None
    lab.request(7, b"hello")
    assert lab.replies == []
    assert lab.icmp == [IcmpType.DEST_UNREACHABLE]
    echo.install(lab.server)  # can be installed again
    lab.request(7, b"again")
    assert lab.replies == [(SERVER, 7, b"again")]


def test_port_conflicts_and_validation() -> None:
    lab = Lab()
    echo = UdpEcho(7)
    echo.install(lab.server)
    with pytest.raises(ValueError, match="already bound"):
        UdpEcho(7).install(lab.server)
    with pytest.raises(ValueError, match="already installed"):
        echo.install(lab.client)
    for port in (0, 65536):
        with pytest.raises(ValueError, match="1-65535"):
            UdpEcho(port)


def test_registry() -> None:
    assert {"udp_echo": UdpEcho} == SERVICES
    service = create_service("udp_echo", 7)
    assert isinstance(service, UdpEcho)
    assert service.port == 7
    with pytest.raises(ValueError, match="unknown service kind 'http'"):
        create_service("http", 80)


def test_same_seed_same_trace() -> None:
    def trace() -> list[str]:
        lab = Lab()
        UdpEcho(7).install(lab.server)
        lab.request(7, b"a")
        lab.request(7, b"b")
        return [e.to_json() for e in lab.events]

    assert trace() == trace()

"""IPv4 router: static routing (LPM), TTL handling, ICMP errors (RFC 1812)."""

from dataclasses import replace
from ipaddress import IPv4Address, IPv4Interface, IPv4Network

from netsim.devices.node import DEFAULT_CPU_QUEUE_CAPACITY, Node
from netsim.net import DEFAULT_MTU, DEFAULT_QUEUE_CAPACITY, FrameContext, Interface
from netsim.packets import (
    ICMP,
    UDP,
    IcmpType,
    IpProto,
    IPv4,
    MacAddress,
    ParsedPacket,
    ParseError,
    UnreachableCode,
    parse_frame,
)
from netsim.stack import Arp, Route, RoutingTable

ROUTER_CPU_PPS = 50_000
# Source quench, redirect, parameter problem plus the two the simulator generates.
ICMP_ERROR_TYPES = frozenset({IcmpType.DEST_UNREACHABLE, 4, 5, IcmpType.TIME_EXCEEDED, 12})
_LIMITED_BROADCAST = IPv4Address("255.255.255.255")


class Router(Node):
    """A router. Default ``cpu_pps`` is 50 000 (ARCHITECTURE §4).

    Each interface with an IP adds a connected route; :meth:`add_route` adds static ones.
    Forwarded packets get TTL - 1 and a new header checksum; everything else is kept.
    """

    def __init__(
        self,
        ctx: FrameContext,
        name: str,
        *,
        cpu_pps: int | None = ROUTER_CPU_PPS,
        cpu_queue_capacity: int = DEFAULT_CPU_QUEUE_CAPACITY,
    ) -> None:
        super().__init__(ctx, name, cpu_pps=cpu_pps, cpu_queue_capacity=cpu_queue_capacity)
        self.arp = Arp(self)
        self.routes = RoutingTable()

    def add_interface(
        self,
        name: str,
        *,
        mac: MacAddress | None = None,
        ip: IPv4Interface | None = None,
        mtu: int = DEFAULT_MTU,
        queue_capacity: int = DEFAULT_QUEUE_CAPACITY,
    ) -> Interface:
        iface = super().add_interface(name, mac=mac, ip=ip, mtu=mtu, queue_capacity=queue_capacity)
        if ip is not None:
            self.routes.add(Route(ip.network, name))
        return iface

    def add_route(
        self, prefix: IPv4Network | str, *, via: IPv4Address | None = None, iface: str | None = None
    ) -> Route:
        """Add a static route. ``via`` must lie in a connected network; without it, ``iface`` is used."""
        if iface is None:
            connected = self.routes.lookup(via) if via is not None else None
            if connected is None or connected.next_hop is not None:
                raise ValueError(f"{self.name}: next hop {via} is not in a connected network")
            iface = connected.iface
        elif iface not in self.interfaces or self.interfaces[iface].ip is None:
            raise ValueError(f"{self.name}: no interface {iface!r} with an IP address")
        route = Route(IPv4Network(prefix), iface, via)
        self.routes.add(route)
        return route

    def send_ip(
        self, dst: IPv4Address, proto: int, payload: bytes, *, src: IPv4Address | None = None
    ) -> bool:
        """Originate an IPv4 packet (ICMP replies and errors)."""
        route = self.routes.lookup(dst)
        if route is None:
            self.drop("no_route", dst=str(dst))
            return False
        out = self.interfaces[route.iface]
        assert out.ip is not None  # connected and static routes require an IP
        packet = IPv4(src or out.ip.ip, dst, proto, payload).pack()
        self.arp.send_ip(out, route.next_hop or dst, packet)
        return True

    # --- receiving ---------------------------------------------------------------------------

    def process(self, iface: str, frame: bytes) -> None:
        port = self.interfaces[iface]
        try:
            pkt = parse_frame(frame)
        except ParseError as exc:
            self.parse_error(iface, exc)
            return
        if pkt.eth.dst != port.mac and not pkt.eth.dst.is_broadcast:
            self.drop("not_for_me", iface=iface)
            return
        if pkt.arp is not None:
            self.arp.handle(port, pkt.arp)
            return
        ip = pkt.ip
        if ip is None:
            self.drop("unsupported_ethertype", iface=iface)
        elif not ip.checksum_valid:
            self.drop("bad_checksum", iface=iface)
        elif any(i.ip is not None and i.ip.ip == ip.dst for i in self.interfaces.values()):
            self._deliver(port, ip, pkt.l4, pkt.eth.payload)
        elif pkt.eth.dst.is_broadcast or ip.dst.is_multicast or ip.dst == _LIMITED_BROADCAST:
            self.drop("not_for_me", iface=iface)  # broadcasts are never routed
        else:
            self._forward(port, pkt, ip)

    def _deliver(self, port: Interface, ip: IPv4, l4: ICMP | UDP | None, raw: bytes) -> None:
        if ip.is_fragment:
            self.drop("fragment_unsupported", iface=port.name)
        elif l4 is not None and not l4.checksum_valid:
            self.drop("bad_checksum", iface=port.name)
        elif isinstance(l4, ICMP):
            if l4.type == IcmpType.ECHO_REQUEST:
                reply = ICMP.echo_reply(l4.ident, l4.seq, l4.payload)
                self.send_ip(ip.src, IpProto.ICMP, reply.pack(), src=ip.dst)
        elif isinstance(l4, UDP):
            self._icmp_error(port, ip, l4, ICMP.unreachable(UnreachableCode.PORT, raw))
        else:
            self._icmp_error(port, ip, l4, ICMP.unreachable(UnreachableCode.PROTOCOL, raw))

    def _forward(self, port: Interface, pkt: ParsedPacket, ip: IPv4) -> None:
        l4, raw = pkt.l4, pkt.eth.payload
        if ip.ttl <= 1:
            self.drop("ttl_exceeded", iface=port.name)
            self._icmp_error(port, ip, l4, ICMP.time_exceeded(raw))
            return
        route = self.routes.lookup(ip.dst)
        if route is None:
            self.drop("no_route", dst=str(ip.dst))
            self._icmp_error(port, ip, l4, ICMP.unreachable(UnreachableCode.NET, raw))
            return
        if not self._permit_out(pkt, route.iface):
            return
        packet = replace(ip, ttl=ip.ttl - 1, checksum=None).pack()
        self.arp.send_ip(self.interfaces[route.iface], route.next_hop or ip.dst, packet)

    def _permit_out(self, pkt: ParsedPacket, iface: str) -> bool:
        """Hook before a forwarded packet leaves on ``iface`` (egress ACL of the firewall)."""
        return True

    def _icmp_error(self, port: Interface, ip: IPv4, l4: ICMP | UDP | None, error: ICMP) -> None:
        """Send ``error`` back to the source, unless RFC 1812 §4.3.2.7 forbids it."""
        if (
            port.ip is None
            or ip.frag_offset != 0
            or (isinstance(l4, ICMP) and l4.type in ICMP_ERROR_TYPES)
            or ip.src.is_unspecified
            or ip.src.is_multicast
            or ip.src == _LIMITED_BROADCAST
        ):
            return
        self.send_ip(ip.src, IpProto.ICMP, error.pack(), src=port.ip.ip)

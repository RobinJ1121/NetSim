"""End host: IPv4 delivery, ICMP echo, UDP sockets, default gateway. Hosts do not forward."""

from collections.abc import Callable
from ipaddress import IPv4Address

from netsim.devices.node import DEFAULT_CPU_QUEUE_CAPACITY, Node
from netsim.net import FrameContext, Interface
from netsim.packets import (
    ICMP,
    UDP,
    IcmpType,
    IpProto,
    IPv4,
    ParsedPacket,
    ParseError,
    UnreachableCode,
    parse_frame,
)
from netsim.stack import Arp

HOST_CPU_PPS = 2000
EPHEMERAL_PORTS = range(49152, 65536)

# (source IP, source port, payload)
UdpHandler = Callable[[IPv4Address, int, bytes], object]
# (IPv4 header, ICMP message) for everything except echo requests, which the host answers itself
IcmpHandler = Callable[[IPv4, ICMP], object]
# (interface, parsed frame): a copy of every parsable frame the host receives (attack sniffers)
Tap = Callable[[str, ParsedPacket], object]


class Host(Node):
    """A host with one or more interfaces. Default ``cpu_pps`` is 2000 (ARCHITECTURE §4)."""

    def __init__(
        self,
        ctx: FrameContext,
        name: str,
        *,
        gateway: IPv4Address | None = None,
        cpu_pps: int | None = HOST_CPU_PPS,
        cpu_queue_capacity: int = DEFAULT_CPU_QUEUE_CAPACITY,
    ) -> None:
        super().__init__(ctx, name, cpu_pps=cpu_pps, cpu_queue_capacity=cpu_queue_capacity)
        self.gateway = gateway
        self.arp = Arp(self)
        self.on_icmp: IcmpHandler | None = None
        self._udp: dict[int, UdpHandler] = {}
        self._taps: list[Tap] = []
        self._next_port = EPHEMERAL_PORTS.start

    # --- sockets -----------------------------------------------------------------------------

    def bind_udp(self, port: int, handler: UdpHandler) -> None:
        if port in self._udp:
            raise ValueError(f"{self.name}: UDP port {port} is already bound")
        self._udp[port] = handler

    def unbind_udp(self, port: int) -> None:
        self._udp.pop(port, None)

    def add_tap(self, tap: Tap) -> None:
        """Get every parsable received frame, before the host checks it (like a sniffer)."""
        self._taps.append(tap)

    def remove_tap(self, tap: Tap) -> None:
        if tap in self._taps:
            self._taps.remove(tap)

    def ephemeral_port(self) -> int:
        """Next free source port, deterministic from 49152 upwards (wraps around)."""
        for _ in EPHEMERAL_PORTS:
            port = self._next_port
            self._next_port = port + 1 if port + 1 in EPHEMERAL_PORTS else EPHEMERAL_PORTS.start
            if port not in self._udp:
                return port
        raise RuntimeError(f"{self.name}: no free ephemeral port")

    # --- sending -----------------------------------------------------------------------------

    def route(self, dst: IPv4Address) -> tuple[Interface, IPv4Address] | None:
        """Outgoing interface and next hop: directly connected, else the default gateway."""
        for iface in self.interfaces.values():
            if iface.ip is not None and dst in iface.ip.network:
                return iface, dst
        if self.gateway is not None:
            for iface in self.interfaces.values():
                if iface.ip is not None and self.gateway in iface.ip.network:
                    return iface, self.gateway
        return None

    def send_ip(
        self, dst: IPv4Address, proto: int, payload: bytes, *, src: IPv4Address | None = None
    ) -> bool:
        """Send an IPv4 packet. ``src`` overrides the source address (spoofing)."""
        hop = self._route_or_drop(dst)
        if hop is None:
            return False
        iface, next_hop = hop
        assert iface.ip is not None
        self.arp.send_ip(iface, next_hop, IPv4(src or iface.ip.ip, dst, proto, payload).pack())
        return True

    def send_udp(
        self,
        dst: IPv4Address,
        dport: int,
        payload: bytes,
        *,
        sport: int | None = None,
        src: IPv4Address | None = None,
    ) -> bool:
        """Send a UDP datagram; without ``sport`` an ephemeral port is used."""
        hop = self._route_or_drop(dst)
        if hop is None:
            return False
        iface, next_hop = hop
        assert iface.ip is not None
        source = src or iface.ip.ip
        segment = UDP(sport if sport is not None else self.ephemeral_port(), dport, payload).pack(source, dst)
        self.arp.send_ip(iface, next_hop, IPv4(source, dst, IpProto.UDP, segment).pack())
        return True

    def send_packet(self, packet: IPv4) -> bool:
        """Route a prebuilt IPv4 packet (own TTL, flags, checksum) by its destination."""
        hop = self._route_or_drop(packet.dst)
        if hop is None:
            return False
        iface, next_hop = hop
        self.arp.send_ip(iface, next_hop, packet.pack())
        return True

    def ping(self, dst: IPv4Address, ident: int, seq: int, data: bytes = b"") -> bool:
        return self.send_ip(dst, IpProto.ICMP, ICMP.echo_request(ident, seq, data).pack())

    def _route_or_drop(self, dst: IPv4Address) -> tuple[Interface, IPv4Address] | None:
        hop = self.route(dst)
        if hop is None:
            self.drop("no_route", dst=str(dst))
        return hop

    # --- receiving ---------------------------------------------------------------------------

    def process(self, iface: str, frame: bytes) -> None:
        port = self.interfaces[iface]
        try:
            pkt = parse_frame(frame)
        except ParseError as exc:
            self.parse_error(iface, exc)
            return
        for tap in tuple(self._taps):  # a tap may remove itself
            tap(iface, pkt)
        if not pkt.checksums_valid:
            self.drop("bad_checksum", iface=iface)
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
        elif ip.is_fragment:
            self.drop("fragment_unsupported", iface=iface)
        elif not any(i.ip is not None and i.ip.ip == ip.dst for i in self.interfaces.values()):
            self.drop("not_for_me", iface=iface)
        elif isinstance(pkt.l4, ICMP):
            self._receive_icmp(ip, pkt.l4)
        elif isinstance(pkt.l4, UDP):
            self._receive_udp(ip, pkt.l4, pkt.eth.payload)
        else:
            self.drop("proto_unsupported", iface=iface, proto=ip.proto)

    def _receive_icmp(self, ip: IPv4, icmp: ICMP) -> None:
        if icmp.type == IcmpType.ECHO_REQUEST:
            reply = ICMP.echo_reply(icmp.ident, icmp.seq, icmp.payload)
            self.send_ip(ip.src, IpProto.ICMP, reply.pack(), src=ip.dst)
        elif self.on_icmp is not None:
            self.on_icmp(ip, icmp)

    def _receive_udp(self, ip: IPv4, udp: UDP, ip_bytes: bytes) -> None:
        handler = self._udp.get(udp.dport)
        if handler is not None:
            handler(ip.src, udp.sport, udp.payload)
            return
        unreachable = ICMP.unreachable(UnreachableCode.PORT, ip_bytes)
        self.send_ip(ip.src, IpProto.ICMP, unreachable.pack(), src=ip.dst)

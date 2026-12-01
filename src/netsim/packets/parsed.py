"""Layer-by-layer parsing of a whole Ethernet frame into a :class:`ParsedPacket`."""

from dataclasses import dataclass

from netsim.packets.arp import ARP
from netsim.packets.ethernet import Ethernet, EtherType
from netsim.packets.icmp import ICMP
from netsim.packets.ipv4 import IpProto, IPv4
from netsim.packets.udp import UDP


@dataclass(slots=True, frozen=True)
class ParsedPacket:
    """A parsed frame. It carries no ground-truth label; devices, ACLs and IDS all see this type.

    ``payload`` is the innermost unparsed data: the L4 payload, or the IP/Ethernet payload if
    no further layer was parsed (unknown EtherType or protocol, fragments).
    """

    raw: bytes
    eth: Ethernet
    arp: ARP | None = None
    ip: IPv4 | None = None
    l4: ICMP | UDP | None = None  # TCP from phase 2a
    payload: bytes = b""

    @property
    def checksums_valid(self) -> bool:
        """True if every parsed layer with a checksum has a valid one (else ``drop(bad_checksum)``)."""
        ip_ok = self.ip is None or self.ip.checksum_valid
        l4_ok = self.l4 is None or self.l4.checksum_valid
        return ip_ok and l4_ok


def parse_frame(raw: bytes) -> ParsedPacket:
    """Parse Ethernet, then ARP or IPv4, then ICMP or UDP.

    Raises :class:`~netsim.packets.errors.ParseError` if any layer is invalid; a frame is either
    fully parsed or rejected. L4 of IPv4 fragments is not parsed (only the first has a header).
    """
    eth = Ethernet.unpack(raw)
    if eth.ethertype == EtherType.ARP:
        return ParsedPacket(raw, eth, arp=ARP.unpack(eth.payload))
    if eth.ethertype != EtherType.IPV4:
        return ParsedPacket(raw, eth, payload=eth.payload)
    ip = IPv4.unpack(eth.payload)
    l4: ICMP | UDP
    if ip.is_fragment:
        return ParsedPacket(raw, eth, ip=ip, payload=ip.payload)
    if ip.proto == IpProto.ICMP:
        l4 = ICMP.unpack(ip.payload)
    elif ip.proto == IpProto.UDP:
        l4 = UDP.unpack(ip.payload, ip.src, ip.dst)
    else:
        return ParsedPacket(raw, eth, ip=ip, payload=ip.payload)
    return ParsedPacket(raw, eth, ip=ip, l4=l4, payload=l4.payload)

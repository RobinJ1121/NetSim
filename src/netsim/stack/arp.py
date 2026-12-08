"""ARP resolution for IPv4 next hops: cache, pending queue, retries (RFC 826)."""

from dataclasses import dataclass, field
from functools import partial
from ipaddress import IPv4Address
from typing import TYPE_CHECKING

from netsim.core import NS_PER_SECOND, TimerHandle, TraceKind, TraceValue
from netsim.net import CauseToken, Interface
from netsim.packets import ARP, BROADCAST, ArpOp, Ethernet, EtherType, MacAddress

if TYPE_CHECKING:  # runtime import would be circular: devices.host uses this module
    from netsim.devices.node import Node

ARP_CACHE_TTL_NS = 60 * NS_PER_SECOND
ARP_RETRY_NS = NS_PER_SECOND
ARP_MAX_TRIES = 3
ARP_QUEUE_LEN = 3
_UNKNOWN_MAC = MacAddress(bytes(6))
_UNSPECIFIED = IPv4Address(0)

_Key = tuple[str, IPv4Address]  # (interface name, IP)


@dataclass(slots=True)
class _Pending:
    packets: list[tuple[bytes, CauseToken]] = field(default_factory=list)
    tries: int = 0
    timer: TimerHandle | None = None


class Arp:
    """ARP for one node. Packets waiting for resolution keep their own cause (label)."""

    def __init__(
        self,
        node: "Node",
        *,
        cache_ttl_ns: int = ARP_CACHE_TTL_NS,
        retry_ns: int = ARP_RETRY_NS,
        max_tries: int = ARP_MAX_TRIES,
        queue_len: int = ARP_QUEUE_LEN,
    ) -> None:
        self.node = node
        self.cache_ttl_ns = cache_ttl_ns
        self.retry_ns = retry_ns
        self.max_tries = max_tries
        self.queue_len = queue_len
        self._cache: dict[_Key, tuple[MacAddress, int]] = {}  # -> (MAC, expires at)
        self._pending: dict[_Key, _Pending] = {}

    def lookup(self, iface: str, ip: IPv4Address) -> MacAddress | None:
        """MAC of a live entry. Read-only: an expired entry stays stored until the data path drops it."""
        entry = self._cache.get((iface, ip))
        if entry is None or self.node.sim.now > entry[1]:
            return None
        return entry[0]

    @property
    def entries(self) -> dict[tuple[str, IPv4Address], tuple[MacAddress, int]]:
        """Stored entries, expired ones not yet dropped included: ``(iface, IP) -> (MAC, expires_ns)``.

        This is exactly the state that the ``arp_update`` events describe.
        """
        return dict(self._cache)

    def _resolve(self, iface: str, ip: IPv4Address) -> MacAddress | None:
        """Data-path lookup: drops an expired entry and reports it (``change=expired``)."""
        key = (iface, ip)
        entry = self._cache.get(key)
        if entry is None:
            return None
        mac, expires = entry
        if self.node.sim.now > expires:
            del self._cache[key]
            self.node.trace(TraceKind.ARP_UPDATE, change="expired", iface=iface, ip=str(ip), mac=str(mac))
            return None
        return mac

    def send_ip(self, iface: Interface, next_hop: IPv4Address, packet: bytes) -> None:
        """Send an IPv4 packet to ``next_hop`` on ``iface``, resolving its MAC first if needed."""
        mac = self._resolve(iface.name, next_hop)
        if mac is not None:
            iface.send(_frame(mac, iface, EtherType.IPV4, packet))
            return
        key = (iface.name, next_hop)
        pending = self._pending.get(key)
        if pending is None:
            pending = self._pending[key] = _Pending()
            pending.packets.append((packet, self.node.ctx.snapshot()))
            self._request(iface, next_hop, pending)
        elif len(pending.packets) < self.queue_len:
            pending.packets.append((packet, self.node.ctx.snapshot()))
        else:
            self.node.drop("arp_queue_full", iface=iface.name, next_hop=str(next_hop))

    def handle(self, iface: Interface, arp: ARP) -> None:
        """Process a received ARP message: learn, answer requests for us, release waiting packets."""
        if iface.ip is None or arp.spa == _UNSPECIFIED or arp.sha.is_multicast:
            return
        key = (iface.name, arp.spa)
        for_us = arp.tpa == iface.ip.ip
        if not for_us and key not in self._cache:
            return  # RFC 826: only update existing entries for third-party messages
        self._learn(key, arp.sha)
        if for_us and arp.op == ArpOp.REQUEST:
            reply = ARP(ArpOp.REPLY, iface.mac, iface.ip.ip, arp.sha, arp.spa)
            iface.send(_frame(arp.sha, iface, EtherType.ARP, reply.pack()))
        pending = self._pending.pop(key, None)
        if pending is not None:
            if pending.timer is not None:
                pending.timer.cancel()
            for packet, token in pending.packets:
                with self.node.ctx.restore(token):
                    iface.send(_frame(arp.sha, iface, EtherType.IPV4, packet))

    def _learn(self, key: _Key, mac: MacAddress) -> None:
        # An expired entry that is still stored counts as existing (RFC 826 check above as well).
        old = self._cache.get(key)
        expires = self.node.sim.now + self.cache_ttl_ns
        self._cache[key] = (mac, expires)
        iface, ip = key
        details: dict[str, TraceValue] = {"iface": iface, "ip": str(ip), "mac": str(mac)}
        details["expires_ns"] = expires
        if old is None:
            details["change"] = "new"
        else:
            details["change"] = "updated"
            if old[0] != mac:
                details["old_mac"] = str(old[0])
        self.node.trace(TraceKind.ARP_UPDATE, **details)

    def _request(self, iface: Interface, target: IPv4Address, pending: _Pending) -> None:
        assert iface.ip is not None
        pending.tries += 1
        request = ARP(ArpOp.REQUEST, iface.mac, iface.ip.ip, _UNKNOWN_MAC, target)
        iface.send(_frame(BROADCAST, iface, EtherType.ARP, request.pack()))
        pending.timer = self.node.sim.after(self.retry_ns, partial(self._retry, iface, target))

    def _retry(self, iface: Interface, target: IPv4Address) -> None:
        key = (iface.name, target)
        pending = self._pending[key]  # the timer is cancelled once the entry resolves
        if pending.tries >= self.max_tries:
            del self._pending[key]
            for _, token in pending.packets:
                with self.node.ctx.restore(token):
                    self.node.drop("arp_timeout", iface=iface.name, next_hop=str(target))
            return
        # Retries carry the label of the packet that started the resolution.
        with self.node.ctx.restore(pending.packets[0][1]):
            self._request(iface, target, pending)


def _frame(dst: MacAddress, iface: Interface, ethertype: int, payload: bytes) -> bytes:
    return Ethernet(dst, iface.mac, ethertype, payload).pack()

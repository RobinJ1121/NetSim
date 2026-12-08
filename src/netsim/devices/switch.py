"""Learning Ethernet switch. Switching is a hardware path: no CPU queue."""

from netsim.core import NS_PER_SECOND, TraceKind
from netsim.devices.node import Node
from netsim.net import FrameContext
from netsim.packets import Ethernet, MacAddress, ParseError

DEFAULT_MAC_AGING_NS = 300 * NS_PER_SECOND


class Switch(Node):
    """Learns source MACs per port; forwards known unicast, floods unknown and group addresses."""

    def __init__(
        self, ctx: FrameContext, name: str, *, ports: int = 4, mac_aging_ns: int = DEFAULT_MAC_AGING_NS
    ) -> None:
        super().__init__(ctx, name)
        if ports < 1 or mac_aging_ns <= 0:
            raise ValueError(f"invalid port count {ports} or MAC aging {mac_aging_ns}")
        self.mac_aging_ns = mac_aging_ns
        self._table: dict[MacAddress, tuple[str, int]] = {}  # MAC -> (port, last seen)
        for i in range(1, ports + 1):
            self.add_interface(f"p{i}")

    @property
    def mac_table(self) -> dict[MacAddress, str]:
        """Current (non-expired) MAC → port entries. Read-only."""
        return {mac: port for mac in self._table if (port := self.lookup(mac)) is not None}

    @property
    def entries(self) -> dict[MacAddress, tuple[str, int]]:
        """Stored entries, aged ones not yet dropped included: ``MAC -> (port, last seen ns)``.

        The ports are exactly the state that the ``mac_update`` events describe.
        """
        return dict(self._table)

    def lookup(self, mac: MacAddress) -> str | None:
        """Port of a live entry. Read-only: an aged entry stays stored until forwarding drops it."""
        entry = self._table.get(mac)
        if entry is None or self.sim.now - entry[1] > self.mac_aging_ns:
            return None
        return entry[0]

    def _learn(self, mac: MacAddress, port: str) -> None:
        # Refreshing on the same port is not reported: it happens for nearly every frame.
        old = self._table.get(mac)
        self._table[mac] = (port, self.sim.now)
        if old is None:
            self.trace(TraceKind.MAC_UPDATE, change="learned", mac=str(mac), port=port)
        elif old[0] != port:
            self.trace(TraceKind.MAC_UPDATE, change="moved", mac=str(mac), port=port, old_port=old[0])

    def _out_port(self, mac: MacAddress) -> str | None:
        """Forwarding lookup: drops an aged entry and reports it (``change=aged``)."""
        entry = self._table.get(mac)
        if entry is None:
            return None
        port, last_seen = entry
        if self.sim.now - last_seen > self.mac_aging_ns:
            del self._table[mac]
            self.trace(TraceKind.MAC_UPDATE, change="aged", mac=str(mac), port=port)
            return None
        return port

    def process(self, iface: str, frame: bytes) -> None:
        try:
            eth = Ethernet.unpack(frame)
        except ParseError as exc:
            self.parse_error(iface, exc)
            return
        if not eth.src.is_multicast:
            self._learn(eth.src, iface)
        out = None if eth.dst.is_multicast else self._out_port(eth.dst)
        if out is None:
            for name, port in self.interfaces.items():
                if name != iface and port.link is not None:
                    port.send(frame)
        elif out == iface:
            self.drop("same_port", iface=iface)
        else:
            self.interfaces[out].send(frame)

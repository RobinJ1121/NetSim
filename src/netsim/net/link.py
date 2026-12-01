"""Full-duplex point-to-point link with bandwidth and propagation latency."""

from netsim.core import NS_PER_SECOND
from netsim.net.interface import Interface


class Link:
    """Connects two interfaces. Each direction transmits independently (full duplex)."""

    __slots__ = ("a", "b", "bandwidth_bps", "latency_ns")

    def __init__(self, a: Interface, b: Interface, *, bandwidth_bps: int, latency_ns: int) -> None:
        if a is b:
            raise ValueError("a link needs two different interfaces")
        if a.link is not None or b.link is not None:
            raise ValueError(f"interface already connected: {a if a.link else b}")
        if bandwidth_bps <= 0 or latency_ns < 0:
            raise ValueError(f"invalid bandwidth {bandwidth_bps} bps or latency {latency_ns} ns")
        self.a = a
        self.b = b
        self.bandwidth_bps = bandwidth_bps
        self.latency_ns = latency_ns
        a.link = self
        b.link = self

    def peer(self, iface: Interface) -> Interface:
        return self.b if iface is self.a else self.a

    def serialization_ns(self, length: int) -> int:
        """Time to put ``length`` bytes on the wire: ``len·8/bw``, rounded to whole ns in integers."""
        return (length * 8 * NS_PER_SECOND + self.bandwidth_bps // 2) // self.bandwidth_bps

"""Network interface with MTU check and drop-tail egress queue."""

from collections import deque
from collections.abc import Callable
from functools import partial
from ipaddress import IPv4Interface
from typing import TYPE_CHECKING

from netsim.core import TraceKind
from netsim.net.context import FrameContext
from netsim.net.envelope import Envelope, FrameMeta
from netsim.packets import ETH_HEADER_LEN, MacAddress

if TYPE_CHECKING:
    from netsim.net.link import Link

DEFAULT_MTU = 1500
DEFAULT_QUEUE_CAPACITY = 64

# Device entry point: (interface name, frame bytes). Devices never see FrameMeta.
Receiver = Callable[[str, bytes], object]


class Interface:
    """One port of a node. Sends one frame at a time onto its link; others wait in a FIFO queue.

    ``queue_capacity`` counts waiting frames, not the one currently being transmitted.
    """

    __slots__ = (
        "_busy",
        "_queue",
        "ctx",
        "ip",
        "link",
        "mac",
        "mtu",
        "name",
        "node",
        "queue_capacity",
        "receiver",
    )

    def __init__(  # noqa: PLR0913 - optional settings are keyword-only
        self,
        ctx: FrameContext,
        node: str,
        name: str,
        mac: MacAddress,
        *,
        ip: IPv4Interface | None = None,
        mtu: int = DEFAULT_MTU,
        queue_capacity: int = DEFAULT_QUEUE_CAPACITY,
    ) -> None:
        if mtu < 1 or queue_capacity < 0:
            raise ValueError(f"invalid mtu {mtu} or queue capacity {queue_capacity}")
        self.ctx = ctx
        self.node = node
        self.name = name
        self.mac = mac
        self.ip = ip
        self.mtu = mtu
        self.queue_capacity = queue_capacity
        self.receiver: Receiver | None = None
        self.link: Link | None = None
        self._queue: deque[Envelope] = deque()
        self._busy = False

    @property
    def queue_len(self) -> int:
        return len(self._queue)

    def send(self, frame: bytes) -> bool:
        """Send a frame; label and cause come from the frame context. Returns False if dropped."""
        meta = self.ctx.new_meta()
        if len(frame) > self.mtu + ETH_HEADER_LEN:
            return self._drop(meta, "mtu_exceeded")
        if self.link is None:
            return self._drop(meta, "no_link")
        envelope = Envelope(frame, meta)
        if not self._busy:
            self._transmit(envelope)
        elif len(self._queue) < self.queue_capacity:
            self._queue.append(envelope)
        else:
            return self._drop(meta, "queue_full")
        return True

    def _drop(self, meta: FrameMeta, reason: str) -> bool:
        self.ctx.emit(TraceKind.DROP, self.node, meta, reason=reason, iface=self.name)
        return False

    def _transmit(self, envelope: Envelope) -> None:
        link = self.link
        assert link is not None
        self._busy = True
        self.ctx.emit(TraceKind.FRAME_TX, self.node, envelope.meta, frame=envelope.frame, iface=self.name)
        sim = self.ctx.sim
        tx_ns = link.serialization_ns(len(envelope.frame))
        sim.after(tx_ns, self._tx_done)
        sim.after(tx_ns + link.latency_ns, partial(link.peer(self)._deliver, envelope))

    def _tx_done(self) -> None:
        if self._queue:
            self._transmit(self._queue.popleft())
        else:
            self._busy = False

    def _deliver(self, envelope: Envelope) -> None:
        self.ctx.emit(TraceKind.FRAME_RX, self.node, envelope.meta, iface=self.name)
        if self.receiver is not None:
            with self.ctx.delivering(envelope.meta):
                self.receiver(self.name, envelope.frame)

    def __repr__(self) -> str:
        return f"Interface({self.node}:{self.name}, {self.mac}, ip={self.ip})"

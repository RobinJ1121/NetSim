"""Base class for all devices: interfaces, ingress fast path and CPU queue."""

from collections import deque
from functools import partial
from ipaddress import IPv4Interface

from netsim.core import NS_PER_SECOND, Simulator, TraceKind, TraceValue, derive_seed
from netsim.net import DEFAULT_MTU, DEFAULT_QUEUE_CAPACITY, FrameContext, FrameMeta, Interface
from netsim.packets import MacAddress, ParseError

DEFAULT_CPU_QUEUE_CAPACITY = 128


def derive_mac(seed: int, node: str, iface: str) -> MacAddress:
    """Deterministic unicast, locally administered MAC for an interface."""
    raw = derive_seed(seed, "mac", f"{node}.{iface}").to_bytes(8, "big")[:6]
    return MacAddress(bytes([(raw[0] & 0xFC) | 0x02]) + raw[1:])


class Node:
    """A device. Subclasses implement :meth:`process`, which only ever sees bytes.

    Receive path: ``ingress_filter`` (fast path, no CPU cost) → CPU queue if ``cpu_pps`` is set
    (``drop(cpu_queue_full)`` on overflow, ``1/cpu_pps`` s per frame) → ``process``.
    The queue keeps each frame's metadata, so frames sent while processing it later still
    inherit its label and cause.
    """

    def __init__(
        self,
        ctx: FrameContext,
        name: str,
        *,
        cpu_pps: int | None = None,
        cpu_queue_capacity: int = DEFAULT_CPU_QUEUE_CAPACITY,
    ) -> None:
        if (cpu_pps is not None and cpu_pps <= 0) or cpu_queue_capacity < 0:
            raise ValueError(f"invalid cpu_pps {cpu_pps} or CPU queue capacity {cpu_queue_capacity}")
        self.ctx = ctx
        self.name = name
        self.cpu_pps = cpu_pps
        self.cpu_queue_capacity = cpu_queue_capacity
        self.interfaces: dict[str, Interface] = {}
        self._service_ns = round(NS_PER_SECOND / cpu_pps) if cpu_pps else 0
        self._cpu_queue: deque[tuple[str, bytes, FrameMeta]] = deque()
        self._cpu_busy = False

    @property
    def sim(self) -> Simulator:
        return self.ctx.sim

    @property
    def cpu_queue_len(self) -> int:
        return len(self._cpu_queue)

    def add_interface(
        self,
        name: str,
        *,
        mac: MacAddress | None = None,
        ip: IPv4Interface | None = None,
        mtu: int = DEFAULT_MTU,
        queue_capacity: int = DEFAULT_QUEUE_CAPACITY,
    ) -> Interface:
        if name in self.interfaces:
            raise ValueError(f"{self.name} already has an interface {name!r}")
        mac = mac or derive_mac(self.sim.seed, self.name, name)
        iface = Interface(self.ctx, self.name, name, mac, ip=ip, mtu=mtu, queue_capacity=queue_capacity)
        iface.receiver = self._on_frame
        self.interfaces[name] = iface
        return iface

    def ingress_filter(self, iface: str, frame: bytes) -> bool:
        """Fast path before the CPU queue (firewall ACL). Return False to stop the frame here."""
        return True

    def process(self, iface: str, frame: bytes) -> None:
        """Handle a received frame. Frames sent from here inherit its label and cause."""
        raise NotImplementedError

    def trace(self, kind: TraceKind, **details: TraceValue) -> None:
        """Emit an event about the frame being processed; the label is added by the simulator side.

        Outside frame processing (e.g. a packet from a timer that never became a frame), the event
        gets a fresh trace id and the current label (``acting_as`` or ``infra``).
        """
        meta = self.ctx.current_cause or self.ctx.new_meta()
        self.ctx.emit(kind, self.name, meta, frame=None, **details)

    def drop(self, reason: str, **details: TraceValue) -> None:
        self.trace(TraceKind.DROP, reason=reason, **details)

    def parse_error(self, iface: str, exc: ParseError) -> None:
        self.trace(TraceKind.PARSE_ERROR, iface=iface, layer=exc.layer, offset=exc.offset, detail=exc.reason)

    def _on_frame(self, iface: str, frame: bytes) -> None:
        if not self.ingress_filter(iface, frame):
            return
        if self.cpu_pps is None:
            self.process(iface, frame)
            return
        meta = self.ctx.current_cause
        assert meta is not None
        if not self._cpu_busy:
            self._start_service(iface, frame, meta)
        elif len(self._cpu_queue) < self.cpu_queue_capacity:
            self._cpu_queue.append((iface, frame, meta))
        else:
            self.drop("cpu_queue_full", iface=iface)

    def _start_service(self, iface: str, frame: bytes, meta: FrameMeta) -> None:
        self._cpu_busy = True
        self.sim.after(self._service_ns, partial(self._finish_service, iface, frame, meta))

    def _finish_service(self, iface: str, frame: bytes, meta: FrameMeta) -> None:
        with self.ctx.delivering(meta):
            self.process(iface, frame)
        if self._cpu_queue:
            self._start_service(*self._cpu_queue.popleft())
        else:
            self._cpu_busy = False

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.name!r}, ifaces={list(self.interfaces)})"

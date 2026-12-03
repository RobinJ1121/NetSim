"""The attack's only interface to the simulation (ARCHITECTURE §7.2). Times are in seconds."""

import random
from collections.abc import Callable, Sequence
from ipaddress import IPv4Address

from netsim.core import NS_PER_SECOND, TimerHandle, TraceKind, TraceValue
from netsim.devices import Host
from netsim.packets import IPv4
from netsim.sdk.attack import Severity
from netsim.sdk.view import RealisticView
from netsim.topology import Network


def seconds_to_ns(seconds: float) -> int:
    return round(seconds * NS_PER_SECOND)


class AttackContext:
    """Sends, timers and reporting for one attack run.

    Everything sent through the context carries the label ``attack:<id>``, also from
    :meth:`~netsim.sdk.Attack.on_packet`. Only controlled nodes can be used.
    """

    def __init__(
        self,
        attack_id: str,
        network: Network,
        controlled_nodes: Sequence[str],
        view: RealisticView,
        rng: random.Random,
    ) -> None:
        self.attack_id = attack_id
        self.label = f"attack:{attack_id}"
        self.controlled_nodes: tuple[str, ...] = tuple(controlled_nodes)
        self.view = view
        self.rng = rng
        self._network = network
        self._timers: list[TimerHandle] = []
        self._bound: list[tuple[str, int]] = []

    @property
    def now(self) -> float:
        """Simulation time in seconds."""
        return self._network.sim.now / NS_PER_SECOND

    # --- timers --------------------------------------------------------------------------------

    def every(self, interval: float, fn: Callable[[], object], *, until: float | None = None) -> TimerHandle:
        """Call ``fn`` every ``interval`` s (first call after one interval), until ``until`` s
        (absolute, inclusive). All timers stop when the attack ends."""
        until_ns = None if until is None else seconds_to_ns(until)
        handle = self._network.sim.every(interval, self._labelled(fn), until_ns=until_ns)
        self._timers.append(handle)
        return handle

    def after(self, delay: float, fn: Callable[[], object]) -> TimerHandle:
        handle = self._network.sim.after(seconds_to_ns(delay), self._labelled(fn))
        self._timers.append(handle)
        return handle

    # --- sending ------------------------------------------------------------------------------

    def send_udp(  # noqa: PLR0913 - signature fixed by the SDK contract (ARCHITECTURE §7.2)
        self,
        node: str,
        dst: IPv4Address,
        dport: int,
        payload: bytes,
        *,
        sport: int | None = None,
        src: IPv4Address | None = None,
    ) -> bool:
        """Send via the node's stack (routing, ARP). ``src`` spoofs the source address."""
        host = self._host(node)
        with self._network.ctx.acting_as(self.label):
            return host.send_udp(dst, dport, payload, sport=sport, src=src)

    def send_ip(self, node: str, pkt: IPv4) -> bool:
        """Send a prebuilt IPv4 packet (own TTL, flags, checksum) via the node's routing."""
        host = self._host(node)
        with self._network.ctx.acting_as(self.label):
            return host.send_packet(pkt)

    def send_raw(self, node: str, iface: str, frame: bytes) -> bool:
        """Put arbitrary bytes on an interface, bypassing the stack (fuzzing, malformed headers)."""
        port = self._host(node).interfaces[iface]
        with self._network.ctx.acting_as(self.label):
            return port.send(frame)

    def bind_udp(self, node: str, port: int) -> None:
        """Reserve a UDP port: the stack then sends no port unreachable; data still reaches on_packet."""
        self._host(node).bind_udp(port, lambda _src, _sport, _payload: None)
        self._bound.append((node, port))

    # --- reporting ----------------------------------------------------------------------------

    def finding(self, severity: Severity, title: str, detail: str = "") -> None:
        self._emit(TraceKind.FINDING, severity=str(severity), title=title, detail=detail)

    def log(self, msg: str, /, **fields: TraceValue) -> None:
        """A note in the trace (``attack_log`` event). Values must be str, int or bool."""
        reserved = {"attack", "msg"} & fields.keys()
        if reserved:
            raise ValueError(f"log fields must not be named {sorted(reserved)}")
        self._emit(TraceKind.ATTACK_LOG, msg=msg, **fields)

    # --- runner side --------------------------------------------------------------------------

    def close(self) -> None:
        """Stop all timers and free reserved ports (called by the runner at the end)."""
        for timer in self._timers:
            timer.cancel()
        for node, port in self._bound:
            self._network.host(node).unbind_udp(port)
        self._timers.clear()
        self._bound.clear()

    def _labelled(self, fn: Callable[[], object]) -> Callable[[], None]:
        def run() -> None:
            with self._network.ctx.acting_as(self.label):
                fn()

        return run

    def _host(self, node: str) -> Host:
        if node not in self.controlled_nodes:
            raise ValueError(f"{node!r} is not controlled by attack {self.attack_id!r}")
        return self._network.host(node)

    def _emit(self, kind: TraceKind, **data: TraceValue) -> None:
        host = self._network.host(self.controlled_nodes[0])
        with self._network.ctx.acting_as(self.label):
            host.trace(kind, attack=self.attack_id, **data)

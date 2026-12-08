"""Legitimate traffic: a client application sending UDP requests at a constant rate."""

from ipaddress import IPv4Address

from netsim.core import NS_PER_SECOND, TimerHandle, TraceKind
from netsim.devices import Host
from netsim.topology import Network, TrafficFlow

DEFAULT_TIMEOUT_NS = NS_PER_SECOND
SEQ_LEN = 4


class FlowGenerator:
    """Sends request ``k`` at ``start + k / rate_pps`` (k = 0, 1, ...) until ``stop`` or ``count``.

    The payload starts with the sequence number, so echoed replies can be matched; that is all
    the client application knows. Every request emits ``flow_tx{flow, seq, timeout_ns}`` (also
    if it cannot be sent), every first matching reply ``flow_rx{flow, seq, rtt_ns}``. Requests
    carry the label ``legit:<flow id>``; replies inherit it.
    """

    def __init__(self, host: Host, spec: TrafficFlow, *, stop_ns: int | None) -> None:
        self.host = host
        self.spec = spec
        self.label = f"legit:{spec.id}"
        self.start_ns = spec.start or 0
        self.stop_ns = spec.stop if spec.stop is not None else stop_ns
        self.timeout_ns = spec.timeout or DEFAULT_TIMEOUT_NS
        self.sent = 0
        self.sport = host.ephemeral_port()
        self._waiting: dict[int, int] = {}  # seq -> send time
        self._timers: list[TimerHandle] = []

    def start(self) -> None:
        """Bind the reply port and schedule the requests."""
        self.host.bind_udp(self.sport, self._on_reply)
        sim = self.host.sim
        self._timers = [
            sim.at(self.start_ns, self._tick),
            sim.every(1 / self.spec.rate_pps, self._tick, start_ns=self.start_ns, until_ns=self.stop_ns),
        ]

    def stop(self) -> None:
        for timer in self._timers:
            timer.cancel()

    def _tick(self) -> None:
        if self.spec.count is not None and self.sent >= self.spec.count:
            self.stop()
            return
        seq = self.sent
        self.sent += 1
        payload = seq.to_bytes(SEQ_LEN, "big").ljust(self.spec.payload_size, b"\0")
        self._waiting[seq] = self.host.sim.now
        with self.host.ctx.acting_as(self.label):
            self.host.trace(TraceKind.FLOW_TX, flow=self.spec.id, seq=seq, timeout_ns=self.timeout_ns)
            self.host.send_udp(self.spec.to, self.spec.dport, payload, sport=self.sport)

    def _on_reply(self, src: IPv4Address, sport: int, payload: bytes) -> None:
        if src != self.spec.to or sport != self.spec.dport or len(payload) < SEQ_LEN:
            return  # not a reply to this flow
        seq = int.from_bytes(payload[:SEQ_LEN], "big")
        sent_at = self._waiting.pop(seq, None)  # pop: duplicate replies are ignored
        if sent_at is not None:
            self.host.trace(TraceKind.FLOW_RX, flow=self.spec.id, seq=seq, rtt_ns=self.host.sim.now - sent_at)


def attach_traffic(network: Network) -> dict[str, FlowGenerator]:
    """Create and start a generator for every flow of the scenario (default stop: its end, else none)."""
    flows = {}
    for spec in network.scenario.traffic:
        flow = FlowGenerator(network.host(spec.from_), spec, stop_ns=network.scenario.duration)
        flow.start()
        flows[spec.id] = flow
    return flows

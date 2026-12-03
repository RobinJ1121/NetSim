from ipaddress import IPv4Address
from typing import Any, ClassVar

import pytest
from pydantic import BaseModel, ConfigDict, Field

from netsim.core import NS_PER_SECOND, TraceEvent, TraceKind
from netsim.packets import UDP, ParsedPacket, parse_frame
from netsim.sdk import Attack, AttackContext, AttackMeta, AttackRunner, GodView, NoParams, Severity
from netsim.topology import Network, ScenarioError, build_network, parse_scenario

MS = 1_000_000
SERVER = IPv4Address("10.0.0.2")


class FloodParams(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target: IPv4Address
    dport: int = 7
    rate_pps: int = Field(100, gt=0)
    sport: int = 4000


class Flood(Attack[FloodParams]):
    """Sends UDP at a fixed rate and sniffs the echo replies on its bound source port."""

    meta = AttackMeta(name="flood", category="dos", description="test flood")

    def __init__(self, params: FloodParams) -> None:
        super().__init__(params)
        self.sniffed: list[bytes] = []
        self.stopped_at: float | None = None

    def setup(self, ctx: AttackContext) -> None:
        node = ctx.controlled_nodes[0]
        ctx.bind_udp(node, self.params.sport)
        payload = bytes([ctx.rng.randrange(256)]) * 8
        ctx.every(
            1 / self.params.rate_pps,
            lambda: ctx.send_udp(
                node, self.params.target, self.params.dport, payload, sport=self.params.sport
            ),
        )

    def on_packet(self, ctx: AttackContext, node: str, pkt: ParsedPacket) -> None:
        if isinstance(pkt.l4, UDP) and pkt.l4.dport == self.params.sport:
            self.sniffed.append(pkt.l4.payload)

    def teardown(self, ctx: AttackContext) -> None:
        self.stopped_at = ctx.now
        ctx.finding(Severity.HIGH, "flood done", f"{len(self.sniffed)} replies")


class ViewProbe(Attack[NoParams]):
    """Records which view the runner handed over."""

    meta = AttackMeta(name="probe", category="recon", description="test")
    seen: ClassVar[list[bool]] = []

    def setup(self, ctx: AttackContext) -> None:
        ViewProbe.seen.append(isinstance(ctx.view, GodView))


PLUGINS: dict[str, type[Attack[Any]]] = {"flood": Flood, "probe": ViewProbe}


def scenario(*attacks: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": "lab",
        "seed": 3,
        "duration": "3s",
        "nodes": {
            "attacker": {"type": "host", "ifaces": {"eth0": "10.0.0.1/24"}},
            "server": {
                "type": "host",
                "ifaces": {"eth0": "10.0.0.2/24"},
                "services": [{"kind": "udp_echo", "port": 7}],
            },
            "sw": {"type": "switch", "ports": 2},
        },
        "links": [
            {"a": "attacker.eth0", "b": "sw.p1", "bandwidth": "100Mbps", "latency": "1ms"},
            {"a": "server.eth0", "b": "sw.p2", "bandwidth": "100Mbps", "latency": "1ms"},
        ],
        "attacks": list(attacks),
    }


FLOOD = {
    "plugin": "flood",
    "controls": ["attacker"],
    "start": "1s",
    "duration": "500ms",
    "params": {"target": "10.0.0.2"},
}


def run(*attacks: dict[str, Any]) -> tuple[Network, AttackRunner, list[TraceEvent]]:
    net = build_network(parse_scenario(scenario(*attacks)))
    events: list[TraceEvent] = []
    net.sim.bus.subscribe(events.append)
    runner = AttackRunner(net, PLUGINS)
    runner.schedule()
    net.sim.run(until_ns=3 * NS_PER_SECOND)
    return net, runner, events


def test_attack_runs_exactly_in_its_window() -> None:
    _, runner, events = run(FLOOD)
    flood = runner.runs[0].attack
    assert isinstance(flood, Flood)
    sent = [e.time_ns for e in events if e.kind == TraceKind.FRAME_TX and e.node == "attacker"]
    udp = [t for t in sent if parse_frame(_frame(events, t)).ip is not None]
    # Window [1 s, 1.5 s): ticks at 1.01 s ... 1.49 s; the stop at 1.5 s runs before that tick.
    assert len(udp) == 49
    assert min(udp) >= 1010 * MS  # the first request waits for ARP
    assert max(udp) < 1500 * MS
    assert flood.stopped_at == 1.5
    assert not runner.runs[0].active
    labels = {e.label for e in events if e.kind in (TraceKind.FRAME_TX, TraceKind.SERVICE_RX)}
    assert labels == {"attack:flood"}  # requests, ARP and the server's echo replies


def _frame(events: list[TraceEvent], time_ns: int) -> bytes:
    frame = next(e.frame for e in events if e.kind == TraceKind.FRAME_TX and e.time_ns == time_ns)
    assert frame is not None
    return frame


def test_on_packet_sees_replies_and_bind_udp_suppresses_unreachable() -> None:
    _, runner, events = run(FLOOD)
    flood = runner.runs[0].attack
    assert isinstance(flood, Flood)
    replies = [e for e in events if e.kind == TraceKind.SERVICE_TX]
    assert len(flood.sniffed) == len(replies) > 40  # replies in flight at the end are not sniffed
    unreachable = [e for e in events if e.node == "attacker" and e.kind == TraceKind.FRAME_TX]
    assert all(
        parse_frame(e.frame).l4 is None or isinstance(parse_frame(e.frame).l4, UDP)
        for e in unreachable
        if e.frame
    )
    findings = [e.data for e in events if e.kind == TraceKind.FINDING]
    assert findings == [
        {
            "attack": "flood",
            "severity": "high",
            "title": "flood done",
            "detail": f"{len(flood.sniffed)} replies",
        }
    ]


def test_runner_selects_the_view_per_attack() -> None:
    ViewProbe.seen.clear()
    probe = {"plugin": "probe", "controls": ["attacker"], "start": "0s", "duration": "1s"}
    run(probe, probe | {"id": "god", "view": "god"})
    assert ViewProbe.seen == [False, True]


@pytest.mark.parametrize(
    ("attack", "message"),
    [
        (FLOOD | {"plugin": "nope"}, "attacks.0.plugin: unknown plugin 'nope', known: ['flood', 'probe']"),
        (FLOOD | {"params": {}}, "attacks.0.params.target: Field required"),
        (
            FLOOD | {"params": {"target": "10.0.0.2", "rate_pps": 0}},
            "attacks.0.params.rate_pps: Input should be",
        ),
        (FLOOD | {"params": {"target": "10.0.0.2", "colour": 1}}, "attacks.0.params.colour: Extra inputs"),
    ],
)
def test_invalid_attacks(attack: dict[str, Any], message: str) -> None:
    net = build_network(parse_scenario(scenario(attack)))
    with pytest.raises(ScenarioError) as info:
        AttackRunner(net, PLUGINS)
    assert any(message in error for error in info.value.errors), info.value.errors


def test_two_attacks_with_their_own_labels() -> None:
    second = FLOOD | {"id": "second", "params": {"target": "10.0.0.2", "sport": 4001}}
    net, runner, events = run(FLOOD, second)
    assert {e.label for e in events if e.kind == TraceKind.FRAME_TX} == {"attack:flood", "attack:second"}
    assert [r.ctx.label for r in runner.runs] == ["attack:flood", "attack:second"]
    assert net.sim.now == 3 * NS_PER_SECOND


def test_same_seed_same_trace() -> None:
    def trace() -> list[str]:
        _, _, events = run(FLOOD)
        return [e.to_json() for e in events]

    assert trace() == trace()

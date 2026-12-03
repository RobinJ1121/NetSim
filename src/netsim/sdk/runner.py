"""Starts and stops the attacks of a scenario."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import partial
from typing import Any

from pydantic import ValidationError

from netsim.core import derive_rng
from netsim.devices import Tap
from netsim.packets import ParsedPacket
from netsim.sdk.attack import Attack
from netsim.sdk.context import AttackContext
from netsim.sdk.view import GodView, RealisticView
from netsim.topology import AttackSpec, Network, ScenarioError

AttackClass = type[Attack[Any]]


@dataclass(slots=True)
class AttackRun:
    """One attack of the scenario, active in ``[start_ns, end_ns)``.

    The stop is scheduled before any timer tick at ``end_ns``, so nothing is sent at the end
    instant itself: a timer every 10 ms from 1 s to 1.5 s fires at 1.01 s ... 1.49 s.
    """

    spec: AttackSpec
    attack: Attack[Any]
    ctx: AttackContext
    start_ns: int
    end_ns: int
    active: bool = False
    _taps: list[tuple[str, Tap]] = field(default_factory=list)


class AttackRunner:
    """Creates every attack of ``network.scenario`` and schedules its start and end.

    ``plugins`` maps plugin names to classes (the plugin loader provides it). Params are
    validated against each plugin's ``params_model``; problems raise :class:`ScenarioError`.
    """

    def __init__(
        self, network: Network, plugins: Mapping[str, AttackClass], source: str = "<scenario>"
    ) -> None:
        self.network = network
        self.runs: list[AttackRun] = []
        errors: list[str] = []
        for i, spec in enumerate(network.scenario.attacks):
            cls = plugins.get(spec.plugin)
            if cls is None:
                errors.append(f"attacks.{i}.plugin: unknown plugin {spec.plugin!r}, known: {sorted(plugins)}")
                continue
            try:
                params = cls.params_model.model_validate(spec.params)
            except ValidationError as exc:
                for error in exc.errors():
                    path = ".".join(str(part) for part in (f"attacks.{i}.params", *error["loc"]))
                    errors.append(f"{path}: {error['msg']}")
                continue
            self.runs.append(self._create(spec, cls(params)))
        if errors:
            raise ScenarioError(source, errors)

    def schedule(self) -> None:
        """Schedule start and end of every attack on the simulator."""
        sim = self.network.sim
        for run in self.runs:
            sim.at(run.start_ns, partial(self._start, run))
            sim.at(run.end_ns, partial(self._stop, run))

    def _create(self, spec: AttackSpec, attack: Attack[Any]) -> AttackRun:
        attack_id = spec.attack_id
        view_cls = GodView if spec.view == "god" else RealisticView
        ctx = AttackContext(
            attack_id,
            self.network,
            spec.controls,
            view_cls(self.network, spec.controls),
            derive_rng(self.network.sim.seed, "attack", attack_id),
        )
        return AttackRun(spec, attack, ctx, spec.start, spec.start + spec.duration)

    def _start(self, run: AttackRun) -> None:
        run.active = True
        for node in run.ctx.controlled_nodes:
            tap = self._tap(run, node)
            self.network.host(node).add_tap(tap)
            run._taps.append((node, tap))
        with self.network.ctx.acting_as(run.ctx.label):
            run.attack.setup(run.ctx)

    def _stop(self, run: AttackRun) -> None:
        run.active = False
        run.ctx.close()
        for node, tap in run._taps:
            self.network.host(node).remove_tap(tap)
        run._taps.clear()
        with self.network.ctx.acting_as(run.ctx.label):
            run.attack.teardown(run.ctx)

    def _tap(self, run: AttackRun, node: str) -> Tap:
        def on_frame(_iface: str, pkt: ParsedPacket) -> None:
            with self.network.ctx.acting_as(run.ctx.label):
                run.attack.on_packet(run.ctx, node, pkt)

        return on_frame

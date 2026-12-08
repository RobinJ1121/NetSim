"""The engine ignores the editor layout `pos` (#56): same trace with and without it."""

from pathlib import Path
from typing import Any

import yaml

from netsim.run import RunResult, run_scenario
from netsim.sdk import discover_attacks
from netsim.topology import Pos, parse_scenario

MVP = Path(__file__).parents[2] / "scenarios" / "mvp_dos.yaml"


def short_run(*, with_pos: bool) -> RunResult:
    """The §5 scenario shortened to 4 s (attack 1 s-2 s), optionally with `pos` on every node."""
    data: dict[str, Any] = yaml.safe_load(MVP.read_text())
    data["duration"] = "4s"
    data["attacks"][0].update(start="1s", duration="1s")
    if with_pos:
        for i, node in enumerate(data["nodes"].values()):
            node["pos"] = {"x": -50 + 120 * i, "y": 80 * (i % 2)}
    scenario = parse_scenario(data, str(MVP))
    assert all((spec.pos is not None) is with_pos for spec in scenario.nodes.values())
    assert scenario.nodes["sw1"].pos == (Pos(x=190, y=0) if with_pos else None)
    attacks = discover_attacks((), use_entry_points=False).attacks
    return run_scenario(scenario, attacks, source=str(MVP))


def test_pos_does_not_change_the_trace() -> None:
    without, with_ = short_run(with_pos=False), short_run(with_pos=True)
    assert with_.events == without.events > 0
    assert with_.trace_hash == without.trace_hash
    assert with_.report.to_json() == without.report.to_json()

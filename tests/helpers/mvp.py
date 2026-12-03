"""Full runs of the MVP acceptance scenario (ARCHITECTURE §5), shared by acceptance and benchmark.

Each distinct run is computed once per test session; ``repeat`` asks for an independent rerun.
"""

import functools
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from netsim.run import RunResult, run_scenario
from netsim.sdk import discover_attacks
from netsim.topology import parse_scenario

MVP = Path(__file__).parents[2] / "scenarios" / "mvp_dos.yaml"


@dataclass(frozen=True, slots=True)
class TimedRun:
    result: RunResult
    seconds: float  # wall-clock time of run_scenario() only


@functools.cache
def full_mvp_run(*, rule_10: bool = True, repeat: int = 0) -> TimedRun:
    """The §5 scenario as in the repo (20 s, attack 5 s-15 s), optionally without rule 10."""
    del repeat  # only part of the cache key
    data: dict[str, Any] = yaml.safe_load(MVP.read_text())
    if not rule_10:
        rules = data["nodes"]["fw1"]["acl"]["outside.in"]
        assert rules.pop(0)["id"] == 10
    scenario = parse_scenario(data, str(MVP))
    attacks = discover_attacks((), use_entry_points=False).attacks
    start = time.perf_counter()
    result = run_scenario(scenario, attacks, source=str(MVP))
    return TimedRun(result, time.perf_counter() - start)

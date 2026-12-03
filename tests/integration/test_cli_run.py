"""`netsim run` (also `--watch`) and `netsim attacks list` on the shortened §5 scenario (attack 1 s)."""

import functools
import hashlib
import re
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner, Result

from netsim import cli
from netsim.analysis import Report, render_markdown
from netsim.cli import app
from netsim.watch import watch

MVP = Path(__file__).parents[2] / "scenarios" / "mvp_dos.yaml"
runner = CliRunner()


@pytest.fixture
def scenario(tmp_path: Path) -> Path:
    data: dict[str, Any] = yaml.safe_load(MVP.read_text())
    data["duration"] = "4s"
    data["attacks"][0].update(start="1s", duration="1s")
    path = tmp_path / "short.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


@pytest.fixture
def plugins(tmp_path: Path) -> Path:
    folder = tmp_path / "plugins"
    folder.mkdir()
    return folder


def run(*args: str | Path) -> Result:
    return runner.invoke(app, ["run", *map(str, args)])


def test_run_writes_json_and_markdown_report(scenario: Path, plugins: Path, tmp_path: Path) -> None:
    result = run(scenario, "--out", tmp_path / "runs", "--plugins", plugins)
    assert result.exit_code == 0, result.output
    (run_dir,) = (tmp_path / "runs").iterdir()
    assert sorted(p.name for p in run_dir.iterdir()) == ["report.json", "report.md"]
    report = Report.model_validate_json((run_dir / "report.json").read_text())
    assert (run_dir / "report.md").read_text() == render_markdown(report)
    assert "✓ mvp-dos: 4s simulated" in result.output
    assert "firewall block rate 100.0 %" in result.output
    assert "flow web availability: before 100.0 %, during 100.0 %, after 100.0 %" in result.output


def test_runs_are_deterministic_and_the_trace_matches_the_hash(
    scenario: Path, plugins: Path, tmp_path: Path
) -> None:
    out = tmp_path / "runs"
    first = run(scenario, "--out", out, "--plugins", plugins, "--trace")
    second = run(scenario, "--out", out, "--plugins", plugins)
    assert first.exit_code == second.exit_code == 0
    hashes = re.findall(r"trace sha256 ([0-9a-f]{64})", first.output + second.output)
    assert len(hashes) == 2
    trace_hash, again = hashes
    assert trace_hash == again
    traced, plain = sorted(out.iterdir(), key=lambda d: (d / "trace.jsonl").exists(), reverse=True)
    assert (traced / "report.json").read_bytes() == (plain / "report.json").read_bytes()
    header, events = (traced / "trace.jsonl").read_bytes().split(b"\n", 1)
    assert b'"format":"netsim-trace"' in header
    assert hashlib.sha256(events).hexdigest() == trace_hash


def test_run_dir_gets_a_suffix_within_the_same_second(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Frozen(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> "Frozen":
            return cls(2026, 12, 3, 15, 0, 0)

    monkeypatch.setattr(cli, "datetime", Frozen)
    out = tmp_path / "runs"
    names = [cli._new_run_dir(out).name for _ in range(3)]
    assert names == ["20261203-150000", "20261203-150000-1", "20261203-150000-2"]


def test_invalid_scenario_fails_before_creating_a_run_dir(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("name: x\n")
    result = run(bad, "--out", tmp_path / "runs")
    assert result.exit_code == 1
    assert "problem(s)" in result.output
    assert not (tmp_path / "runs").exists()


def test_unknown_plugin_fails_and_removes_the_run_dir(scenario: Path, plugins: Path, tmp_path: Path) -> None:
    data = yaml.safe_load(scenario.read_text())
    data["attacks"][0]["plugin"] = "nope"
    scenario.write_text(yaml.safe_dump(data))
    result = run(scenario, "--out", tmp_path / "runs", "--plugins", plugins)
    assert result.exit_code == 1
    assert "unknown plugin 'nope'" in result.output
    assert list((tmp_path / "runs").iterdir()) == []


def test_broken_plugin_is_a_warning_for_run_and_an_error_for_attacks_list(
    scenario: Path, plugins: Path, tmp_path: Path
) -> None:
    (plugins / "evil.py").write_text("import socket\n")
    result = run(scenario, "--out", tmp_path / "runs", "--plugins", plugins)
    assert result.exit_code == 0, result.output
    assert "plugin problem:" in result.output
    assert "evil.py" in result.output
    listed = runner.invoke(app, ["attacks", "list", "--plugins", str(plugins)])
    assert listed.exit_code == 1
    assert "udp_flood" in listed.output
    assert "1 plugin problem(s)" in listed.output


def test_attacks_list(plugins: Path) -> None:
    result = runner.invoke(app, ["attacks", "list", "--plugins", str(plugins)])
    assert result.exit_code == 0, result.output
    assert "udp_flood" in result.output
    assert "builtin" in result.output


CRASH = """
from pydantic import BaseModel

from netsim.sdk import Attack, AttackContext, AttackMeta


class AnyParams(BaseModel):  # ignores the udp_flood params of the scenario
    pass


class Crash(Attack[AnyParams]):
    meta = AttackMeta(name="crash", category="other", description="raises on start")

    def setup(self, ctx: AttackContext) -> None:
        raise RuntimeError("boom")
"""


def test_watch_reruns_after_changes_and_survives_failing_runs(
    scenario: Path, plugins: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def use_plugin(name: str) -> Callable[[], None]:
        def step() -> None:
            data = yaml.safe_load(scenario.read_text())
            data["attacks"][0]["plugin"] = name
            scenario.write_text(yaml.safe_dump(data))

        return step

    def settle() -> None:
        pass

    steps = [
        lambda: (plugins / "crash.py").write_text(CRASH),
        use_plugin("crash"),  # a change while settling: still one run
        settle,
        use_plugin("nope"),
        settle,
        use_plugin("udp_flood"),
        settle,
    ]

    def sleep(_: float) -> None:
        if not steps:
            raise KeyboardInterrupt
        steps.pop(0)()

    monkeypatch.setattr(cli, "watch_files", functools.partial(watch, sleep=sleep))
    result = run(scenario, "--out", tmp_path / "runs", "--plugins", plugins, "--watch")
    assert result.exit_code == 0, result.output
    assert result.output.count("✓ mvp-dos: 4s simulated") == 2
    assert result.output.count("run failed: RuntimeError: boom") == 1
    assert result.output.count("unknown plugin 'nope'") == 1
    assert result.output.count("(Ctrl+C stops)") == 4
    assert result.output.endswith("Stopped watching.\n")
    # failed runs leave no folder behind
    assert len(list((tmp_path / "runs").iterdir())) == 2

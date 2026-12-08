"""Command-line interface."""

import json
import shutil
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from netsim import __version__
from netsim.analysis import PathTracer, Report, describe, render_markdown
from netsim.analysis.markdown import percent
from netsim.core import JsonlTraceWriter
from netsim.run import RunResult, run_scenario
from netsim.sdk import discover_attacks, discover_engines
from netsim.sdk.loader import DEFAULT_PLUGIN_DIR
from netsim.topology import (
    MAX_RUN_EVENTS,
    MAX_RUN_NS,
    ScenarioError,
    format_duration,
    load_scenario,
    scenario_json_schema,
)
from netsim.watch import watch as watch_files

app = typer.Typer(help="NetSim: closed-world network simulator with an attack SDK.", no_args_is_help=True)
attacks_app = typer.Typer(help="Inspect attack plugins.", no_args_is_help=True)
app.add_typer(attacks_app, name="attacks")
console = Console(soft_wrap=True)  # no hard line breaks: output stays greppable

PluginsOption = Annotated[
    Path, typer.Option("--plugins", help="Folder with attack plugins (*.py).", show_default=True)
]


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"netsim {__version__}")
        raise typer.Exit


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version and exit."),
    ] = False,
) -> None:
    """Run simulations of a closed, fully simulated network."""


@app.command()
def run(
    scenario: Annotated[Path, typer.Argument(help="Path to a scenario YAML file.")],
    out: Annotated[Path, typer.Option("--out", "-o", help="Parent folder of the run folder.")] = Path("runs"),
    trace: Annotated[bool, typer.Option("--trace", help="Also write every event to trace.jsonl.")] = False,
    plugins: PluginsOption = DEFAULT_PLUGIN_DIR,
    watch: Annotated[
        bool, typer.Option("--watch", help="Run again whenever the scenario or a plugin file changes.")
    ] = False,
) -> None:
    """Simulate a scenario and write report.json and report.md to OUT/<timestamp>/."""
    if not watch:
        if not _run_once(scenario, out, trace, plugins):
            raise typer.Exit(code=1)
        return

    def action() -> None:
        try:
            _run_once(scenario, out, trace, plugins)
        except Exception as exc:  # a plugin may raise anything; keep watching
            console.print(f"[red]✗[/] run failed: {escape(f'{type(exc).__name__}: {exc}')}")
        console.print(f"[dim]Watching {escape(str(scenario))} and {escape(str(plugins))}/ (Ctrl+C stops)[/]")

    try:
        watch_files(lambda: _watched_files(scenario, plugins), action)
    except KeyboardInterrupt:
        console.print("Stopped watching.")


def _watched_files(scenario: Path, plugins: Path) -> list[Path]:
    # helpers (_*.py) too: plugins may import them
    return [scenario, *sorted(plugins.glob("*.py"))] if plugins.is_dir() else [scenario]


def _run_once(scenario: Path, out: Path, trace: bool, plugins: Path) -> bool:
    """One run; prints problems and returns False if the scenario cannot run.

    Plugins are discovered anew on every call, so ``--watch`` picks up edited plugin files.
    """
    try:
        spec = load_scenario(scenario)
    except ScenarioError as exc:
        _print_problems(scenario, exc)
        return False
    attacks = discover_attacks((plugins,))
    engines = discover_engines()
    for error in attacks.errors + engines.errors:
        console.print(f"[yellow]![/] plugin problem: {escape(error)}")
    run_dir = _new_run_dir(out)
    try:
        with ExitStack() as stack:
            writer = None
            if trace:
                stream = stack.enter_context((run_dir / "trace.jsonl").open("w", encoding="utf-8"))
                writer = JsonlTraceWriter(stream)
            result = run_scenario(
                spec, attacks.attacks, engines=engines.factories, source=str(scenario), trace=writer
            )
    except ScenarioError as exc:
        shutil.rmtree(run_dir)
        _print_problems(scenario, exc)
        return False
    except BaseException:
        shutil.rmtree(run_dir)  # no half-written run folders (plugin error, Ctrl+C)
        raise
    (run_dir / "report.json").write_text(result.report.to_json(), encoding="utf-8")
    (run_dir / "report.md").write_text(render_markdown(result.report), encoding="utf-8")
    _summary(result, run_dir)
    return True


def _print_problems(scenario: Path, exc: ScenarioError) -> None:
    console.print(f"[red]✗[/] {escape(str(scenario))}: {len(exc.errors)} problem(s)")
    for error in exc.errors:
        console.print(f"  • {escape(error)}")


def _new_run_dir(parent: Path) -> Path:
    # Wall-clock time only names the folder; the simulation itself never sees it.
    stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    parent.mkdir(parents=True, exist_ok=True)
    candidate, n = parent / stamp, 0
    while True:
        try:
            candidate.mkdir()
        except FileExistsError:
            n += 1
            candidate = parent / f"{stamp}-{n}"
        else:
            return candidate


def _summary(result: RunResult, run_dir: Path) -> None:
    report: Report = result.report
    console.print(
        f"[green]✓[/] {escape(report.scenario)}: {format_duration(report.now_ns)} simulated, "
        f"{result.events} events, trace sha256 {result.trace_hash}"
    )
    _cap_hint(result)
    for attack in report.attacks:
        console.print(
            f"  attack {escape(attack.id)} ({escape(attack.plugin)}): "
            f"sent {attack.sent}, delivered {attack.delivered}"
        )
    fw = report.firewall
    if fw.attack_decisions:
        console.print(f"  firewall block rate {percent(fw.attack_denied, fw.attack_decisions)}")
    for flow in report.flows:
        windows = ", ".join(f"{w.window} {percent(w.answered, w.sent - w.pending)}" for w in flow.windows)
        console.print(f"  flow {escape(flow.flow)} availability: {windows}")
    console.print(f"  report: {escape(str(run_dir / 'report.md'))}")


@app.command()
def validate(scenario: Annotated[Path, typer.Argument(help="Path to a scenario YAML file.")]) -> None:
    """Check a scenario file and list every problem."""
    try:
        spec = load_scenario(scenario)
    except ScenarioError as exc:
        _print_problems(scenario, exc)
        raise typer.Exit(code=1) from None
    console.print(
        f"[green]✓[/] {escape(str(scenario))}: {escape(spec.name)}, {len(spec.nodes)} nodes, "
        f"{len(spec.links)} links, {len(spec.traffic)} flows, {len(spec.attacks)} attacks, "
        f"duration {_duration(spec.duration)}"
    )


def _cap_hint(result: RunResult) -> None:
    if result.cap is None:
        return
    if result.cap == "time":
        limit = f"{format_duration(MAX_RUN_NS)} sim time"
    else:
        limit = f"{MAX_RUN_EVENTS:,} simulator events"
    console.print(f"[yellow]![/] no duration set: stopped at the cap of {limit}")


def _duration(ns: int | None) -> str:
    if ns is None:
        return f"until idle (cap {format_duration(MAX_RUN_NS)} / {MAX_RUN_EVENTS:,} events)"
    return format_duration(ns)


@app.command("trace")
def trace_action(
    scenario: Annotated[Path, typer.Argument(help="Path to a scenario YAML file.")],
    action: Annotated[str, typer.Argument(help="Id of an action in the scenario's 'actions'.")],
    plugins: PluginsOption = DEFAULT_PLUGIN_DIR,
) -> None:
    """Simulate a scenario and print the path of one user action (e.g. a ping)."""
    try:
        spec = load_scenario(scenario)
    except ScenarioError as exc:
        _print_problems(scenario, exc)
        raise typer.Exit(code=1) from None
    if action not in {a.id for a in spec.actions}:
        known = ", ".join(a.id for a in spec.actions) or "none"
        console.print(f"[red]✗[/] no action {escape(action)!r} in {escape(str(scenario))} (known: {known})")
        raise typer.Exit(code=1)
    tracer = PathTracer(action)
    try:
        result = run_scenario(
            spec,
            discover_attacks((plugins,)).attacks,
            engines=discover_engines().factories,
            source=str(scenario),
            trace=tracer,
        )
    except ScenarioError as exc:
        _print_problems(scenario, exc)
        raise typer.Exit(code=1) from None
    table = Table("Time", "Node", "Event", "Trace", "Cause", "Details")
    for event in tracer.events:
        ms, rest = divmod(event.time_ns, 1_000_000)
        cells = (f"{ms}.{rest // 1000:03d} ms", event.node, str(event.kind))
        ids = (str(event.trace_id), "" if event.cause is None else str(event.cause))
        table.add_row(*(escape(c) for c in (*cells, *ids, describe(event))))
    console.print(table)
    _cap_hint(result)


@app.command()
def schema(
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write to a file instead.")] = None,
) -> None:
    """Print the JSON schema of scenario files (used by the editor)."""
    text = json.dumps(scenario_json_schema(), indent=2) + "\n"
    if output is None:
        typer.echo(text, nl=False)
    else:
        output.write_text(text, encoding="utf-8")


@attacks_app.command("list")
def list_attacks(plugins: PluginsOption = DEFAULT_PLUGIN_DIR) -> None:
    """List all attacks (builtins, entry points, plugin folder) and discovery problems."""
    registry = discover_attacks((plugins,))
    table = Table("Name", "Category", "Version", "Source", "Description")
    for info in registry.plugins.values():
        meta = info.cls.meta
        cells = (info.name, meta.category, meta.version, info.source, meta.description)
        table.add_row(*(escape(cell) for cell in cells))
    console.print(table)
    if registry.errors:
        console.print(f"[red]✗[/] {len(registry.errors)} plugin problem(s)")
        for error in registry.errors:
            console.print(f"  • {escape(error)}")
        raise typer.Exit(code=1)

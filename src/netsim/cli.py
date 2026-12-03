"""Command-line interface."""

import json
import shutil
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from netsim import __version__
from netsim.analysis import Report, render_markdown
from netsim.analysis.markdown import percent
from netsim.core import JsonlTraceWriter
from netsim.run import RunResult, run_scenario
from netsim.sdk import discover_attacks, discover_engines
from netsim.sdk.loader import DEFAULT_PLUGIN_DIR
from netsim.topology import ScenarioError, format_duration, load_scenario, scenario_json_schema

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
) -> None:
    """Simulate a scenario and write report.json and report.md to OUT/<timestamp>/."""
    try:
        spec = load_scenario(scenario)
    except ScenarioError as exc:
        _fail(scenario, exc)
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
        _fail(scenario, exc)
    (run_dir / "report.json").write_text(result.report.to_json(), encoding="utf-8")
    (run_dir / "report.md").write_text(render_markdown(result.report), encoding="utf-8")
    _summary(result, run_dir)


def _fail(scenario: Path, exc: ScenarioError) -> NoReturn:
    console.print(f"[red]✗[/] {escape(str(scenario))}: {len(exc.errors)} problem(s)")
    for error in exc.errors:
        console.print(f"  • {escape(error)}")
    raise typer.Exit(code=1) from None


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
        _fail(scenario, exc)
    console.print(
        f"[green]✓[/] {escape(str(scenario))}: {escape(spec.name)}, {len(spec.nodes)} nodes, "
        f"{len(spec.links)} links, {len(spec.traffic)} flows, {len(spec.attacks)} attacks, "
        f"duration {format_duration(spec.duration)}"
    )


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

"""Command-line interface."""

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape

from netsim import __version__
from netsim.topology import ScenarioError, format_duration, load_scenario, scenario_json_schema

app = typer.Typer(help="NetSim: closed-world network simulator with an attack SDK.", no_args_is_help=True)
console = Console(soft_wrap=True)  # no hard line breaks: output stays greppable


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
def run(scenario: Annotated[str, typer.Argument(help="Path to a scenario YAML file.")]) -> None:
    """Run a scenario (available from Phase 1)."""
    console.print(f"[yellow]Not implemented yet:[/] running {scenario} arrives with Phase 1.")
    raise typer.Exit(code=1)


@app.command()
def validate(scenario: Annotated[Path, typer.Argument(help="Path to a scenario YAML file.")]) -> None:
    """Check a scenario file and list every problem."""
    try:
        spec = load_scenario(scenario)
    except ScenarioError as exc:
        console.print(f"[red]✗[/] {escape(str(scenario))}: {len(exc.errors)} problem(s)")
        for error in exc.errors:
            console.print(f"  • {escape(error)}")
        raise typer.Exit(code=1) from None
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

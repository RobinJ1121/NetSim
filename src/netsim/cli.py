"""Command-line interface."""

from typing import Annotated

import typer
from rich.console import Console

from netsim import __version__

app = typer.Typer(help="NetSim: closed-world network simulator with an attack SDK.", no_args_is_help=True)
console = Console()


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

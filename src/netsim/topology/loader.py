"""Load scenario YAML files and export the scenario JSON schema."""

from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from netsim.topology.schema import Scenario

SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"


class ScenarioError(Exception):
    """A scenario could not be loaded. ``errors`` holds one readable line per problem."""

    def __init__(self, source: str, errors: list[str]) -> None:
        super().__init__(f"{source}: " + "; ".join(errors))
        self.source = source
        self.errors = errors


def parse_scenario(data: object, source: str = "<scenario>") -> Scenario:
    """Validate already parsed YAML/JSON data."""
    try:
        return Scenario.model_validate(data)
    except ValidationError as exc:
        raise ScenarioError(source, _format(exc)) from None


def load_scenario(path: str | Path) -> Scenario:
    """Read and validate a scenario file. Raises :class:`ScenarioError` with all problems."""
    source = str(path)
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ScenarioError(source, [f"cannot read file: {exc.strerror}"]) from None
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f"line {mark.line + 1}: " if mark is not None else ""
        raise ScenarioError(source, [f"invalid YAML: {where}{getattr(exc, 'problem', exc)}"]) from None
    return parse_scenario(data, source)


def scenario_json_schema() -> dict[str, Any]:
    """JSON schema of scenario files (``netsim schema``), for the editor in phase 2b."""
    schema = Scenario.model_json_schema(by_alias=True)
    return {"$schema": SCHEMA_DIALECT, **schema, "title": "NetSim scenario"}


def _format(exc: ValidationError) -> list[str]:
    lines = []
    for error in exc.errors():
        path = ".".join(str(part) for part in error["loc"])
        message = error["msg"].removeprefix("Value error, ")
        for line in message.splitlines():  # cross checks report several problems at once
            lines.append(f"{path}: {line}" if path else line)
    return lines

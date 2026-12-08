from pathlib import Path

import jsonschema
import pytest
import yaml
from typer.testing import CliRunner

from netsim.cli import app
from netsim.topology import Scenario, ScenarioError, load_scenario, parse_scenario, scenario_json_schema

MVP = Path(__file__).parents[3] / "scenarios" / "mvp_dos.yaml"
runner = CliRunner()


def mvp_data() -> dict[str, object]:
    data = yaml.safe_load(MVP.read_text())
    assert isinstance(data, dict)
    return data


def test_load_scenario() -> None:
    assert load_scenario(MVP) == Scenario.model_validate(mvp_data())


def test_errors_are_split_into_readable_lines() -> None:
    data = mvp_data()
    data["links"][0]["b"] = "sw9.p1"  # type: ignore[index]
    data["traffic"][0]["from"] = "sw1"  # type: ignore[index]
    with pytest.raises(ScenarioError) as info:
        parse_scenario(data, "test.yaml")
    assert info.value.errors == [
        "links.0: unknown node 'sw9'",
        "traffic.0: 'from' must be a host (host, pc, server), got 'sw1'",
    ]
    assert info.value.source == "test.yaml"


def test_file_errors(tmp_path: Path) -> None:
    with pytest.raises(ScenarioError, match="cannot read file"):
        load_scenario(tmp_path / "missing.yaml")
    broken = tmp_path / "broken.yaml"
    broken.write_text("name: x\nnodes: {a: [\n")
    with pytest.raises(ScenarioError, match=r"invalid YAML: line \d+"):
        load_scenario(broken)
    empty = tmp_path / "empty.yaml"
    empty.write_text("")
    with pytest.raises(ScenarioError, match="Input should be a valid dictionary"):
        load_scenario(empty)


def test_exported_json_schema_accepts_the_mvp_scenario() -> None:
    schema = scenario_json_schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)
    validator.validate(mvp_data())
    broken = mvp_data()
    broken["links"][0]["bandwidth"] = 100  # type: ignore[index]  # unit missing
    broken["nodes"]["sw1"]["colour"] = "red"  # type: ignore[index]  # unknown field
    assert len(list(validator.iter_errors(broken))) == 2
    assert "duration" not in schema["required"]
    no_duration = mvp_data()
    del no_duration["duration"]
    validator.validate(no_duration)


def test_cli_validate(tmp_path: Path) -> None:
    ok = runner.invoke(app, ["validate", str(MVP)])
    assert ok.exit_code == 0, ok.output
    assert "mvp-dos, 5 nodes, 4 links, 1 flows, 1 attacks, duration 20s" in ok.output
    data = mvp_data()
    data["links"][0]["b"] = "sw1.p9"  # type: ignore[index]
    bad = tmp_path / "bad.yaml"
    bad.write_text(yaml.safe_dump(data))
    failed = runner.invoke(app, ["validate", str(bad)])
    assert failed.exit_code == 1
    assert "1 problem(s)" in failed.output
    assert "links.0: 'sw1' has no interface 'p9'" in failed.output


def test_cli_schema(tmp_path: Path) -> None:
    printed = runner.invoke(app, ["schema"])
    assert printed.exit_code == 0
    assert '"title": "NetSim scenario"' in printed.output
    target = tmp_path / "scenario.schema.json"
    assert runner.invoke(app, ["schema", "-o", str(target)]).exit_code == 0
    assert target.read_text() == printed.output


def test_exported_json_schema_has_pos_on_every_node_type() -> None:
    schema = scenario_json_schema()
    defs = schema["$defs"]
    (node_union,) = schema["properties"]["nodes"]["patternProperties"].values()
    refs = node_union["discriminator"]["mapping"]
    assert {"host", "pc", "server", "switch", "hub", "router", "firewall"} <= refs.keys()
    for ref in refs.values():
        node = defs[ref.removeprefix("#/$defs/")]
        assert node["properties"]["pos"]["anyOf"][0] == {"$ref": "#/$defs/Pos"}, node["title"]
    assert defs["Pos"]["required"] == ["x", "y"]
    assert defs["Pos"]["additionalProperties"] is False
    validator = jsonschema.Draft202012Validator(schema)
    data = mvp_data()
    data["nodes"]["sw1"]["pos"] = {"x": -3, "y": 7}  # type: ignore[index]
    validator.validate(data)
    data["nodes"]["sw1"]["pos"] = {"x": 1.5, "y": 7}  # type: ignore[index]
    assert len(list(validator.iter_errors(data))) == 1

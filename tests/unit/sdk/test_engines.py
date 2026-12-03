from importlib.metadata import EntryPoint
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import BaseModel

from netsim.core import TraceEvent, TraceKind
from netsim.devices import Firewall
from netsim.firewall import UNFILTERED, Action, Direction, EngineConfig, StatelessAcl, Verdict
from netsim.packets import ParsedPacket
from netsim.sdk import discover_engines
from netsim.sdk import loader as loader_module
from netsim.topology import ScenarioError, build_network, parse_scenario

MVP = Path(__file__).parents[3] / "scenarios" / "mvp_dos.yaml"
SERVER = IPv4Address("10.0.2.10")


class BlockParams(BaseModel):
    src: IPv4Address


class BlockSource:
    """Test engine: denies everything from one source address, ignores the ACL."""

    def __init__(self, config: EngineConfig) -> None:
        self.src = BlockParams.model_validate(config.params).src

    def evaluate(self, pkt: ParsedPacket, iface: str, direction: Direction) -> Verdict:
        if pkt.ip is not None and pkt.ip.src == self.src:
            return Verdict(Action.DENY, "block")
        return UNFILTERED


ENGINES: dict[str, Any] = {"block_source": BlockSource, "broken": lambda _config: "not an engine"}


def mvp(**firewall: Any) -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(MVP.read_text())
    data["nodes"]["fw1"].update(firewall)
    return data


def test_default_engine_is_the_stateless_acl() -> None:
    fw = build_network(parse_scenario(mvp())).nodes["fw1"]
    assert isinstance(fw, Firewall)
    assert isinstance(fw.engine, StatelessAcl)


def test_custom_engine_from_the_scenario() -> None:
    net = build_network(
        parse_scenario(mvp(engine="block_source", engine_params={"src": "10.0.1.20"})), engines=ENGINES
    )
    fw = net.nodes["fw1"]
    assert isinstance(fw, Firewall)
    assert isinstance(fw.engine, BlockSource)
    events: list[TraceEvent] = []
    net.sim.bus.subscribe(events.append)
    net.host("client").send_udp(SERVER, 7, b"blocked")
    net.host("attacker").send_udp(SERVER, 7, b"passes: the custom engine ignores rule 10")
    net.sim.run()
    hits = [(e.data.get("rule_id"), e.data["action"]) for e in events if e.kind == TraceKind.ACL_HIT]
    assert hits == [("block", "deny")]
    assert [e.data["peer"] for e in events if e.kind == TraceKind.SERVICE_RX] == ["10.0.1.66"]


@pytest.mark.parametrize(
    ("firewall", "error"),
    [
        (
            {"engine": "geo_block"},
            "nodes.fw1.engine: unknown engine 'geo_block', known: ['block_source', 'broken']",
        ),
        ({"engine": "block_source"}, "nodes.fw1.engine_params.src: Field required"),
        ({"engine": "broken"}, "nodes.fw1.engine: 'broken' returned str, not a RuleEngine"),
    ],
)
def test_engine_errors(firewall: dict[str, Any], error: str) -> None:
    with pytest.raises(ScenarioError) as info:
        build_network(parse_scenario(mvp(**firewall)), engines=ENGINES)
    assert info.value.errors == [error]


def test_builtin_engine_takes_no_params() -> None:
    with pytest.raises(ScenarioError) as info:
        build_network(parse_scenario(mvp(engine_params={"x": 1})))
    assert info.value.errors == ["nodes.fw1.engine_params: stateless_acl takes no engine_params, got ['x']"]


def test_discover_engines_from_entry_points(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "pkg_engine.py").write_text(
        "from netsim.firewall import UNFILTERED\n\n"
        "class AllowAll:\n"
        "    def __init__(self, config):\n"
        "        pass\n\n"
        "    def evaluate(self, pkt, iface, direction):\n"
        "        return UNFILTERED\n\n"
        "NOT_CALLABLE = 3\n"
    )
    (tmp_path / "pkg_evil_engine.py").write_text("import socket\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    group = "netsim.firewall_engines"
    eps = [
        EntryPoint("allow_all", "pkg_engine:AllowAll", group),
        EntryPoint("constant", "pkg_engine:NOT_CALLABLE", group),
        EntryPoint("evil", "pkg_evil_engine:Engine", group),
        EntryPoint("stateless_acl", "pkg_engine:AllowAll", group),
    ]
    monkeypatch.setattr(loader_module, "entry_points", lambda group: [ep for ep in eps if ep.group == group])
    registry = discover_engines()
    assert registry.sources == {
        "stateless_acl": "builtin",
        "allow_all": "entry point 'allow_all' (pkg_engine:AllowAll)",
    }
    errors = "\n".join(registry.errors)
    assert "entry point 'constant' (pkg_engine:NOT_CALLABLE): 3 is not callable" in errors
    assert "entry point 'evil' (pkg_evil_engine:Engine): " in errors
    assert "import of 'socket' is not allowed" in errors
    assert "engine name 'stateless_acl' is already used by builtin" in errors
    net = build_network(parse_scenario(mvp(engine="allow_all")), engines=registry.factories)
    fw = net.nodes["fw1"]
    assert isinstance(fw, Firewall)
    assert type(fw.engine).__name__ == "AllowAll"
    assert list(discover_engines(use_entry_points=False).factories) == ["stateless_acl"]

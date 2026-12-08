import copy
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from netsim.firewall import Action
from netsim.topology import MAX_RUN_NS, FirewallNode, HostNode, Pos, Scenario

MVP = Path(__file__).parents[3] / "scenarios" / "mvp_dos.yaml"


def mvp_data() -> dict[str, Any]:
    data = yaml.safe_load(MVP.read_text())
    assert isinstance(data, dict)
    return data


def problems(data: object) -> list[str]:
    """Validation errors as ``path: message`` lines (cross checks may report several)."""
    with pytest.raises(ValidationError) as info:
        Scenario.model_validate(data)
    lines = []
    for error in info.value.errors():
        path = ".".join(str(part) for part in error["loc"])
        lines += [f"{path}: {line}" for line in error["msg"].removeprefix("Value error, ").splitlines()]
    return lines


def test_mvp_scenario() -> None:
    scenario = Scenario.model_validate(mvp_data())
    assert (scenario.name, scenario.seed, scenario.duration) == ("mvp-dos", 42, 20 * 10**9)
    fw = scenario.nodes["fw1"]
    assert isinstance(fw, FirewallNode)
    assert [r.id for r in fw.acl["outside.in"]] == [10, 900, 901]
    assert fw.default_action is Action.DENY
    server = scenario.nodes["server"]
    assert isinstance(server, HostNode)
    assert (server.cpu_pps, server.services[0].kind) == (2000, "udp_echo")
    assert (scenario.links[2].bandwidth, scenario.links[2].latency) == (10**9, 500_000)
    assert scenario.traffic[0].from_ == "client"
    assert scenario.attacks[0].params["rate_pps"] == 8000


@pytest.mark.parametrize("kind", ["host", "pc", "server"])
def test_pc_and_server_are_hosts(kind: str) -> None:
    data = mvp_data()
    for name in ("attacker", "client", "server"):
        data["nodes"][name]["type"] = kind
    scenario = Scenario.model_validate(data)  # traffic 'from' and attack 'controls' accept them
    for name in ("attacker", "client", "server"):
        node = scenario.nodes[name]
        assert isinstance(node, HostNode)
        assert node.type == kind
    assert scenario.model_dump(by_alias=True)["nodes"]["server"]["type"] == kind  # kept for saving


def _mutate(path: str, value: object) -> dict[str, Any]:
    data = copy.deepcopy(mvp_data())
    *parents, last = path.split("/")
    target: Any = data
    for key in parents:
        target = target[int(key)] if isinstance(target, list) else target[key]
    if isinstance(target, list):
        target[int(last)] = value
    else:
        target[last] = value
    return data


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        ("nodes/sw1/colour", "red", "nodes.sw1.switch.colour: Extra inputs are not permitted"),
        ("nodes/sw1/type", "modem", "nodes.sw1: Input tag 'modem' found using 'type' does not match"),
        ("nodes/client/gateway", "10.9.9.9", "gateway 10.9.9.9 is not in a connected network"),
        ("nodes/client/ifaces/eth0", "10.0.1.66/24", "IP 10.0.1.66 is used by attacker.eth0, client.eth0"),
        ("nodes/server/services/0/kind", "http", "unknown service kind 'http'"),
        ("nodes/server/services/1", {"kind": "udp_echo", "port": 7}, "two services on the same port: [7]"),
        ("nodes/fw1/acl/inside.out", [{"id": 1, "action": "deny"}] * 2, "duplicate rule ids [1]"),
        ("nodes/fw1/acl/dmz.in", [], "ACL 'dmz.in': no interface 'dmz'"),
        ("nodes/fw1/acl/outside.both", [], "invalid ACL binding"),
        ("nodes/fw1/routes", [{"prefix": "0.0.0.0/0", "via": "192.0.2.1"}], "next hop 192.0.2.1 is not"),
        ("links/0/b", "sw1.p9", "links.0: 'sw1' has no interface 'p9'"),
        ("links/0/b", "sw9.p1", "links.0: unknown node 'sw9'"),
        ("links/1/b", "sw1.p1", "links.1: sw1.p1 is already linked"),
        ("links/0/latency", 1, "links.0.latency: duration must be a number with a unit"),
        ("links/0/bandwidth", "0Mbps", "bandwidth must be greater than zero"),
        ("duration", "0s", "duration must be greater than zero"),
        ("traffic/0/from", "sw1", "traffic.0: 'from' must be a host (host, pc, server), got 'sw1'"),
        ("attacks/0/controls", ["fw1"], "'controls' must name hosts (host, pc, server), got 'fw1'"),
        ("nodes/9bad", {"type": "switch"}, "String should match pattern"),
        ("nodes/client/type", "laptop", "nodes.client: Input tag 'laptop' found using 'type' does not match"),
    ],
)
def test_invalid_scenarios(path: str, value: object, message: str) -> None:
    if path == "nodes/server/services/1":
        data = mvp_data()
        data["nodes"]["server"]["services"].append(value)
    else:
        data = _mutate(path, value)
    found = problems(data)
    assert any(message in line for line in found), found


def test_cross_checks_report_every_problem() -> None:
    data = _mutate("links/0/b", "sw9.p1")
    data["traffic"][0]["from"] = "sw1"
    assert len(problems(data)) == 2


ROUTER = {"type": "router", "ifaces": {"eth0": "10.0.9.1/24"}}


@pytest.mark.parametrize("node", ["client", "sw1", "fw1", "r1"])
@pytest.mark.parametrize("pos", [{"x": 0, "y": 0}, {"x": -120, "y": 4500}])
def test_pos_on_every_node_type(node: str, pos: dict[str, int]) -> None:
    data = mvp_data()
    data["nodes"]["r1"] = dict(ROUTER)
    data["nodes"][node]["pos"] = pos
    scenario = Scenario.model_validate(data)
    spec = scenario.nodes[node]
    assert spec.pos == Pos(**pos)
    assert all(other.pos is None for name, other in scenario.nodes.items() if name != node)


@pytest.mark.parametrize(
    ("pos", "message"),
    [
        ({"x": 1.5, "y": 0}, "nodes.sw1.switch.pos.x: Input should be a valid integer"),
        ({"x": 1.0, "y": 0}, "nodes.sw1.switch.pos.x: Input should be a valid integer"),
        ({"x": "5", "y": 0}, "nodes.sw1.switch.pos.x: Input should be a valid integer"),
        ({"x": 0, "y": True}, "nodes.sw1.switch.pos.y: Input should be a valid integer"),
        ({"x": 0}, "nodes.sw1.switch.pos.y: Field required"),
        ({"x": 0, "y": 0, "z": 0}, "nodes.sw1.switch.pos.z: Extra inputs are not permitted"),
        ([0, 0], "nodes.sw1.switch.pos: Input should be a valid dictionary"),
    ],
)
def test_invalid_pos(pos: object, message: str) -> None:
    found = problems(_mutate("nodes/sw1/pos", pos))
    assert any(message in line for line in found), found


def test_ping_actions() -> None:
    data = mvp_data()
    data["actions"] = [{"id": "ping1", "type": "ping", "at": "2s", "from": "client", "to": "10.0.2.10"}]
    (action,) = Scenario.model_validate(data).actions
    assert (action.id, action.at, action.from_, str(action.to), action.payload_size) == (
        "ping1",
        2 * 10**9,
        "client",
        "10.0.2.10",
        32,
    )
    ping = {"type": "ping", "to": "10.0.2.10"}
    data["actions"] = [
        {**ping, "id": "a", "at": "1s", "from": "sw1"},
        {**ping, "id": "a", "at": "20s", "from": "client"},
    ]
    assert problems(data) == [
        ": actions.0: 'from' must be a host (host, pc, server), got 'sw1'",
        ": actions.1: 'at' is not before the end of the scenario",
        ": actions: duplicate id 'a'",
    ]
    data["actions"] = [{**ping, "id": "a", "at": "1s", "from": "client", "type": "udp"}]
    assert any(p.startswith("actions.0.type") for p in problems(data))


def test_duration_is_optional_and_checks_use_the_cap() -> None:
    data = mvp_data()
    assert Scenario.model_validate(data).end_ns == 20 * 10**9
    del data["duration"]
    data["attacks"] = []
    data["traffic"][0]["start"] = "59s"
    data["actions"] = [{"id": "a", "type": "ping", "at": "30s", "from": "client", "to": "10.0.2.10"}]
    scenario = Scenario.model_validate(data)
    assert (scenario.duration, scenario.end_ns, MAX_RUN_NS) == (None, 60 * 10**9, 60 * 10**9)
    data["traffic"][0]["start"] = "60s"
    data["actions"][0]["at"] = "60s"
    assert problems(data) == [
        ": traffic.0: start is not before the 60s cap (no duration set)",
        ": actions.0: 'at' is not before the 60s cap (no duration set)",
    ]

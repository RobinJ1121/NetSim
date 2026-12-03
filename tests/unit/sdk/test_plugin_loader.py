import os
import sys
import textwrap
from importlib.metadata import EntryPoint
from pathlib import Path

import pytest

from netsim.core import NS_PER_SECOND, TraceEvent, TraceKind
from netsim.sdk import Attack, AttackContext, AttackMeta, AttackRunner, NoParams, discover_attacks
from netsim.sdk import loader as loader_module
from netsim.topology import build_network, parse_scenario

PING = """
from ipaddress import IPv4Address

from pydantic import BaseModel

from netsim.sdk import Attack, AttackContext, AttackMeta


class PingParams(BaseModel):
    target: IPv4Address


class Pinger(Attack[PingParams]):
    meta = AttackMeta(name="pinger", category="recon", description="one UDP probe")

    def setup(self, ctx: AttackContext) -> None:
        ctx.send_udp(ctx.controlled_nodes[0], self.params.target, 7, b"probe")
"""


NO_META = PING.replace(
    '    meta = AttackMeta(name="pinger", category="recon", description="one UDP probe")\n', ""
)


@pytest.fixture(autouse=True)
def no_builtins(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests look at folders and entry points only; builtins (udp_flood, ...) stay out."""
    monkeypatch.setattr("netsim.attacks.BUILTIN_ATTACKS", ())


def write(folder: Path, name: str, source: str) -> Path:
    path = folder / name
    path.write_text(textwrap.dedent(source))
    return path


PARAMS = {"target": "10.0.0.2"}


def test_plugin_folder_attack_runs_in_a_scenario(tmp_path: Path) -> None:
    write(tmp_path, "pinger.py", PING)
    write(tmp_path, "_helpers.py", "import socket\n")  # helpers are not scanned
    registry = discover_attacks([tmp_path], use_entry_points=False)
    assert registry.errors == []
    assert registry.plugins["pinger"].source == str(tmp_path / "pinger.py")
    data = {
        "name": "lab",
        "seed": 1,
        "duration": "1s",
        "nodes": {
            "a": {"type": "host", "ifaces": {"eth0": "10.0.0.1/24"}},
            "b": {
                "type": "host",
                "ifaces": {"eth0": "10.0.0.2/24"},
                "services": [{"kind": "udp_echo", "port": 7}],
            },
        },
        "links": [{"a": "a.eth0", "b": "b.eth0", "bandwidth": "1Gbps", "latency": "1ms"}],
        "attacks": [
            {
                "plugin": "pinger",
                "controls": ["a"],
                "start": "0s",
                "duration": "1s",
                "params": {"target": "10.0.0.2"},
            }
        ],
    }
    net = build_network(parse_scenario(data))
    events: list[TraceEvent] = []
    net.sim.bus.subscribe(events.append)
    AttackRunner(net, registry.attacks).schedule()
    net.sim.run(until_ns=NS_PER_SECOND)
    assert [e.label for e in events if e.kind == TraceKind.SERVICE_RX] == ["attack:pinger"]


@pytest.mark.parametrize(
    ("source", "error"),
    [
        ("import socket\n" + PING, "evil.py:1: import of 'socket' is not allowed"),
        ("raise RuntimeError('boom')\n", "evil.py: import failed: RuntimeError: boom"),
        ("x = 1\n", "evil.py: no attack class found"),
        (NO_META, "has no 'meta"),
    ],
)
def test_broken_plugins_are_reported_not_loaded(tmp_path: Path, source: str, error: str) -> None:
    write(tmp_path, "evil.py", source)
    registry = discover_attacks([tmp_path], use_entry_points=False)
    assert registry.plugins == {}
    assert len(registry.errors) == 1
    assert error in registry.errors[0]
    if "import failed" in error:
        assert "netsim_plugin_evil" not in sys.modules  # a failed import leaves nothing behind


def test_abstract_bases_in_a_plugin_file_are_skipped(tmp_path: Path) -> None:
    write(tmp_path, "family.py", PING + "\n\nclass Base(Attack[PingParams]):\n    pass\n")
    registry = discover_attacks([tmp_path], use_entry_points=False)
    assert (list(registry.plugins), registry.errors) == (["pinger"], [])


def test_name_conflicts_keep_the_first_plugin(tmp_path: Path) -> None:
    write(tmp_path, "a_pinger.py", PING)
    write(tmp_path, "b_pinger.py", PING)
    registry = discover_attacks([tmp_path, tmp_path / "missing"], use_entry_points=False)
    assert registry.plugins["pinger"].source.endswith("a_pinger.py")
    assert registry.errors == [
        f"{tmp_path / 'b_pinger.py'}: plugin name 'pinger' is already used by {tmp_path / 'a_pinger.py'}"
    ]


class Builtin(Attack[NoParams]):
    meta = AttackMeta(name="pinger", category="other", description="builtin")

    def setup(self, ctx: AttackContext) -> None:
        pass


def test_builtins_and_entry_points(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write(tmp_path, "pkg_probe.py", PING.replace('"pinger"', '"probe"'))
    write(tmp_path, "pkg_evil.py", "import subprocess\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    eps = [
        EntryPoint("probe", "pkg_probe:Pinger", "netsim.attacks"),
        EntryPoint("evil", "pkg_evil:Nothing", "netsim.attacks"),
        EntryPoint("renamed", "pkg_probe:Pinger", "netsim.attacks"),
        EntryPoint("missing", "pkg_missing:Nothing", "netsim.attacks"),
    ]
    monkeypatch.setattr(loader_module, "entry_points", lambda group: [ep for ep in eps if ep.group == group])
    monkeypatch.setattr("netsim.attacks.BUILTIN_ATTACKS", (Builtin,))
    write(tmp_path, "pinger.py", PING)  # same name as the builtin
    registry = discover_attacks([tmp_path])
    assert {name: info.source for name, info in registry.plugins.items()} == {
        "pinger": "builtin",
        "probe": "entry point 'probe' (pkg_probe:Pinger)",
    }
    errors = "\n".join(registry.errors)
    assert "entry point 'evil' (pkg_evil:Nothing): " in errors
    assert "import of 'subprocess' is not allowed" in errors
    assert "entry point 'renamed' (pkg_probe:Pinger): entry point name must equal meta.name 'probe'" in errors
    assert "entry point 'missing' (pkg_missing:Nothing): import failed: ModuleNotFoundError" in errors
    assert "plugin name 'pinger' is already used by builtin" in errors


def test_rediscovery_sees_a_same_size_edit_within_the_same_second(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cached .pyc only records mtime in whole seconds and the size; `run --watch` must not use it."""
    monkeypatch.setattr(sys, "dont_write_bytecode", False)  # PYTHONDONTWRITEBYTECODE would hide the bug
    path = write(tmp_path, "pinger.py", PING)
    stat = path.stat()
    assert discover_attacks([tmp_path], use_entry_points=False).plugins["pinger"].cls.meta.category == "recon"
    path.write_text(textwrap.dedent(PING).replace('category="recon"', 'category="other"'))
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    assert path.stat().st_size == stat.st_size
    assert discover_attacks([tmp_path], use_entry_points=False).plugins["pinger"].cls.meta.category == "other"

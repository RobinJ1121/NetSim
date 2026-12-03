from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from netsim.sdk.guard import BANNED_MODULES, GuardError, Violation, banned_module, check_file, check_source


def test_import_socket_is_rejected() -> None:
    assert check_source("import socket\n", "plugins/evil.py") == [
        Violation(
            "plugins/evil.py", 1, "import of 'socket' is not allowed (network I/O, processes or native code)"
        )
    ]


@pytest.mark.parametrize(
    ("source", "line", "reason"),
    [
        ("import socket as s", 1, "import of 'socket'"),
        ("import json, ssl", 1, "import of 'ssl'"),
        ("import urllib.request", 1, "import of 'urllib.request'"),
        ("from http.client import HTTPConnection", 1, "import of 'http.client'"),
        ("from scapy.all import send", 1, "import of 'scapy.all'"),
        ("from os import system", 1, "'os.system' is not allowed"),
        ("from os import popen as p", 1, "'os.popen' is not allowed"),
        ("import os\nos.system('ls')", 2, "'os.system' is not allowed"),
        ("import os\nrun = os.execvp", 2, "'os.execvp' is not allowed"),
        ("__import__('subprocess')", 1, "import of 'subprocess'"),
        ("import importlib\nimportlib.import_module('ctypes')", 2, "import of 'ctypes'"),
        ("from importlib import import_module\nimport_module(name)", 2, "needs a literal module name"),
        ("def f():\n    import asyncio", 2, "import of 'asyncio'"),
        ("if False:\n    import requests", 2, "import of 'requests'"),
        ("def f(:", 1, "syntax error"),
    ],
)
def test_rejected_sources(source: str, line: int, reason: str) -> None:
    violations = check_source(source)
    assert len(violations) == 1, violations
    assert violations[0].line == line
    assert reason in violations[0].reason


@pytest.mark.parametrize(
    "source",
    [
        "import json, math, random",
        "from ipaddress import IPv4Address",
        "from netsim.sdk import Attack, AttackContext",
        "from . import helpers",
        "import os\npath = os.path.join('a', 'b')",
        "import httplib2_is_not_http",
        "socket = 3  # a name, not an import",
    ],
)
def test_allowed_sources(source: str) -> None:
    assert check_source(source) == []


def test_all_violations_are_reported(tmp_path: Path) -> None:
    plugin = tmp_path / "evil.py"
    plugin.write_text("import socket\nimport json\nimport subprocess\n")
    with pytest.raises(GuardError) as info:
        check_file(plugin)
    assert [v.line for v in info.value.violations] == [1, 3]
    assert str(info.value).startswith(f"{plugin}:1: import of 'socket'")
    clean = tmp_path / "ok.py"
    clean.write_text("import json\n")
    check_file(clean)


@given(st.sampled_from(BANNED_MODULES), st.lists(st.from_regex(r"[a-z_]{1,8}", fullmatch=True), max_size=3))
def test_submodules_of_banned_modules_are_banned(module: str, parts: list[str]) -> None:
    name = ".".join([module, *parts])
    assert banned_module(name) == module
    assert check_source(f"import {name}") != []
    assert banned_module(module + "x") is None or module + "x" in BANNED_MODULES

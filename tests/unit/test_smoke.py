import socket

import pytest
from pytest_socket import SocketBlockedError
from typer.testing import CliRunner

import netsim
from netsim.cli import app

runner = CliRunner()


def test_version_is_exposed() -> None:
    assert netsim.__version__


def test_cli_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert netsim.__version__ in result.output


def test_cli_run_not_implemented_yet() -> None:
    result = runner.invoke(app, ["run", "scenarios/mvp_dos.yaml"])
    assert result.exit_code == 1


@pytest.mark.filterwarnings("ignore:A test tried to use socket.socket")
def test_real_network_io_is_blocked() -> None:
    """Sandbox guard: pytest-socket must reject any real socket."""
    with pytest.raises(SocketBlockedError):
        socket.socket(socket.AF_INET, socket.SOCK_STREAM)

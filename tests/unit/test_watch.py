import os
from collections.abc import Callable
from pathlib import Path

import pytest

from netsim.watch import snapshot, watch

Step = Callable[[], object]


def run_watch(files: list[Path], steps: list[Step]) -> int:
    """Run ``watch`` with a fake ``sleep`` that performs one step per call, then stops."""
    runs = 0

    def action() -> None:
        nonlocal runs
        runs += 1

    def sleep(_: float) -> None:
        if not steps:
            raise KeyboardInterrupt
        steps.pop(0)()

    with pytest.raises(KeyboardInterrupt):
        watch(lambda: files, action, sleep=sleep)
    return runs


def touch(path: Path, ns: int) -> Step:
    return lambda: os.utime(path, ns=(ns, ns))


def noop() -> None:
    pass


def test_snapshot_skips_missing_files(tmp_path: Path) -> None:
    (tmp_path / "a").write_text("x")
    assert list(snapshot([tmp_path / "a", tmp_path / "missing"])) == [tmp_path / "a"]


def test_runs_once_and_again_after_a_change(tmp_path: Path) -> None:
    a = tmp_path / "a.yaml"
    a.write_text("x")
    # poll: unchanged, poll: changed, settle: stable -> run, poll: unchanged
    assert run_watch([a], [noop, touch(a, 10**9), noop, noop]) == 2


def test_a_change_is_acted_on_once_the_files_settle(tmp_path: Path) -> None:
    a = tmp_path / "a.yaml"
    a.write_text("x")
    # changed, changed again while settling, stable -> one run for both writes
    assert run_watch([a], [touch(a, 10**9), touch(a, 2 * 10**9), noop]) == 2


def test_new_and_deleted_files_are_changes(tmp_path: Path) -> None:
    a, b = tmp_path / "a.py", tmp_path / "b.py"
    a.write_text("x")
    steps: list[Step] = [lambda: b.write_text("y"), noop, b.unlink, noop]
    assert run_watch([a, b], steps) == 3

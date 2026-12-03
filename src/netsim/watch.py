"""Polling file watcher for ``netsim run --watch`` (no extra dependency, no threads)."""

import time
from collections.abc import Callable, Iterable
from pathlib import Path

Snapshot = dict[Path, tuple[int, int]]


def snapshot(paths: Iterable[Path]) -> Snapshot:
    """``(mtime_ns, size)`` of every existing file; missing files are left out."""
    result: Snapshot = {}
    for path in paths:
        try:
            stat = path.stat()
        except FileNotFoundError:
            continue
        result[path] = (stat.st_mtime_ns, stat.st_size)
    return result


def watch(
    files: Callable[[], Iterable[Path]],
    action: Callable[[], object],
    *,
    interval: float = 0.5,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Run ``action`` now and again after every change of ``files()``, until interrupted.

    ``files`` is called on every poll, so new and deleted files count as changes. A change is
    acted on once the files stay unchanged for one ``interval`` (editors often write twice).
    """
    last = snapshot(files())
    action()
    while True:
        sleep(interval)
        current = snapshot(files())
        if current == last:
            continue
        while True:
            sleep(interval)
            settled = snapshot(files())
            if settled == current:
                break
            current = settled
        last = current
        action()

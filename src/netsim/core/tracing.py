"""Built-in trace subscribers: in-memory trace hash and JSONL writer."""

import hashlib
import json
from typing import TextIO

from netsim.core.trace import TraceEvent

TRACE_FORMAT = "netsim-trace"
TRACE_FORMAT_VERSION = 3  # 2: arp_update / mac_update (#59), 3: action (#60)


class TraceHasher:
    """SHA-256 over the canonical JSON lines of all events (``line + "\\n"`` each).

    Equals the SHA-256 of a JSONL trace file without its header line.
    """

    __slots__ = ("_sha", "count")

    def __init__(self) -> None:
        self._sha = hashlib.sha256()
        self.count = 0

    def __call__(self, event: TraceEvent) -> None:
        self._sha.update(event.to_json().encode("ascii"))
        self._sha.update(b"\n")
        self.count += 1

    def hexdigest(self) -> str:
        return self._sha.hexdigest()


def trace_header() -> str:
    """First line of a JSONL trace; not part of the trace hash."""
    return json.dumps(
        {"format": TRACE_FORMAT, "version": TRACE_FORMAT_VERSION}, sort_keys=True, separators=(",", ":")
    )


class JsonlTraceWriter:
    """Writes a header line, then one canonical JSON line per event, to an open text stream."""

    __slots__ = ("_stream",)

    def __init__(self, stream: TextIO) -> None:
        self._stream = stream
        stream.write(trace_header() + "\n")

    def __call__(self, event: TraceEvent) -> None:
        self._stream.write(event.to_json() + "\n")

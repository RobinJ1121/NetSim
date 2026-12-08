"""Trace events: what the simulation reports to observers (metrics, hasher, JSONL, replay, PCAP)."""

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum

# Detail values must be JSON-exact: no floats (rounding would make the trace hash fragile).
TraceValue = str | int | bool


class TraceKind(StrEnum):
    FRAME_TX = "frame_tx"
    FRAME_RX = "frame_rx"
    DROP = "drop"
    ACL_HIT = "acl_hit"
    PARSE_ERROR = "parse_error"
    DEVICE_CRASH = "device_crash"
    SERVICE_RX = "service_rx"
    SERVICE_TX = "service_tx"
    FLOW_TX = "flow_tx"  # a traffic generator sent a request
    FLOW_RX = "flow_rx"  # ... and received the reply to it
    FINDING = "finding"  # reported by an attack plugin
    ATTACK_LOG = "attack_log"
    ARP_UPDATE = "arp_update"  # a device's ARP cache changed (ARCHITECTURE §4.3)
    MAC_UPDATE = "mac_update"  # a switch's MAC table changed
    ACTION = "action"  # a user action from the scenario started (root of its cause chain)


@dataclass(slots=True, frozen=True)
class TraceEvent:
    """One observable step of the simulation.

    ``label`` is ground truth (``attack:<id>``, ``legit:<flow>``, ``infra``). It is filled in on
    the simulator side and never visible to device code.
    """

    time_ns: int
    kind: TraceKind
    node: str
    label: str | None = None
    trace_id: int | None = None
    cause: int | None = None
    frame: bytes | None = None
    data: Mapping[str, TraceValue] = field(default_factory=dict)

    def to_json(self) -> str:
        """Canonical JSON: sorted keys, no spaces, ASCII, ``None`` fields and empty data omitted."""
        obj: dict[str, object] = {"time_ns": _int("time_ns", self.time_ns), "kind": str(self.kind)}
        obj["node"] = self.node
        if self.label is not None:
            obj["label"] = self.label
        if self.trace_id is not None:
            obj["trace_id"] = _int("trace_id", self.trace_id)
        if self.cause is not None:
            obj["cause"] = _int("cause", self.cause)
        if self.frame is not None:
            obj["frame"] = self.frame.hex()
        if self.data:
            for key, value in self.data.items():
                if not isinstance(value, str | int):
                    raise TypeError(
                        f"trace data {key!r} must be str, int or bool, got {type(value).__name__}"
                    )
            obj["data"] = dict(self.data)
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)

    @classmethod
    def from_json(cls, line: str) -> "TraceEvent":
        """Inverse of :meth:`to_json`."""
        obj = json.loads(line)
        frame = obj.get("frame")
        return cls(
            time_ns=obj["time_ns"],
            kind=TraceKind(obj["kind"]),
            node=obj["node"],
            label=obj.get("label"),
            trace_id=obj.get("trace_id"),
            cause=obj.get("cause"),
            frame=None if frame is None else bytes.fromhex(frame),
            data=obj.get("data", {}),
        )


def _int(name: str, value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"trace field {name!r} must be int, got {type(value).__name__}")
    return value

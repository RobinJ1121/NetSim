"""What the simulator transports: frame bytes plus metadata that devices never see."""

from dataclasses import dataclass


@dataclass(slots=True, frozen=True)
class FrameMeta:
    """Ground truth for one frame: unique ``trace_id``, ``label`` and the frame that caused it."""

    trace_id: int
    label: str
    cause: int | None = None


@dataclass(slots=True, frozen=True)
class Envelope:
    """A frame in transit. Only ``frame`` is handed to device code (ARCHITECTURE §4.1)."""

    frame: bytes
    meta: FrameMeta

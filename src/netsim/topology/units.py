"""Units in scenario files: durations (``"20s"``, ``"0.5ms"``) and bandwidths (``"100Mbps"``).

Values are parsed with :class:`~decimal.Decimal`, so ``"0.1ms"`` is exactly 100 000 ns (no float
rounding). A unit is always required: a bare ``20`` would be ambiguous.
"""

import re
from decimal import Decimal
from typing import Annotated

from pydantic import BeforeValidator, WithJsonSchema

DURATION_UNITS = {"s": 10**9, "ms": 10**6, "us": 10**3, "ns": 1}
BANDWIDTH_UNITS = {"Gbps": 10**9, "Mbps": 10**6, "kbps": 10**3, "bps": 1}
_NUMBER = r"\d+(?:\.\d+)?"


def _pattern(units: dict[str, int]) -> str:
    return rf"^\s*({_NUMBER})\s*({'|'.join(units)})\s*$"


def _parse(value: object, units: dict[str, int], what: str, *, positive: bool) -> int:
    example = "20s or 0.5ms" if units is DURATION_UNITS else "100Mbps or 1Gbps"
    match = re.match(_pattern(units), value) if isinstance(value, str) else None
    if match is None:
        raise ValueError(f"{what} must be a number with a unit ({', '.join(units)}), e.g. {example}")
    amount = Decimal(match[1]) * units[match[2]]
    if amount != amount.to_integral_value():
        base = "ns" if units is DURATION_UNITS else "bps"
        raise ValueError(f"{what} {value!r} is not a whole number of {base}")
    if positive and amount == 0:
        raise ValueError(f"{what} must be greater than zero")
    return int(amount)


def parse_duration(value: object) -> int:
    """``"0.5ms"`` → 500 000 (ns)."""
    return _parse(value, DURATION_UNITS, "duration", positive=False)


def parse_bandwidth(value: object) -> int:
    """``"100Mbps"`` → 100 000 000 (bps). Must be positive."""
    return _parse(value, BANDWIDTH_UNITS, "bandwidth", positive=True)


def _format(amount: int, units: dict[str, int]) -> str:
    for unit, factor in sorted(units.items(), key=lambda item: -item[1]):
        if amount % factor == 0:
            return f"{amount // factor}{unit}"
    raise AssertionError("the base unit divides every integer")  # pragma: no cover


def format_duration(ns: int) -> str:
    """500 000 → ``"500us"`` (largest unit that divides exactly)."""
    return _format(ns, DURATION_UNITS)


def format_bandwidth(bps: int) -> str:
    return _format(bps, BANDWIDTH_UNITS)


def _positive_duration(value: object) -> int:
    ns = parse_duration(value)
    if ns == 0:
        raise ValueError("duration must be greater than zero")
    return ns


def _schema(units: dict[str, int], example: str) -> WithJsonSchema:
    return WithJsonSchema({"type": "string", "pattern": _pattern(units), "examples": [example]})


Duration = Annotated[int, BeforeValidator(parse_duration), _schema(DURATION_UNITS, "1ms")]
"""A non-negative duration in ns, written with a unit in YAML."""
PositiveDuration = Annotated[int, BeforeValidator(_positive_duration), _schema(DURATION_UNITS, "20s")]
Bandwidth = Annotated[int, BeforeValidator(parse_bandwidth), _schema(BANDWIDTH_UNITS, "100Mbps")]
"""A positive bandwidth in bps, written with a unit in YAML."""

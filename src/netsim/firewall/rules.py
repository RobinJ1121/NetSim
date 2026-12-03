"""Firewall rule model (ARCHITECTURE §6). Validated with pydantic, so scenario YAML maps onto it."""

from enum import StrEnum
from ipaddress import IPv4Network
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, GetJsonSchemaHandler, model_validator
from pydantic.json_schema import JsonSchemaValue
from pydantic_core import CoreSchema

from netsim.packets import ICMP, UDP, IpProto, ParsedPacket

ANY_NETWORK = IPv4Network("0.0.0.0/0")


class Action(StrEnum):
    PERMIT = "permit"
    DENY = "deny"


class Direction(StrEnum):
    IN = "in"
    OUT = "out"


class Proto(StrEnum):
    ANY = "any"
    ICMP = "icmp"
    UDP = "udp"
    TCP = "tcp"


_PROTO_NUMBERS = {Proto.ICMP: IpProto.ICMP, Proto.UDP: IpProto.UDP, Proto.TCP: IpProto.TCP}


class PortRange(BaseModel):
    """Inclusive port range. Accepts ``80``, ``"80"`` or ``"1000-2000"``."""

    model_config = ConfigDict(frozen=True)

    lo: int = Field(ge=0, le=0xFFFF)
    hi: int = Field(ge=0, le=0xFFFF)

    @model_validator(mode="before")
    @classmethod
    def _parse(cls, value: object) -> object:
        if isinstance(value, int) and not isinstance(value, bool):
            return {"lo": value, "hi": value}
        if isinstance(value, str):
            lo, sep, hi = value.partition("-")
            return {"lo": lo.strip(), "hi": (hi if sep else lo).strip()}
        return value

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.lo > self.hi:
            raise ValueError(f"port range {self.lo}-{self.hi} is reversed")
        return self

    @classmethod
    def __get_pydantic_json_schema__(
        cls, schema: CoreSchema, handler: GetJsonSchemaHandler
    ) -> JsonSchemaValue:
        """Scenario files write ``80`` or ``"1000-2000"``, not the ``{lo, hi}`` object."""
        return {
            "anyOf": [
                {"type": "integer", "minimum": 0, "maximum": 0xFFFF},
                {"type": "string", "pattern": r"^\s*\d+\s*(-\s*\d+\s*)?$"},
            ]
        }

    def __contains__(self, port: object) -> bool:
        return isinstance(port, int) and self.lo <= port <= self.hi

    def __str__(self) -> str:
        return str(self.lo) if self.lo == self.hi else f"{self.lo}-{self.hi}"


class Rule(BaseModel):
    """One ACL entry. Unset criteria match everything; all set criteria must match.

    Port and ICMP-type criteria need the L4 header, so they never match non-first fragments
    (a known evasion gap, kept on purpose for ``fw_probe``).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: int = Field(ge=0)
    action: Action
    proto: Proto = Proto.ANY
    src: IPv4Network = ANY_NETWORK
    dst: IPv4Network = ANY_NETWORK
    sport: PortRange | None = None
    dport: PortRange | None = None
    icmp_type: int | None = Field(default=None, ge=0, le=255)
    comment: str = ""

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        has_ports = self.sport is not None or self.dport is not None
        if has_ports and self.proto not in (Proto.UDP, Proto.TCP):
            raise ValueError("sport/dport need proto udp or tcp")
        if has_ports and self.proto is Proto.TCP:
            raise ValueError("TCP port matching is not supported before TCP parsing (phase 2a)")
        if self.icmp_type is not None and self.proto is not Proto.ICMP:
            raise ValueError("icmp_type needs proto icmp")
        return self

    def matches(self, pkt: ParsedPacket) -> bool:
        """True if this rule applies to ``pkt``. Frames without IPv4 never match."""
        ip = pkt.ip
        if ip is None:
            return False
        if self.proto is not Proto.ANY and ip.proto != _PROTO_NUMBERS[self.proto]:
            return False
        if ip.src not in self.src or ip.dst not in self.dst:
            return False
        return self._l4_matches(pkt.l4)

    def _l4_matches(self, l4: ICMP | UDP | None) -> bool:
        if self.sport is not None or self.dport is not None:
            if not isinstance(l4, UDP):
                return False
            if self.sport is not None and l4.sport not in self.sport:
                return False
            if self.dport is not None and l4.dport not in self.dport:
                return False
        return self.icmp_type is None or (isinstance(l4, ICMP) and l4.type == self.icmp_type)

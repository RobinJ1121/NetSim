"""Scenario schema (ARCHITECTURE §5): the single source of truth for CLI, loader and editor.

Field checks live on the models; checks across fields and nodes (link endpoints, gateways,
unique IPs) run in :meth:`Scenario._cross_checks`. The JSON schema exported from these models
cannot express the cross checks, so the backend validation stays authoritative (ADR 0002).
"""

from collections import Counter
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Annotated, Any, Literal, Self, get_args

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

from netsim.firewall import DEFAULT_ENGINE, Action, Rule, parse_binding
from netsim.services import SERVICES
from netsim.topology.units import Bandwidth, Duration, PositiveDuration, format_duration

NAME_PATTERN = r"^[A-Za-z][A-Za-z0-9_-]*$"
Name = Annotated[str, Field(pattern=NAME_PATTERN)]
Endpoint = Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z0-9_-]*\.[A-Za-z][A-Za-z0-9_-]*$")]
Port = Annotated[int, Field(ge=1, le=0xFFFF)]

# Without ``duration`` a run lasts until no events are pending, but at most this long (ADR 0004).
MAX_RUN_NS = 60 * 10**9
MAX_RUN_EVENTS = 1_000_000
"""Simulator callbacks (not trace events) a run without ``duration`` may fire."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)


class ServiceSpec(_Model):
    kind: str = Field(json_schema_extra={"enum": list[JsonValue](sorted(SERVICES))})
    port: Port

    @field_validator("kind")
    @classmethod
    def _known(cls, kind: str) -> str:
        if kind not in SERVICES:
            raise ValueError(f"unknown service kind {kind!r}, known: {sorted(SERVICES)}")
        return kind


class Pos(_Model):
    """Editor layout position of a node; the engine ignores it."""

    x: int = Field(strict=True)
    y: int = Field(strict=True)


class _Node(_Model):
    pos: Pos | None = Field(default=None, description="editor layout, ignored by the engine")


class _IpNode(_Node):
    ifaces: dict[Name, IPv4Interface] = Field(min_length=1)
    cpu_pps: int | None = Field(default=None, gt=0, description="CPU budget; default per device type")

    def connected(self, ip: IPv4Address) -> bool:
        return any(ip in iface.network for iface in self.ifaces.values())


HostType = Literal["host", "pc", "server"]
HOST_TYPES: tuple[str, ...] = get_args(HostType)


class HostNode(_IpNode):
    """An end system; ``pc`` and ``server`` are editor aliases of ``host`` and build the same ``Host``."""

    type: HostType
    gateway: IPv4Address | None = None
    services: list[ServiceSpec] = []

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.gateway is not None and not self.connected(self.gateway):
            raise ValueError(f"gateway {self.gateway} is not in a connected network")
        ports = [s.port for s in self.services]
        if len(ports) != len(set(ports)):
            raise ValueError(
                f"two services on the same port: {sorted(p for p, n in Counter(ports).items() if n > 1)}"
            )
        return self


class _PortNode(_Node):
    """A layer-1/2 device without IP addresses; its interfaces are ports ``p1…pN``."""

    ports: int = Field(default=4, ge=1, le=1024)


class SwitchNode(_PortNode):
    type: Literal["switch"]


class HubNode(_PortNode):
    """A repeater: every frame goes out on all other linked ports (no MAC learning)."""

    type: Literal["hub"]


class StaticRoute(_Model):
    prefix: IPv4Network
    via: IPv4Address


class _RoutingNode(_IpNode):
    routes: list[StaticRoute] = []

    @model_validator(mode="after")
    def _check_routes(self) -> Self:
        for route in self.routes:
            if not self.connected(route.via):
                raise ValueError(f"route {route.prefix}: next hop {route.via} is not in a connected network")
        return self


class RouterNode(_RoutingNode):
    type: Literal["router"]


class FirewallNode(_RoutingNode):
    type: Literal["firewall"]
    acl: dict[str, list[Rule]] = Field(default={}, description="'<iface>.in' / '<iface>.out' -> rules")
    default_action: Action = Action.DENY
    engine: str = Field(default=DEFAULT_ENGINE, description="firewall engine (built-in or plugin)")
    engine_params: dict[str, Any] = Field(default={}, description="checked by the engine")

    @model_validator(mode="after")
    def _check_acl(self) -> Self:
        for binding, rules in self.acl.items():
            iface, _ = parse_binding(binding)
            if iface not in self.ifaces:
                raise ValueError(f"ACL {binding!r}: no interface {iface!r}")
            duplicates = sorted(i for i, n in Counter(r.id for r in rules).items() if n > 1)
            if duplicates:
                raise ValueError(f"ACL {binding!r}: duplicate rule ids {duplicates}")
        return self


NodeSpec = HostNode | SwitchNode | HubNode | RouterNode | FirewallNode
Node = Annotated[NodeSpec, Field(discriminator="type")]


class LinkSpec(_Model):
    a: Endpoint
    b: Endpoint
    bandwidth: Bandwidth
    latency: Duration


class TrafficFlow(_Model):
    """Legitimate traffic: ``from`` sends ``rate_pps`` requests to ``to`` and measures the replies."""

    id: Name
    from_: Name = Field(alias="from")
    to: IPv4Address
    proto: Literal["udp"] = "udp"
    dport: Port
    rate_pps: int = Field(gt=0)
    start: Duration | None = Field(default=None, description="first request; default 0s")
    stop: Duration | None = Field(
        default=None, description="last request (inclusive); default: scenario end, else none"
    )
    count: int | None = Field(default=None, gt=0, description="stop after this many requests")
    payload_size: int = Field(default=32, ge=4, le=1472, description="bytes; the first 4 carry the seq")
    timeout: PositiveDuration | None = Field(default=None, description="reply deadline; default 1s")

    @model_validator(mode="after")
    def _window(self) -> Self:
        if self.start is not None and self.stop is not None and self.stop < self.start:
            raise ValueError("stop is before start")
        return self


class AttackSpec(_Model):
    """An attack plugin run. ``params`` is checked against the plugin's params model."""

    plugin: str
    id: Name | None = None
    controls: list[Name] = Field(min_length=1)
    start: Duration
    duration: PositiveDuration
    view: Literal["realistic", "god"] = Field(default="realistic", description="god: full topology + ACLs")
    params: dict[str, Any] = {}

    @property
    def attack_id(self) -> str:
        """``id``, else the plugin name; also the label suffix ``attack:<id>``."""
        return self.id or self.plugin


class PingAction(_Model):
    """A user action (ADR 0003): ``from`` sends one ICMP echo request to ``to`` at ``at``.

    Everything it causes is labelled ``action:<id>`` and hangs off one ``action`` trace event
    through the ``cause`` chain.
    """

    id: Name
    type: Literal["ping"]
    at: Duration
    from_: Name = Field(alias="from")
    to: IPv4Address
    payload_size: int = Field(default=32, ge=0, le=1472, description="ICMP echo data in bytes")


# Becomes a union with ``type`` as discriminator once there is a second action (UDP, #40).
ActionSpec = PingAction


class Scenario(_Model):
    name: str = Field(min_length=1)
    seed: int = Field(ge=0)
    duration: PositiveDuration | None = Field(
        default=None, description="default: until no events are pending, capped at 60s or 1M events"
    )
    nodes: dict[Name, Node] = Field(min_length=1)
    links: list[LinkSpec] = []
    traffic: list[TrafficFlow] = []
    attacks: list[AttackSpec] = []
    actions: list[ActionSpec] = Field(default=[], description="user actions at a sim time, e.g. ping")

    @model_validator(mode="after")
    def _cross_checks(self) -> Self:
        errors = self._link_errors() + self._ip_errors() + self._reference_errors() + self._action_errors()
        if errors:
            raise ValueError("\n".join(errors))
        return self

    @property
    def end_ns(self) -> int:
        """Latest sim time of the run: ``duration``, else the cap :data:`MAX_RUN_NS`."""
        return MAX_RUN_NS if self.duration is None else self.duration

    def _end_name(self) -> str:
        if self.duration is None:
            return f"the {format_duration(MAX_RUN_NS)} cap (no duration set)"
        return "the end of the scenario"

    def _ifaces(self, node: str) -> list[str]:
        spec = self.nodes[node]
        if isinstance(spec, _PortNode):
            return [f"p{i}" for i in range(1, spec.ports + 1)]
        return list(spec.ifaces)

    def _link_errors(self) -> list[str]:
        errors: list[str] = []
        used: set[str] = set()
        for i, link in enumerate(self.links):
            for endpoint in (link.a, link.b):
                node, iface = endpoint.split(".")
                if node not in self.nodes:
                    errors.append(f"links.{i}: unknown node {node!r}")
                elif iface not in self._ifaces(node):
                    errors.append(f"links.{i}: {node!r} has no interface {iface!r}")
                elif endpoint in used:
                    errors.append(f"links.{i}: {endpoint} is already linked")
                used.add(endpoint)
            if link.a == link.b:
                errors.append(f"links.{i}: both ends are {link.a}")
        return errors

    def _ip_errors(self) -> list[str]:
        owners: dict[IPv4Address, list[str]] = {}
        for name, spec in self.nodes.items():
            if not isinstance(spec, _PortNode):
                for iface, ip in spec.ifaces.items():
                    owners.setdefault(ip.ip, []).append(f"{name}.{iface}")
        return [f"IP {ip} is used by {', '.join(ends)}" for ip, ends in owners.items() if len(ends) > 1]

    def _reference_errors(self) -> list[str]:
        errors: list[str] = []
        hosts = ", ".join(HOST_TYPES)
        for i, flow in enumerate(self.traffic):
            if not isinstance(self.nodes.get(flow.from_), HostNode):
                errors.append(f"traffic.{i}: 'from' must be a host ({hosts}), got {flow.from_!r}")
            if flow.start is not None and flow.start >= self.end_ns:
                errors.append(f"traffic.{i}: start is not before {self._end_name()}")
        for flow_id, n in Counter(flow.id for flow in self.traffic).items():
            if n > 1:
                errors.append(f"traffic: duplicate id {flow_id!r}")
        for i, attack in enumerate(self.attacks):
            for node in attack.controls:
                if not isinstance(self.nodes.get(node), HostNode):
                    errors.append(f"attacks.{i}: 'controls' must name hosts ({hosts}), got {node!r}")
        for attack_id, n in Counter(attack.attack_id for attack in self.attacks).items():
            if n > 1:
                errors.append(f"attacks: id {attack_id!r} is used {n} times; set a unique 'id'")
        return errors

    def _action_errors(self) -> list[str]:
        errors: list[str] = []
        hosts = ", ".join(HOST_TYPES)
        for i, action in enumerate(self.actions):
            if not isinstance(self.nodes.get(action.from_), HostNode):
                errors.append(f"actions.{i}: 'from' must be a host ({hosts}), got {action.from_!r}")
            if action.at >= self.end_ns:
                errors.append(f"actions.{i}: 'at' is not before {self._end_name()}")
        for action_id, n in Counter(action.id for action in self.actions).items():
            if n > 1:
                errors.append(f"actions: duplicate id {action_id!r}")
        return errors

"""Turn a validated :class:`Scenario` into simulated devices and links."""

from collections.abc import Mapping
from dataclasses import dataclass, field

from pydantic import ValidationError

from netsim.core import Simulator
from netsim.devices import Firewall, Host, Hub, Node, Router, Switch
from netsim.firewall import BUILTIN_ENGINES, EngineConfig, EngineFactory, RuleEngine
from netsim.net import FrameContext, Link
from netsim.services import create_service
from netsim.topology.loader import ScenarioError
from netsim.topology.schema import FirewallNode, HostNode, HubNode, NodeSpec, RouterNode, Scenario, SwitchNode


@dataclass(slots=True)
class Network:
    """The built network. Traffic flows and attacks are attached later (#17, #18)."""

    scenario: Scenario
    ctx: FrameContext
    nodes: dict[str, Node] = field(default_factory=dict)
    links: list[Link] = field(default_factory=list)

    @property
    def sim(self) -> Simulator:
        return self.ctx.sim

    def host(self, name: str) -> Host:
        node = self.nodes[name]
        if not isinstance(node, Host):
            raise TypeError(f"{name!r} is a {type(node).__name__}, not a host")
        return node


class _FieldError(ValueError):
    """A problem with one field of a node (``nodes.<name>.<field>`` in the error path)."""

    def __init__(self, messages: list[tuple[str, str]]) -> None:
        super().__init__("; ".join(f"{field}: {msg}" for field, msg in messages))
        self.messages = messages


def build_network(
    scenario: Scenario, source: str = "<scenario>", *, engines: Mapping[str, EngineFactory] | None = None
) -> Network:
    """Create a simulator seeded with ``scenario.seed`` and all nodes and links.

    Device defaults apply where the scenario leaves a field out (e.g. ``cpu_pps``). Firewalls
    get their engine from ``engines`` (default: the built-in ones; the plugin loader adds
    entry points). Problems only the devices or engines detect (e.g. a static route that
    duplicates a connected network, bad ``engine_params``) are raised as :class:`ScenarioError`.
    """
    net = Network(scenario, FrameContext(Simulator(seed=scenario.seed)))
    factories = BUILTIN_ENGINES if engines is None else engines
    for name, spec in scenario.nodes.items():
        try:
            net.nodes[name] = _build_node(net.ctx, name, spec, factories)
        except _FieldError as exc:
            raise ScenarioError(
                source, [f"nodes.{name}.{field}: {msg}" for field, msg in exc.messages]
            ) from None
        except ValueError as exc:
            raise ScenarioError(source, [f"nodes.{name}: {exc}"]) from None
    for link in scenario.links:
        ends = []
        for endpoint in (link.a, link.b):
            node, iface = endpoint.split(".")
            ends.append(net.nodes[node].interfaces[iface])
        net.links.append(Link(ends[0], ends[1], bandwidth_bps=link.bandwidth, latency_ns=link.latency))
    return net


def _build_node(
    ctx: FrameContext,
    name: str,
    spec: NodeSpec,
    engines: Mapping[str, EngineFactory],
) -> Node:
    if isinstance(spec, SwitchNode):
        return Switch(ctx, name, ports=spec.ports)
    if isinstance(spec, HubNode):
        return Hub(ctx, name, ports=spec.ports)
    if isinstance(spec, HostNode):
        return _build_host(ctx, name, spec)
    return _build_router(ctx, name, spec, engines)


def _build_host(ctx: FrameContext, name: str, spec: HostNode) -> Host:
    cpu = {} if spec.cpu_pps is None else {"cpu_pps": spec.cpu_pps}
    host = Host(ctx, name, gateway=spec.gateway, **cpu)
    for iface, ip in spec.ifaces.items():
        host.add_interface(iface, ip=ip)
    for service in spec.services:
        create_service(service.kind, service.port).install(host)
    return host


def _build_router(
    ctx: FrameContext, name: str, spec: RouterNode | FirewallNode, engines: Mapping[str, EngineFactory]
) -> Router:
    cpu = {} if spec.cpu_pps is None else {"cpu_pps": spec.cpu_pps}
    router: Router
    if isinstance(spec, FirewallNode):
        router = Firewall(ctx, name, engine=_build_engine(spec, engines), **cpu)
    else:
        router = Router(ctx, name, **cpu)
    for iface, ip in spec.ifaces.items():
        router.add_interface(iface, ip=ip)
    for route in spec.routes:
        router.add_route(route.prefix, via=route.via)
    return router


def _build_engine(spec: FirewallNode, engines: Mapping[str, EngineFactory]) -> RuleEngine:
    factory = engines.get(spec.engine)
    if factory is None:
        raise _FieldError([("engine", f"unknown engine {spec.engine!r}, known: {sorted(engines)}")])
    config = EngineConfig(spec.acl, spec.default_action, spec.engine_params)
    try:
        engine = factory(config)
    except ValidationError as exc:
        raise _FieldError(
            [(".".join(str(p) for p in ("engine_params", *e["loc"])), e["msg"]) for e in exc.errors()]
        ) from None
    except ValueError as exc:
        raise _FieldError([("engine_params", str(exc))]) from None
    if not isinstance(engine, RuleEngine):
        raise _FieldError([("engine", f"{spec.engine!r} returned {type(engine).__name__}, not a RuleEngine")])
    return engine

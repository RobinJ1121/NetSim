"""Turn a validated :class:`Scenario` into simulated devices and links."""

from dataclasses import dataclass, field

from netsim.core import Simulator
from netsim.devices import Firewall, Host, Node, Router, Switch
from netsim.firewall import StatelessAcl
from netsim.net import FrameContext, Link
from netsim.services import create_service
from netsim.topology.loader import ScenarioError
from netsim.topology.schema import FirewallNode, HostNode, RouterNode, Scenario, SwitchNode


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


def build_network(scenario: Scenario, source: str = "<scenario>") -> Network:
    """Create a simulator seeded with ``scenario.seed`` and all nodes and links.

    Device defaults apply where the scenario leaves a field out (e.g. ``cpu_pps``). Problems
    only the devices detect (e.g. a static route that duplicates a connected network) are
    raised as :class:`ScenarioError`.
    """
    net = Network(scenario, FrameContext(Simulator(seed=scenario.seed)))
    for name, spec in scenario.nodes.items():
        try:
            net.nodes[name] = _build_node(net.ctx, name, spec)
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
    ctx: FrameContext, name: str, spec: HostNode | SwitchNode | RouterNode | FirewallNode
) -> Node:
    if isinstance(spec, SwitchNode):
        return Switch(ctx, name, ports=spec.ports)
    if isinstance(spec, HostNode):
        return _build_host(ctx, name, spec)
    return _build_router(ctx, name, spec)


def _build_host(ctx: FrameContext, name: str, spec: HostNode) -> Host:
    cpu = {} if spec.cpu_pps is None else {"cpu_pps": spec.cpu_pps}
    host = Host(ctx, name, gateway=spec.gateway, **cpu)
    for iface, ip in spec.ifaces.items():
        host.add_interface(iface, ip=ip)
    for service in spec.services:
        create_service(service.kind, service.port).install(host)
    return host


def _build_router(ctx: FrameContext, name: str, spec: RouterNode | FirewallNode) -> Router:
    cpu = {} if spec.cpu_pps is None else {"cpu_pps": spec.cpu_pps}
    router: Router
    if isinstance(spec, FirewallNode):
        engine = StatelessAcl(spec.acl, default_action=spec.default_action)
        router = Firewall(ctx, name, engine=engine, **cpu)
    else:
        router = Router(ctx, name, **cpu)
    for iface, ip in spec.ifaces.items():
        router.add_interface(iface, ip=ip)
    for route in spec.routes:
        router.add_route(route.prefix, via=route.via)
    return router

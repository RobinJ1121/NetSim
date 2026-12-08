"""Routing tables of the built network: static configuration, not in the trace (ADR 0003)."""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from typing import Literal

from netsim.devices import Host, Node, Router
from netsim.topology import Network

RouteKind = Literal["connected", "static", "default"]


@dataclass(slots=True, frozen=True)
class RouteEntry:
    """One route. ``next_hop=None``: the destination is on the link of ``iface``."""

    prefix: IPv4Network
    iface: str
    next_hop: IPv4Address | None
    kind: RouteKind


def routing_tables(net: Network) -> dict[str, tuple[RouteEntry, ...]]:
    """Routes of every host, router and firewall in the order the device tries them.

    Routers (and firewalls) list their table from the longest prefix down. Hosts have no table:
    their connected networks come first, then the default route via ``gateway``, as in
    :meth:`~netsim.devices.Host.route`. Switches and hubs do not route and are left out.
    """
    tables: dict[str, tuple[RouteEntry, ...]] = {}
    for name, node in net.nodes.items():
        if isinstance(node, Router):
            tables[name] = tuple(
                RouteEntry(r.prefix, r.iface, r.next_hop, _router_kind(node, r.prefix, r.iface, r.next_hop))
                for r in node.routes
            )
        elif isinstance(node, Host):
            tables[name] = _host_routes(node)
    return tables


def _router_kind(node: Router, prefix: IPv4Network, iface: str, next_hop: IPv4Address | None) -> RouteKind:
    ip = node.interfaces[iface].ip
    connected = next_hop is None and ip is not None and ip.network == prefix
    return "connected" if connected else "static"


def _host_routes(node: Host) -> tuple[RouteEntry, ...]:
    routes = [
        RouteEntry(iface.ip.network, name, None, "connected")
        for name, iface in node.interfaces.items()
        if iface.ip is not None
    ]
    if node.gateway is not None:
        out = _gateway_iface(node, node.gateway)
        if out is not None:
            routes.append(RouteEntry(IPv4Network("0.0.0.0/0"), out, node.gateway, "default"))
    return tuple(routes)


def _gateway_iface(node: Node, gateway: IPv4Address) -> str | None:
    for name, iface in node.interfaces.items():
        if iface.ip is not None and gateway in iface.ip.network:
            return name
    return None

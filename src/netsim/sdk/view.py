"""What an attack may know about the network (ARCHITECTURE §7.2, information model)."""

from collections.abc import Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface

from netsim.packets import MacAddress
from netsim.topology import Network, Scenario


@dataclass(slots=True, frozen=True)
class InterfaceInfo:
    name: str
    mac: MacAddress
    ip: IPv4Interface | None


@dataclass(slots=True, frozen=True)
class NodeInfo:
    """Own configuration of a controlled node, as its operator would see it."""

    name: str
    interfaces: tuple[InterfaceInfo, ...]
    gateway: IPv4Address | None


class RealisticView:
    """Default view: only the controlled nodes' own configuration and ARP caches.

    Everything else (targets, ACLs, topology) has to be found out by the attack itself.
    """

    is_god = False

    def __init__(self, network: Network, controlled: Sequence[str]) -> None:
        self._network = network
        self._controlled = tuple(controlled)

    def node(self, name: str) -> NodeInfo:
        """Configuration of a controlled node. Raises ``PermissionError`` for any other node."""
        if name not in self._controlled:
            raise PermissionError(f"{name!r} is not controlled by this attack")
        host = self._network.host(name)
        interfaces = tuple(InterfaceInfo(i.name, i.mac, i.ip) for i in host.interfaces.values())
        return NodeInfo(name, interfaces, host.gateway)

    def arp_lookup(self, node: str, iface: str, ip: IPv4Address) -> MacAddress | None:
        """Entry in the ARP cache of a controlled node, if present."""
        self.node(node)  # permission check
        return self._network.host(node).arp.lookup(iface, ip)


class GodView(RealisticView):
    """Also exposes the whole scenario (topology, ACLs). Enabled by ``view: god``; marked in the report."""

    is_god = True

    @property
    def scenario(self) -> Scenario:
        return self._network.scenario

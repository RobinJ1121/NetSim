"""Simulated devices: host, hub, switch, router, firewall, IDS."""

from netsim.devices.firewall import FIREWALL_CPU_PPS, Firewall
from netsim.devices.host import EPHEMERAL_PORTS, HOST_CPU_PPS, Host, IcmpHandler, Tap, UdpHandler
from netsim.devices.hub import Hub
from netsim.devices.node import DEFAULT_CPU_QUEUE_CAPACITY, Node, derive_mac
from netsim.devices.router import ICMP_ERROR_TYPES, ROUTER_CPU_PPS, Router
from netsim.devices.switch import DEFAULT_MAC_AGING_NS, Switch

__all__ = [
    "DEFAULT_CPU_QUEUE_CAPACITY",
    "DEFAULT_MAC_AGING_NS",
    "EPHEMERAL_PORTS",
    "FIREWALL_CPU_PPS",
    "HOST_CPU_PPS",
    "ICMP_ERROR_TYPES",
    "ROUTER_CPU_PPS",
    "Firewall",
    "Host",
    "Hub",
    "IcmpHandler",
    "Node",
    "Router",
    "Switch",
    "Tap",
    "UdpHandler",
    "derive_mac",
]

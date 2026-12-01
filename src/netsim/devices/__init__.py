"""Simulated devices: host, switch, router, firewall, IDS."""

from netsim.devices.node import DEFAULT_CPU_QUEUE_CAPACITY, Node, derive_mac
from netsim.devices.switch import DEFAULT_MAC_AGING_NS, Switch

__all__ = ["DEFAULT_CPU_QUEUE_CAPACITY", "DEFAULT_MAC_AGING_NS", "Node", "Switch", "derive_mac"]

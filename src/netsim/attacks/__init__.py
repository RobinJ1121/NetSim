"""Builtin attack plugins."""

from netsim.attacks.udp_flood import UdpFlood, UdpFloodParams
from netsim.sdk import AttackClass

# Registered by the plugin loader before entry points and the plugins/ folder.
BUILTIN_ATTACKS: tuple[AttackClass, ...] = (UdpFlood,)

__all__ = ["BUILTIN_ATTACKS", "UdpFlood", "UdpFloodParams"]

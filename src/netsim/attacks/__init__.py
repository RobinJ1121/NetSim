"""Builtin attack plugins."""

from netsim.sdk import AttackClass

# Registered by the plugin loader before entry points and the plugins/ folder (udp_flood: #19).
BUILTIN_ATTACKS: tuple[AttackClass, ...] = ()

__all__ = ["BUILTIN_ATTACKS"]

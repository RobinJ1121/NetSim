"""Replay (#61): the tables at index k equal the device tables after k events."""

from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from helpers.scenarios import across_router
from helpers.strategies import lan_scenarios
from netsim.core import NS_PER_SECOND, TraceEvent, TraceKind
from netsim.devices import Host, Router, Switch
from netsim.replay import ArpEntry, MacEntry, Replay, Tables
from netsim.topology import Network, build_network, parse_scenario
from netsim.traffic import attach_actions


def device_tables(net: Network) -> Tables:
    """What the devices store right now, in the shape of :class:`Tables` (ports only for MACs)."""
    arp: dict[str, tuple[ArpEntry, ...]] = {}
    mac: dict[str, tuple[MacEntry, ...]] = {}
    for name, node in sorted(net.nodes.items()):
        if isinstance(node, Host | Router) and node.arp.entries:
            arp[name] = tuple(
                sorted(ArpEntry(i, ip, m, exp) for (i, ip), (m, exp) in node.arp.entries.items())
            )
        elif isinstance(node, Switch) and node.entries:
            mac[name] = tuple(sorted(MacEntry(m, port) for m, (port, _) in node.entries.items()))
    return Tables(arp, mac)


def record(data: dict[str, Any], mac_aging_s: int) -> tuple[list[TraceEvent], list[Tables]]:
    """Run the scenario; return the events and the device tables before and after each of them.

    ARP (60 s) refreshes a switch entry long before the default MAC aging (300 s) runs out, and the
    scenario cannot set the aging, so it is shortened here to reach ``aged`` at all.
    """
    net = build_network(parse_scenario(data))
    for node in net.nodes.values():
        if isinstance(node, Switch):
            node.mac_aging_ns = mac_aging_s * NS_PER_SECOND
    events: list[TraceEvent] = []
    snapshots = [device_tables(net)]

    def observe(event: TraceEvent) -> None:
        # Devices change a table before they emit its event, so this is the state after `event`.
        events.append(event)
        snapshots.append(device_tables(net))

    net.sim.bus.subscribe(observe)
    attach_actions(net)
    net.sim.run(until_ns=net.scenario.duration)
    return events, snapshots


@settings(max_examples=40, deadline=None)
@given(lan_scenarios(), st.integers(min_value=1, max_value=300))
def test_tables_at_k_match_the_devices_after_k_events(data: dict[str, Any], mac_aging_s: int) -> None:
    events, snapshots = record(data, mac_aging_s)
    replay = Replay(events)
    assert len(replay) == len(events)
    for k, expected in enumerate(snapshots):
        assert replay.tables_at(k) == expected, k


def test_the_scenarios_reach_every_table_change() -> None:
    """Guards the property against only ever seeing first lookups (``new`` and ``learned``)."""
    data = across_router()
    data["duration"] = "200s"
    data["actions"] = [
        {"id": f"p{at}", "type": "ping", "from": "h1", "to": "10.0.2.10", "at": f"{at}s"}
        for at in (0, 10, 100)
    ]
    events, snapshots = record(data, mac_aging_s=5)
    changes = {
        (e.kind, e.data["change"]) for e in events if e.kind in (TraceKind.ARP_UPDATE, TraceKind.MAC_UPDATE)
    }
    arp, mac = TraceKind.ARP_UPDATE, TraceKind.MAC_UPDATE
    assert changes == {(arp, "new"), (arp, "updated"), (arp, "expired"), (mac, "learned"), (mac, "aged")}
    assert [Replay(events).tables_at(k) for k in range(len(snapshots))] == snapshots

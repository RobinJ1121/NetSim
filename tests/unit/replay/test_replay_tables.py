from ipaddress import IPv4Address

import pytest

from netsim.core import TraceEvent, TraceKind, TraceValue
from netsim.packets import MacAddress
from netsim.replay import ArpEntry, MacEntry, Replay, Tables

A = "02:00:00:00:00:0a"
B = "02:00:00:00:00:0b"


def arp(node: str, change: str, ip: str, mac: str, **extra: TraceValue) -> TraceEvent:
    data: dict[str, TraceValue] = {"change": change, "iface": "eth0", "ip": ip, "mac": mac, **extra}
    return TraceEvent(0, TraceKind.ARP_UPDATE, node, data=data)


def mac_update(change: str, mac: str, port: str, **extra: TraceValue) -> TraceEvent:
    return TraceEvent(
        0, TraceKind.MAC_UPDATE, "sw1", data={"change": change, "mac": mac, "port": port, **extra}
    )


def arp_entry(ip: str, mac: str, expires_ns: int) -> ArpEntry:
    return ArpEntry("eth0", IPv4Address(ip), MacAddress.parse(mac), expires_ns)


def test_index_zero_is_empty_and_other_events_are_ignored() -> None:
    replay = Replay([TraceEvent(0, TraceKind.FRAME_TX, "h1"), arp("h1", "new", "10.0.0.2", A, expires_ns=5)])
    assert len(replay) == 2
    assert replay.tables_at(0) == Tables({}, {})
    assert replay.tables_at(1) == Tables({}, {})
    assert replay.tables_at(2) == Tables({"h1": (arp_entry("10.0.0.2", A, 5),)}, {})


def test_arp_update_with_a_new_mac_replaces_the_entry_and_expired_removes_it() -> None:
    replay = Replay(
        [
            arp("h1", "new", "10.0.0.2", A, expires_ns=5),
            arp("h1", "new", "10.0.0.1", B, expires_ns=6),
            arp("h1", "updated", "10.0.0.2", B, expires_ns=9, old_mac=A),
            arp("h1", "expired", "10.0.0.2", B),
        ]
    )
    # Entries are sorted by (iface, IP), not by arrival.
    assert replay.tables_at(2).arp["h1"] == (arp_entry("10.0.0.1", B, 6), arp_entry("10.0.0.2", A, 5))
    assert replay.tables_at(3).arp["h1"] == (arp_entry("10.0.0.1", B, 6), arp_entry("10.0.0.2", B, 9))
    assert replay.tables_at(4).arp["h1"] == (arp_entry("10.0.0.1", B, 6),)


def test_mac_moved_and_aged() -> None:
    replay = Replay(
        [
            mac_update("learned", A, "p1"),
            mac_update("moved", A, "p3", old_port="p1"),
            mac_update("aged", A, "p3"),
        ]
    )
    entry = MacEntry(MacAddress.parse(A), "p1")
    assert replay.tables_at(1).mac == {"sw1": (entry,)}
    assert replay.tables_at(2).mac == {"sw1": (MacEntry(entry.mac, "p3"),)}
    assert replay.tables_at(3) == Tables({}, {})  # a node whose table became empty is left out


@pytest.mark.parametrize("k", [-1, 2])
def test_index_out_of_range(k: int) -> None:
    with pytest.raises(IndexError):
        Replay([mac_update("learned", A, "p1")]).tables_at(k)


@pytest.mark.parametrize(
    "event", [arp("h1", "flushed", "10.0.0.2", A), mac_update("flushed", A, "p1")], ids=["arp", "mac"]
)
def test_unknown_change_is_an_error(event: TraceEvent) -> None:
    with pytest.raises(ValueError, match="flushed"):
        Replay([event]).tables_at(1)

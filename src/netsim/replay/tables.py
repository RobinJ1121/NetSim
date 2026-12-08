"""A recorded trace at any event index: ARP caches and MAC tables from ``arp_update``/``mac_update``,
packet paths from the ``cause`` chain (#61)."""

from bisect import bisect_left
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address

from netsim.core import TraceEvent, TraceKind
from netsim.packets import MacAddress
from netsim.replay.paths import Hop, find_action, hops_below

_TABLE_KINDS = (TraceKind.ARP_UPDATE, TraceKind.MAC_UPDATE)


@dataclass(slots=True, frozen=True, order=True)
class ArpEntry:
    """A stored ARP cache entry, as in ``Arp.entries``: expired ones stay until the device drops them."""

    iface: str
    ip: IPv4Address
    mac: MacAddress
    expires_ns: int


@dataclass(slots=True, frozen=True, order=True)
class MacEntry:
    """A stored MAC table entry. Same-port refreshes are not traced, so there is no "last seen"."""

    mac: MacAddress
    port: str


@dataclass(slots=True, frozen=True)
class Tables:
    """Dynamic tables per node, sorted. Nodes without entries are left out."""

    arp: Mapping[str, tuple[ArpEntry, ...]]
    mac: Mapping[str, tuple[MacEntry, ...]]


class Replay:
    """A recorded trace that can be inspected at every event index.

    Index ``k`` means "after the first ``k`` events": ``0 <= k <= len(replay)``, ``k = 0`` is the
    start of the run. Only table events are indexed, so :meth:`tables_at` costs time in the number
    of table changes before ``k``, not in the length of the trace. Paths are computed per action
    on first use.
    """

    __slots__ = ("_events", "_paths", "_table_positions")

    def __init__(self, events: Sequence[TraceEvent]) -> None:
        self._events = list(events)
        self._table_positions = [i for i, e in enumerate(self._events) if e.kind in _TABLE_KINDS]
        self._paths: dict[str, list[Hop]] = {}

    def __len__(self) -> int:
        return len(self._events)

    @property
    def events(self) -> Sequence[TraceEvent]:
        return self._events

    def path(self, action_id: str) -> list[Hop]:
        """Every hop of the user action ``action_id``, ordered by start; ``KeyError`` if unknown.

        A flood is one hop per port (each send attempt has its own ``trace_id``). Computed in
        one pass from the ``action`` event on and cached.
        """
        hops = self._paths.get(action_id)
        if hops is None:
            hops = self._paths[action_id] = hops_below(self._events, find_action(self._events, action_id))
        return list(hops)

    def hops_at(self, action_id: str, k: int) -> list[Hop]:
        """The hops of :meth:`path` started within the first ``k`` events; see :meth:`Hop.state_at`."""
        self._check(k)
        return [hop for hop in self.path(action_id) if hop.start_index < k]

    def _check(self, k: int) -> None:
        if not 0 <= k <= len(self._events):
            raise IndexError(f"event index {k} outside 0..{len(self._events)}")

    def tables_at(self, k: int) -> Tables:
        """ARP caches and MAC tables after the first ``k`` events.

        Raises ``IndexError`` for ``k`` outside ``0..len(self)`` and ``ValueError`` for a table
        event with an unknown ``change``.
        """
        self._check(k)
        arp: dict[str, dict[tuple[str, IPv4Address], ArpEntry]] = {}
        mac: dict[str, dict[MacAddress, MacEntry]] = {}
        for pos in self._table_positions[: bisect_left(self._table_positions, k)]:
            event = self._events[pos]
            if event.kind == TraceKind.ARP_UPDATE:
                _apply_arp(arp.setdefault(event.node, {}), event)
            else:
                _apply_mac(mac.setdefault(event.node, {}), event)
        return Tables(
            arp={node: tuple(sorted(t.values())) for node, t in sorted(arp.items()) if t},
            mac={node: tuple(sorted(t.values())) for node, t in sorted(mac.items()) if t},
        )


def _apply_arp(table: dict[tuple[str, IPv4Address], ArpEntry], event: TraceEvent) -> None:
    data = event.data
    key = (str(data["iface"]), IPv4Address(str(data["ip"])))
    change = data["change"]
    if change == "expired":
        del table[key]
    elif change in ("new", "updated"):
        expires = data["expires_ns"]
        assert isinstance(expires, int)
        table[key] = ArpEntry(key[0], key[1], MacAddress.parse(str(data["mac"])), expires)
    else:
        raise ValueError(f"{event.node}: unknown arp_update change {change!r}")


def _apply_mac(table: dict[MacAddress, MacEntry], event: TraceEvent) -> None:
    data = event.data
    mac = MacAddress.parse(str(data["mac"]))
    change = data["change"]
    if change == "aged":
        del table[mac]
    elif change in ("learned", "moved"):
        table[mac] = MacEntry(mac, str(data["port"]))
    else:
        raise ValueError(f"{event.node}: unknown mac_update change {change!r}")

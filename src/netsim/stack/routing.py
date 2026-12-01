"""Static IPv4 routing table with longest prefix match (LPM)."""

from collections.abc import Iterator
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network

_ALL_ONES = 0xFFFFFFFF


@dataclass(slots=True, frozen=True)
class Route:
    """A route to ``prefix`` via ``iface``. ``next_hop=None`` means directly connected."""

    prefix: IPv4Network
    iface: str
    next_hop: IPv4Address | None = None


class RoutingTable:
    """Routes indexed by prefix length; :meth:`lookup` tries the longest length first."""

    def __init__(self) -> None:
        self._by_len: dict[int, dict[int, Route]] = {}
        self._lengths: list[int] = []  # descending

    def add(self, route: Route) -> None:
        """Add a route. Raises ``ValueError`` if a route for the same prefix already exists."""
        table = self._by_len.setdefault(route.prefix.prefixlen, {})
        key = int(route.prefix.network_address)
        if key in table:
            raise ValueError(f"duplicate route for {route.prefix}")
        table[key] = route
        self._lengths = sorted(self._by_len, reverse=True)

    def lookup(self, dst: IPv4Address) -> Route | None:
        """The route with the longest prefix containing ``dst``, or None."""
        addr = int(dst)
        for length in self._lengths:
            mask = (_ALL_ONES << (32 - length)) & _ALL_ONES
            route = self._by_len[length].get(addr & mask)
            if route is not None:
                return route
        return None

    def __iter__(self) -> Iterator[Route]:
        """Routes from the longest to the shortest prefix, then by address."""
        for length in self._lengths:
            for _, route in sorted(self._by_len[length].items()):
                yield route

    def __len__(self) -> int:
        return sum(len(table) for table in self._by_len.values())

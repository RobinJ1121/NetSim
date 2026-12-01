"""Link-layer addresses. IPv4 addresses use :class:`ipaddress.IPv4Address`."""

import string
from dataclasses import dataclass

_HEX = frozenset(string.hexdigits)


@dataclass(slots=True, frozen=True, order=True)
class MacAddress:
    """48-bit MAC address stored as 6 raw bytes."""

    packed: bytes

    def __post_init__(self) -> None:
        if type(self.packed) is not bytes or len(self.packed) != 6:
            raise ValueError(f"MAC address needs exactly 6 bytes, got {self.packed!r}")

    @classmethod
    def parse(cls, text: str) -> "MacAddress":
        """Parse ``aa:bb:cc:dd:ee:ff`` (``-`` as separator is accepted too)."""
        parts = text.replace("-", ":").split(":")
        if len(parts) != 6 or not all(len(p) == 2 and all(c in _HEX for c in p) for p in parts):
            raise ValueError(f"invalid MAC address {text!r}")
        return cls(bytes(int(p, 16) for p in parts))

    @property
    def is_multicast(self) -> bool:
        """True for group addresses (lowest bit of the first byte), including broadcast."""
        return bool(self.packed[0] & 1)

    @property
    def is_broadcast(self) -> bool:
        return self.packed == b"\xff" * 6

    def __str__(self) -> str:
        return self.packed.hex(":")

    def __repr__(self) -> str:
        return f"MacAddress('{self}')"


BROADCAST = MacAddress(b"\xff" * 6)

"""The single error type for invalid packet bytes."""


class ParseError(Exception):
    """Raised by every ``unpack`` for invalid input, and nothing else is.

    Deliberately not a ``ValueError``: a broad ``except ValueError`` must not swallow it, and
    ``ValueError`` stays reserved for programming errors when building packets.
    """

    def __init__(self, layer: str, offset: int, reason: str) -> None:
        super().__init__(f"{layer} at byte {offset}: {reason}")
        self.layer = layer
        self.offset = offset
        self.reason = reason

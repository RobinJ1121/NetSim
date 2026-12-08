"""Ethernet hub: a layer-1 repeater. No MAC learning, no CPU queue, no collision model."""

from netsim.devices.node import Node
from netsim.net import FrameContext


class Hub(Node):
    """Repeats every received frame, byte for byte, on all other ports that have a link.

    The hub never parses frames: malformed bytes are repeated as well, so it emits neither
    ``parse_error`` nor ``drop``. Its only trace events are the ports' ``frame_rx``/``frame_tx``.
    """

    def __init__(self, ctx: FrameContext, name: str, *, ports: int = 4) -> None:
        super().__init__(ctx, name)
        if ports < 1:
            raise ValueError(f"invalid port count {ports}")
        for i in range(1, ports + 1):
            self.add_interface(f"p{i}")

    def process(self, iface: str, frame: bytes) -> None:
        for name, port in self.interfaces.items():
            if name != iface and port.link is not None:
                port.send(frame)

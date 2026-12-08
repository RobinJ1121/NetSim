"""User actions from the scenario (ADR 0003), e.g. a single ping at a fixed sim time."""

from functools import partial

from netsim.core import TraceKind
from netsim.topology import Network, PingAction

ACTION_LABEL_PREFIX = "action:"


def action_label(action_id: str) -> str:
    """Ground-truth label of everything an action causes; counted as ``infra`` by the metrics."""
    return ACTION_LABEL_PREFIX + action_id


def attach_actions(network: Network) -> None:
    """Schedule every action of the scenario at its ``at`` time."""
    for index, action in enumerate(network.scenario.actions):
        network.sim.at(action.at, partial(_ping, network, action, index + 1))


def _ping(network: Network, action: PingAction, ident: int) -> None:
    """Emit the ``action`` event, then send the echo request with that event as its cause.

    The ARP request, the packet waiting for it, retries and everything downstream all link back
    to the ``action`` event, so the path is the cause tree below it.
    """
    ctx = network.ctx
    with ctx.acting_as(action_label(action.id)):
        root = ctx.new_meta()
    ctx.emit(TraceKind.ACTION, action.from_, root, id=action.id, type=action.type, dst=str(action.to))
    with ctx.delivering(root):
        network.host(action.from_).ping(action.to, ident=ident, seq=1, data=bytes(action.payload_size))

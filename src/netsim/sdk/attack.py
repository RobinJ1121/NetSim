"""Attack plugin base class (ARCHITECTURE §7.1)."""

from abc import ABC, abstractmethod
from enum import StrEnum
from typing import TYPE_CHECKING, ClassVar, Literal, get_args, get_origin

from pydantic import BaseModel, ConfigDict

from netsim.packets import ParsedPacket

if TYPE_CHECKING:  # the context imports this module
    from netsim.sdk.context import AttackContext


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AttackMeta(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    category: Literal["dos", "evasion", "fuzzing", "recon", "other"]
    description: str
    version: str = "0.1.0"


class NoParams(BaseModel):
    """Params model of attacks that take no parameters."""

    model_config = ConfigDict(extra="forbid")


class Attack[P: BaseModel](ABC):
    """Base class of attack plugins. Subclass ``Attack[MyParams]`` and implement :meth:`setup`.

    ``params_model`` is derived from the type argument: ``class Flood(Attack[FloodParams])``
    gets ``Flood.params_model is FloodParams``. Do not set it yourself.
    """

    meta: ClassVar[AttackMeta]
    params_model: ClassVar[type[BaseModel]] = NoParams

    def __init_subclass__(cls, **kwargs: object) -> None:
        super().__init_subclass__(**kwargs)
        model = _params_model_from_bases(cls)
        if model is not None:
            cls.params_model = model

    def __init__(self, params: P) -> None:
        self.params = params

    @abstractmethod
    def setup(self, ctx: "AttackContext") -> None:
        """Called once when the attack starts. Register timers here."""

    def on_packet(self, ctx: "AttackContext", node: str, pkt: ParsedPacket) -> None:  # noqa: B027 - optional hook
        """A copy of every parsable frame a controlled node receives (replies, recon)."""

    def teardown(self, ctx: "AttackContext") -> None:  # noqa: B027 - optional hook
        """Called when the attack ends. Report final findings here."""


def _params_model_from_bases(cls: type) -> type[BaseModel] | None:
    # ``__orig_bases__`` keeps the subscripted bases (``Attack[FloodParams]``); read it from the
    # class itself, not from a parent, so subclasses of a concrete attack keep its model.
    for base in cls.__dict__.get("__orig_bases__", ()):
        origin = get_origin(base)
        if isinstance(origin, type) and issubclass(origin, Attack):
            for arg in get_args(base):
                if isinstance(arg, type) and issubclass(arg, BaseModel):
                    return arg
    return None

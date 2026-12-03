from ipaddress import IPv4Address

from pydantic import BaseModel

from netsim.sdk import Attack, AttackContext, AttackMeta, NoParams


class FloodParams(BaseModel):
    target: IPv4Address
    rate_pps: int = 100


class Flood(Attack[FloodParams]):
    meta = AttackMeta(name="flood", category="dos", description="test")

    def setup(self, ctx: AttackContext) -> None:
        pass


class FasterFlood(Flood):  # subclass of a concrete attack keeps its params model
    pass


class Base[P: BaseModel](Attack[P]):  # generic intermediate class
    pass


class Concrete(Base[FloodParams]):
    def setup(self, ctx: AttackContext) -> None:
        pass


class Bare(Attack):  # type: ignore[type-arg]
    def setup(self, ctx: AttackContext) -> None:
        pass


def test_params_model_is_derived_from_the_type_argument() -> None:
    assert Flood.params_model is FloodParams
    assert FasterFlood.params_model is FloodParams
    assert Concrete.params_model is FloodParams
    assert Base.params_model is NoParams  # P is still a type variable here
    assert Bare.params_model is NoParams


def test_params_are_validated_by_the_model() -> None:
    params = Flood.params_model.model_validate({"target": "10.0.2.10"})
    flood = Flood(params)  # type: ignore[arg-type]
    assert flood.params == FloodParams(target=IPv4Address("10.0.2.10"), rate_pps=100)
    assert Flood.meta.version == "0.1.0"

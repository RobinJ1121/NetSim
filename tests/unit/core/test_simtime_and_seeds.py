import hashlib
import math

import pytest

from netsim.core import derive_rng, derive_seed, ns_to_seconds, seconds_to_ns


@pytest.mark.parametrize(
    ("seconds", "ns"),
    [(0, 0), (1, 1_000_000_000), (0.5, 500_000_000), (1e-9, 1), (1.4e-9, 1), (20.0, 20_000_000_000)],
)
def test_seconds_to_ns(seconds: float, ns: int) -> None:
    assert seconds_to_ns(seconds) == ns


@pytest.mark.parametrize("bad", [-1.0, math.nan, math.inf])
def test_seconds_to_ns_rejects_invalid(bad: float) -> None:
    with pytest.raises(ValueError, match="non-negative"):
        seconds_to_ns(bad)


def test_ns_to_seconds() -> None:
    assert ns_to_seconds(1_500_000_000) == 1.5


def test_derive_seed_golden_value() -> None:
    # Pinned: a change here breaks reproducibility of every recorded run.
    assert derive_seed(42, "attack", "flood1") == 16508183934805325896
    digest = hashlib.sha256(b"42:attack:flood1").digest()
    assert derive_seed(42, "attack", "flood1") == int.from_bytes(digest[:8], "big")


def test_derive_seed_separates_scopes_and_names() -> None:
    seeds = {
        derive_seed(42, "attack", "flood1"),
        derive_seed(42, "attack", "flood2"),
        derive_seed(42, "flow", "flood1"),
        derive_seed(43, "attack", "flood1"),
    }
    assert len(seeds) == 4


def test_derive_rng_is_reproducible() -> None:
    a = derive_rng(7, "device", "h1")
    b = derive_rng(7, "device", "h1")
    assert [a.random() for _ in range(5)] == [b.random() for _ in range(5)]

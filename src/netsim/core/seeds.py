"""Deterministic seed derivation (independent of PYTHONHASHSEED and the Python version)."""

import hashlib
import random


def derive_seed(seed: int, scope: str, name: str) -> int:
    """Derive a 64-bit sub-seed for one component, e.g. ``derive_seed(42, "attack", "flood1")``.

    Uses SHA-256 instead of ``hash()`` so the result is identical across processes and versions.
    """
    digest = hashlib.sha256(f"{seed}:{scope}:{name}".encode()).digest()
    return int.from_bytes(digest[:8], "big")


def derive_rng(seed: int, scope: str, name: str) -> random.Random:
    """Return an isolated RNG seeded with :func:`derive_seed`."""
    return random.Random(derive_seed(seed, scope, name))

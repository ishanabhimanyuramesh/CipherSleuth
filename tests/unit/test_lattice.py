"""Unit tests for the bundled LLL and the PKCS#1 helpers."""
from __future__ import annotations

import random

import pytest

from ciphersleuth import lattice, pkcs1


def _norm2(v):
    return sum(x * x for x in v)


def test_lll_shortens_a_known_basis():
    # Classic LLL textbook example; reduction must not change the determinant
    # and must produce short, near-orthogonal vectors.
    basis = [[1, 1, 1], [-1, 0, 2], [3, 5, 6]]
    red = lattice.lll_reduce([row[:] for row in basis], 0.75)
    assert len(red) == 3
    # shortest reduced vector is no longer than the shortest input vector
    assert min(_norm2(v) for v in red) <= min(_norm2(v) for v in basis)
    # first vector should be very short for this instance
    assert _norm2(red[0]) <= 3


def test_lll_rejects_oversized_lattice(monkeypatch):
    monkeypatch.setattr(lattice, "MAX_LLL_DIM", 2)
    with pytest.raises(ValueError):
        lattice.lll_reduce([[1, 0, 0], [0, 1, 0], [0, 0, 1]])


def test_solve_hidden_number_small():
    rng = random.Random(3)
    n = rng.randrange(1 << 63, 1 << 64) | 1
    lo, hi = 2 * (1 << 48), 3 * (1 << 48)
    x = rng.randrange(lo, hi)
    mult = []
    while len(mult) < 12:
        a = rng.randrange(2, n)
        if lo <= (a * x) % n < hi:
            mult.append(a)
    assert lattice.solve_hidden_number(n, mult, lo, hi) == x


def test_unpad_v15():
    assert pkcs1.unpad_v15(b"\x00\x02" + b"\xAA" * 8 + b"\x00" + b"hi") == b"hi"
    assert pkcs1.unpad_v15(b"\x00\x01" + b"\xAA" * 8 + b"\x00hi") is None   # wrong type byte
    assert pkcs1.unpad_v15(b"\x00\x02" + b"\xAA" * 3 + b"\x00hi") is None   # PS too short
    assert pkcs1.unpad_v15(b"\x00\x02" + b"\xAA" * 8 + b"nozero") is None   # no separator


def test_conforming_interval_and_required():
    B, lo, hi = pkcs1.conforming_interval(32)
    assert lo == 2 * B and hi == 3 * B and B == 1 << (8 * 30)
    assert pkcs1.required_multipliers(1 << 1023) >= 64   # 1024-bit needs many samples

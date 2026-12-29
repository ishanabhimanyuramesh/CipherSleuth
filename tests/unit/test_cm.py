"""Tests for complex-multiplication factorisation."""
from __future__ import annotations

import pytest

from ciphersleuth import cm
from ciphersleuth.modules.script_inspect import detect_complex_prime


def test_class_numbers():
    assert cm.class_number(163) == 1
    assert cm.class_number(427) == 2


def test_known_class_polynomials():
    assert cm.hilbert_class_polynomial(163) == [262537412640768000, 1]
    assert cm.hilbert_class_polynomial(427) == [
        155041756222618916546936832000000, 15611455512523783919812608000, 1]


def test_detect_complex_prime():
    src = ("D = 427\n"
           "tmp = D * s ** 2 + 1\n"
           "p = tmp // 4\n")
    assert detect_complex_prime(src) == 427
    assert detect_complex_prime("x = a * b ** 2 + 1\n") is None   # no /4
    assert detect_complex_prime("p = 235 * s**2 + 1\nq = p // 4\n") == 235


def test_factor_small_complex_prime():
    # 4p - 1 = 427 s^2, small but realistic.
    import random
    from samples.build_complex import complex_prime, is_prime
    rng = random.Random(7)
    p = complex_prime(120, rng)
    while True:
        q = rng.randrange(2 ** 240, 2 ** 241)
        if is_prime(q, rng):
            break
    n = p * q
    got = cm.factor(n, 427, tries=100, seed=1, time_budget=30)
    assert got in (p, q)


def test_factor_returns_none_for_wrong_discriminant():
    # An ordinary RSA modulus has no CM by -427; the method should give up.
    import random
    from samples.build_complex import is_prime
    rng = random.Random(9)
    ps = []
    while len(ps) < 2:
        cand = rng.randrange(2 ** 120, 2 ** 121)
        if is_prime(cand, rng):
            ps.append(cand)
    n = ps[0] * ps[1]
    assert cm.factor(n, 427, tries=20, seed=1, time_budget=10) is None

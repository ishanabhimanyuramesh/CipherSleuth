"""Discrete-log machinery behind the interactive forgery playbook."""
from __future__ import annotations

import random
from math import gcd, prod

from ciphersleuth import dlog, numtheory as nt


def test_smooth_prime_and_pohlig_hellman():
    rng = random.Random(1)
    made = dlog.gen_smooth_prime(96, 1 << 16, rng)
    assert made is not None
    p, factors = made
    assert nt.is_probable_prime(p)
    assert prod(q ** e for q, e in factors.items()) == p - 1
    g = next(c for c in range(2, 500) if dlog.is_primitive_root(c, p, factors))
    for _ in range(25):
        x = rng.randrange(1, p - 1)
        rx = dlog.pohlig_hellman(g, pow(g, x, p), p, factors)
        assert rx is not None and pow(g, rx, p) == pow(g, x, p)


def test_bsgs_small():
    # 2 is a primitive root mod 101 (order 100).
    for x in range(100):
        assert dlog.bsgs(2, pow(2, x, 101), 101, 100) == x


def test_crt_pair_consistent_and_inconsistent():
    x, m = dlog.crt_pair(1, 6, 3, 10)                   # agree mod gcd(6,10)=2
    assert x % 6 == 1 and x % 10 == 3 and m == 30
    assert dlog.crt_pair(0, 6, 1, 10) is None           # parity clash on gcd 2


def test_build_forgery_modulus():
    rng = random.Random(7)
    g = rng.randrange(3, 1 << 40)
    built = dlog.build_forgery_modulus(g, 512, rng)
    assert built is not None
    n, ((p, pf), (q, qf)) = built
    assert n == p * q and n.bit_length() > 512
    assert not nt.is_probable_prime(n)                  # composite: a prime-rejecting server accepts it
    assert gcd(dlog.odd_part(pf), dlog.odd_part(qf)) == 1
    assert dlog.is_primitive_root(g, p, pf) and dlog.is_primitive_root(g, q, qf)

"""Unit tests for the bounded number-theory helpers."""
from __future__ import annotations

from ciphersleuth import numtheory as nt


def test_inverse_and_egcd():
    assert nt.inverse(3, 11) == 4
    assert nt.inverse(2, 4) is None
    g, x, y = nt.egcd(240, 46)
    assert g == 2 and 240 * x + 46 * y == 2


def test_iroot_exact_and_floor():
    assert nt.iroot(27, 3) == (3, True)
    assert nt.iroot(28, 3) == (3, False)
    assert nt.iroot(1 << 300, 1) == (1 << 300, True)
    big = 123456789 ** 5
    assert nt.iroot(big, 5) == (123456789, True)


def test_fermat_factors_close_primes():
    p, q = 1000003, 1000033
    assert nt.fermat_factor(p * q) in ((p, q), (q, p))


def test_fermat_gives_up_on_distant_primes():
    assert nt.fermat_factor(1000003 * 7919, max_iter=50) is None


def test_wiener_recovers_small_d():
    # A key with d far below n**0.25, which is Wiener's precondition.
    import random

    from samples.build_rsa import gen_prime, next_prime
    rng = random.Random(0)
    p, q = gen_prime(256, rng), gen_prime(256, rng)
    n, phi = p * q, (p - 1) * (q - 1)
    d = next_prime(rng.getrandbits(40), rng)
    e = nt.inverse(d, phi)
    assert e is not None
    assert nt.wiener(e, n) == d


def test_wiener_rejects_large_d():
    # Normal key: d is large, Wiener must not return a false positive.
    p, q = 1000003, 999983
    n, phi = p * q, (p - 1) * (q - 1)
    e = 65537
    assert nt.inverse(e, phi) is not None
    assert nt.wiener(e, n) is None


def test_factorize_smooth_modulus():
    # A product of several medium primes: trial division + Pollard rho finish fast.
    n = 1000003 * 1000033 * 1000037
    factors = nt.factorize(n, time_budget=5.0)
    assert factors == {1000003: 1, 1000033: 1, 1000037: 1}
    assert nt.totient_from_factors(factors) == 1000002 * 1000032 * 1000036


def test_factorize_perfect_power():
    p = 1000003
    factors = nt.factorize(p ** 3, time_budget=5.0)
    assert factors == {p: 3}


def test_factorize_returns_prime_as_itself():
    p = 2 ** 127 - 1  # a Mersenne prime
    assert nt.factorize(p, time_budget=5.0) == {p: 1}


def test_factorize_gives_up_on_hard_semiprime():
    # Two large, well-separated 256-bit primes: bounded methods must not finish,
    # so a strong RSA modulus is left for a more specific attack.
    import random

    from samples.build_rsa import gen_prime
    rng = random.Random(1)
    p, q = gen_prime(256, rng), gen_prime(256, rng)
    assert nt.factorize(p * q, time_budget=2.0) is None


def test_crt_roundtrip():
    val, mod = nt.crt([2, 3, 2], [3, 5, 7])
    assert val % 3 == 2 and val % 5 == 3 and val % 7 == 2 and mod == 105


def test_int_to_bytes_roundtrip():
    assert int.from_bytes(nt.int_to_bytes(0x414243), "big") == 0x414243
    assert nt.int_to_bytes(0) == b"\x00"

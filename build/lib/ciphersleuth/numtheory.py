"""Bounded number-theory helpers for the RSA checks.

Every routine has a fixed iteration bound and uses only Python integers, so
results are exact and a run can never hang. Nothing here searches an
open-ended key space.
"""
from __future__ import annotations

import random
import time
from collections import Counter
from math import gcd, isqrt
from typing import Dict, List, Optional, Tuple

_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def egcd(a: int, b: int) -> Tuple[int, int, int]:
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


def inverse(a: int, m: int) -> Optional[int]:
    g, x, _ = egcd(a % m, m)
    return x % m if g == 1 else None


def iroot(x: int, n: int) -> Tuple[int, bool]:
    """Floor of the n-th root of x, and whether it is exact. x >= 0, n >= 1."""
    if x < 0:
        raise ValueError("negative radicand")
    if x in (0, 1) or n == 1:
        return x, True
    hi = 1
    while hi ** n <= x:
        hi <<= 1
    lo = hi >> 1
    while lo < hi:
        mid = (lo + hi) // 2
        if mid ** n <= x:
            lo = mid + 1
        else:
            hi = mid
    r = lo - 1
    return r, r ** n == x


def fermat_factor(n: int, max_iter: int = 1 << 20) -> Optional[Tuple[int, int]]:
    """Factor n when its primes are close (|p - q| small). Bounded by max_iter."""
    if n <= 1 or n % 2 == 0:
        return None
    a = isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_iter):
        b2 = a * a - n
        if b2 >= 0:
            b = isqrt(b2)
            if b * b == b2:
                p, q = a - b, a + b
                if 1 < p < n and p * q == n:
                    return p, q
        a += 1
    return None


def _convergents(a: int, b: int):
    """Convergents of the continued fraction of a/b."""
    cf: List[int] = []
    while b:
        cf.append(a // b)
        a, b = b, a % b
    h0, h1 = 1, cf[0] if cf else 0
    k0, k1 = 0, 1
    yield h1, k1
    for q in cf[1:]:
        h0, h1 = h1, q * h1 + h0
        k0, k1 = k1, q * k1 + k0
        yield h1, k1


def wiener(e: int, n: int, max_conv: int = 4096) -> Optional[int]:
    """Recover a small private exponent d via continued fractions of e/n."""
    for i, (k, d) in enumerate(_convergents(e, n)):
        if i >= max_conv:
            break
        if k == 0 or (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        b = n - phi + 1               # p + q
        disc = b * b - 4 * n
        if disc < 0:
            continue
        s = isqrt(disc)
        if s * s == disc and (b + s) % 2 == 0:
            return d
    return None


def crt(residues: List[int], moduli: List[int]) -> Optional[Tuple[int, int]]:
    """Chinese remainder theorem for pairwise-coprime moduli."""
    total = 0
    prod = 1
    for m in moduli:
        prod *= m
    for r, m in zip(residues, moduli):
        p = prod // m
        inv = inverse(p, m)
        if inv is None:
            return None
        total += r * inv * p
    return total % prod, prod


def int_to_bytes(m: int) -> bytes:
    if m < 0:
        raise ValueError("negative")
    return m.to_bytes((m.bit_length() + 7) // 8 or 1, "big")


# --------------------------------------------------------------- factoring ---

def is_probable_prime(n: int) -> bool:
    """Miller-Rabin: deterministic small bases plus random rounds for big n."""
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    bases = list(_SMALL_PRIMES) + [random.randrange(2, n - 1) for _ in range(8)]
    for a in bases:
        a %= n
        if a < 2:
            continue
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


_sieve_cache: List[int] = []
_sieve_bound = 0


def primes_up_to(bound: int) -> List[int]:
    global _sieve_cache, _sieve_bound
    if bound <= _sieve_bound:
        return [p for p in _sieve_cache if p <= bound]
    sieve = bytearray([1]) * (bound + 1)
    sieve[0:2] = b"\x00\x00"
    for i in range(2, isqrt(bound) + 1):
        if sieve[i]:
            sieve[i * i::i] = bytearray(len(sieve[i * i::i]))
    _sieve_cache = [i for i in range(bound + 1) if sieve[i]]
    _sieve_bound = bound
    return list(_sieve_cache)


def perfect_power(n: int) -> Optional[Tuple[int, int]]:
    """If n == base**exp for exp>=2, return (base, exp) with exp maximal-ish."""
    for exp in range(n.bit_length(), 1, -1):
        base, exact = iroot(n, exp)
        if exact and base > 1:
            return base, exp
    return None


def trial_division(n: int, bound: int = 1 << 20) -> Tuple[Dict[int, int], int]:
    """Strip prime factors up to bound. Returns (small_factors, remaining)."""
    factors: Dict[int, int] = {}
    for p in primes_up_to(bound):
        if p * p > n:
            break
        while n % p == 0:
            factors[p] = factors.get(p, 0) + 1
            n //= p
    return factors, n


def pollard_brent(n: int, deadline: float, seed: int = 1) -> Optional[int]:
    """Brent's variant of Pollard's rho. Returns a nontrivial factor or None."""
    if n % 2 == 0:
        return 2
    rng = random.Random(seed)
    y, c, m = rng.randrange(1, n), rng.randrange(1, n), 256
    g = q = r = 1
    x = ys = y
    while g == 1:
        x = y
        for _ in range(r):
            y = (y * y + c) % n
        k = 0
        while k < r and g == 1:
            ys = y
            for _ in range(min(m, r - k)):
                y = (y * y + c) % n
                q = q * abs(x - y) % n
            g = gcd(q, n)
            k += m
            if time.monotonic() > deadline:
                return None
        r *= 2
    if g == n:
        while True:
            ys = (ys * ys + c) % n
            g = gcd(abs(x - ys), n)
            if g > 1 or time.monotonic() > deadline:
                break
    return g if 1 < g < n else None


def pollard_pm1(n: int, deadline: float, b1: int = 100_000) -> Optional[int]:
    """Pollard's p-1: finds p when p-1 is b1-smooth. Bounded by b1 and deadline."""
    a = 2
    for p in primes_up_to(b1):
        pe = p
        while pe <= b1:
            a = pow(a, p, n)
            pe *= p
        if a <= 1:
            break
        if p % 2048 == 1 or p < 64:
            g = gcd(a - 1, n)
            if 1 < g < n:
                return g
        if time.monotonic() > deadline:
            break
    g = gcd(a - 1, n)
    return g if 1 < g < n else None


def factorize(n: int, time_budget: float = 20.0, trial_bound: int = 1 << 20,
              pm1_b1: int = 100_000) -> Optional[Dict[int, int]]:
    """Fully factor n with bounded methods. Returns {prime: exp} or None if it
    could not finish within the budget (n left partly composite)."""
    deadline = time.monotonic() + time_budget
    factors: Dict[int, int] = {}
    small, remaining = trial_division(n, trial_bound)
    for p, e in small.items():
        factors[p] = factors.get(p, 0) + e
    stack = [remaining] if remaining > 1 else []
    while stack:
        m = stack.pop()
        if m == 1:
            continue
        if is_probable_prime(m):
            factors[m] = factors.get(m, 0) + 1
            continue
        if time.monotonic() > deadline:
            return None
        pw = perfect_power(m)
        if pw:
            base, exp = pw
            stack.extend([base] * exp)
            continue
        d = pollard_brent(m, deadline) or pollard_pm1(m, deadline, pm1_b1)
        if not d or d in (1, m):
            return None
        stack.append(d)
        stack.append(m // d)
    return factors or None


def totient_from_factors(factors: Dict[int, int]) -> int:
    phi = 1
    for p, e in factors.items():
        phi *= (p - 1) * p ** (e - 1)
    return phi


__all__ = ["egcd", "inverse", "iroot", "fermat_factor", "wiener", "crt", "gcd", "int_to_bytes",
           "is_probable_prime", "primes_up_to", "perfect_power", "trial_division",
           "pollard_brent", "pollard_pm1", "factorize", "totient_from_factors"]

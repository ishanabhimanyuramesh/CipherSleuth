"""Discrete logarithms over smooth groups, plus the smooth-prime construction
the interactive playbooks need.

These support attacks where *we* choose the modulus (e.g. RSA signature forgery
with an attacker-supplied public key): we build a modulus whose multiplicative
group has smooth order, so a discrete log that is infeasible in general becomes
cheap by Baby-Step Giant-Step inside each small subgroup (Pohlig-Hellman).
"""
from __future__ import annotations

import random
from math import gcd, isqrt
from typing import Dict, List, Optional, Tuple

from . import numtheory as nt


def bsgs(g: int, h: int, p: int, order: int) -> Optional[int]:
    """Baby-Step Giant-Step: smallest x in [0, order) with g**x == h (mod p)."""
    if h % p == 1 % p:
        return 0
    m = isqrt(order) + 1
    table: Dict[int, int] = {}
    e = 1
    for j in range(m):
        table.setdefault(e, j)
        e = (e * g) % p
    # Giant step walks h * (g**-m)**i; need the inverse of g**m.
    gm_inv = nt.inverse(pow(g, m, p), p)
    if gm_inv is None:
        return None
    gamma = h % p
    for i in range(m + 1):
        if gamma in table:
            x = i * m + table[gamma]
            if x < order and pow(g, x, p) == h % p:
                return x
        gamma = (gamma * gm_inv) % p
    return None


def pohlig_hellman(g: int, h: int, p: int, order_factors: Dict[int, int]) -> Optional[int]:
    """Discrete log of h base g mod p, where the group <g> has order
    prod(q**e) given by order_factors (q -> e). Returns x mod order."""
    order = 1
    for q, e in order_factors.items():
        order *= q ** e
    residues: List[int] = []
    moduli: List[int] = []
    for q, e in order_factors.items():
        qe = q ** e
        # Solve x mod q**e by lifting digit by digit in base q.
        gamma = pow(g, order // q, p)          # element of order q
        x_k = 0
        for k in range(e):
            exp = order // (q ** (k + 1))
            hk = (nt.inverse(pow(g, x_k, p), p) * h) % p
            target = pow(hk, exp, p)
            d = bsgs(gamma, target, p, q)
            if d is None:
                return None
            x_k += d * (q ** k)
        residues.append(x_k % qe)
        moduli.append(qe)
    res = nt.crt(residues, moduli)
    return res[0] if res else None


def crt_pair(a1: int, m1: int, a2: int, m2: int) -> Optional[Tuple[int, int]]:
    """Generalized CRT for two (possibly non-coprime) congruences.
    Returns (x, lcm) with x ≡ a1 (mod m1), x ≡ a2 (mod m2), or None if
    the system is inconsistent."""
    g, s, _ = nt.egcd(m1, m2)
    if (a2 - a1) % g != 0:
        return None
    lcm = m1 // g * m2
    x = (a1 + (m1 * s * ((a2 - a1) // g))) % lcm
    return x, lcm


def is_primitive_root(g: int, p: int, pm1_factors: Dict[int, int]) -> bool:
    """True if g generates the full group mod the prime p (order p-1)."""
    if g % p == 0:
        return False
    for q in pm1_factors:
        if pow(g, (p - 1) // q, p) == 1:
            return False
    return True


def gen_smooth_prime(min_bits: int, smooth_bound: int, rng: random.Random,
                     tries: int = 20000) -> Optional[Tuple[int, Dict[int, int]]]:
    """A prime p of at least `min_bits` bits with p-1 = 2 * (product of primes <
    smooth_bound), returned with the factorization of p-1. Pohlig-Hellman over
    such a p is cheap."""
    small = nt.primes_up_to(smooth_bound)
    for _ in range(tries):
        factors: Dict[int, int] = {2: 1}
        value = 2
        while value.bit_length() < min_bits:
            q = rng.choice(small)
            factors[q] = factors.get(q, 0) + 1
            value *= q
        p = value + 1
        if nt.is_probable_prime(p):
            return p, factors
    return None


def odd_part(factors: Dict[int, int]) -> int:
    """Product of the odd prime powers of a factorization (drops the factor 2)."""
    out = 1
    for q, e in factors.items():
        if q != 2:
            out *= q ** e
    return out


def build_forgery_modulus(g: int, bits: int, rng: random.Random,
                          smooth_bound: int = 1 << 16):
    """Construct n = p*q (composite, > 2**bits) where g is a primitive root mod
    both p and q and gcd(p-1, q-1) = 2, so a discrete log mod n reduces to two
    cheap logs whose only CRT obstruction is a single parity bit.

    Returns (n, [(p, p_factors), (q, q_factors)]) or None."""
    half = bits // 2 + 2
    chosen: List[Tuple[int, Dict[int, int]]] = []
    odd_parts: List[int] = []
    for _ in range(400):
        made = gen_smooth_prime(half, smooth_bound, rng)
        if made is None:
            continue
        p, factors = made
        if not is_primitive_root(g, p, factors):
            continue
        op = odd_part(factors)
        if any(gcd(op, other) != 1 for other in odd_parts):
            continue  # keep odd parts coprime so the only shared factor is 2
        chosen.append((p, factors))
        odd_parts.append(op)
        if len(chosen) == 2:
            n = chosen[0][0] * chosen[1][0]
            if n.bit_length() > bits:
                return n, chosen
            chosen.pop()
            odd_parts.pop()
    return None

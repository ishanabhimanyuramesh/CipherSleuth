"""Recover a linear congruential generator (x -> a*x + c mod m) from its output.

A handful of consecutive outputs is enough to solve for the modulus, multiplier
and increment even when all three are unknown, after which every future value is
predictable. This is the maths behind the PRNG-recovery playbook.
"""
from __future__ import annotations

from math import gcd
from typing import List, Optional, Tuple

from . import numtheory as nt


def recover_lcg(outputs: List[int]) -> Optional[Tuple[int, int, int]]:
    """Recover (a, c, m) from >= 6 consecutive full LCG outputs. Returns None if
    the sequence does not look like an LCG."""
    if len(outputs) < 6:
        return None
    diffs = [b - a for a, b in zip(outputs, outputs[1:])]
    # t_i = diff_{i+1}*diff_{i-1} - diff_i^2 is a multiple of m; gcd pins m down.
    zeroes = [diffs[i + 2] * diffs[i] - diffs[i + 1] ** 2 for i in range(len(diffs) - 2)]
    m = 0
    for z in zeroes:
        m = gcd(m, abs(z))
    if m == 0:
        return None
    # Strip small spurious factors the gcd may have picked up, keeping a modulus
    # that still reproduces the observed sequence.
    for small in nt.primes_up_to(4096):
        while m % small == 0 and _consistent(outputs, m // small):
            m //= small
    a_inv = nt.inverse(diffs[0] % m, m)
    if a_inv is None:
        return None
    a = (diffs[1] * a_inv) % m
    c = (outputs[1] - a * outputs[0]) % m
    if not all((a * outputs[i] + c) % m == outputs[i + 1] % m for i in range(len(outputs) - 1)):
        return None
    return a, c, m


def _consistent(outputs: List[int], m: int) -> bool:
    if m <= max(outputs):
        return False
    diffs0 = outputs[1] - outputs[0]
    inv = nt.inverse(diffs0 % m, m)
    if inv is None:
        return False
    a = ((outputs[2] - outputs[1]) * inv) % m
    c = (outputs[1] - a * outputs[0]) % m
    return all((a * outputs[i] + c) % m == outputs[i + 1] % m for i in range(len(outputs) - 1))


def predict_next(a: int, c: int, m: int, last: int) -> int:
    return (a * last + c) % m

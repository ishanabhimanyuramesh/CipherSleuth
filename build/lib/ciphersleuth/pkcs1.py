"""PKCS#1 v1.5 padding-oracle recovery (static Bleichenbacher).

A PKCS#1 v1.5 encryption block is  00 02 || PS || 00 || M  with PS at least
eight non-zero bytes. As an integer that block lies in [2B, 3B) where
B = 2^(8*(k-2)) and k is the modulus byte length: the leading 00 02 fixes the
top two bytes. A padding oracle therefore tells you, for a chosen multiplier r,
whether r*m mod n lands in that short interval.

In this challenge family the oracle has already been run for us: we are handed
the ciphertext and a set R of multipliers that all conform. Each r gives the
constraint  r*m mod n in [2B, 3B), and the plaintext m itself conforms, so m is
the hidden number pinned down by those constraints. One lattice reduction
recovers it; stripping the padding yields the message.
"""
from __future__ import annotations

from typing import List, Optional, Sequence, Tuple

from . import lattice


def conforming_interval(klen: int) -> Tuple[int, int, int]:
    """Return (B, lo, hi) with the PKCS#1 v1.5 conforming range [lo, hi)."""
    B = 1 << (8 * (klen - 2))
    return B, 2 * B, 3 * B


def unpad_v15(em: bytes) -> Optional[bytes]:
    """Strip type-2 padding (00 02 PS 00 M); return M or None if malformed."""
    if len(em) < 11 or em[0] != 0x00 or em[1] != 0x02:
        return None
    sep = em.find(b"\x00", 2)
    if sep < 10:                      # PS must be at least 8 non-zero bytes
        return None
    if b"\x00" in em[2:sep]:
        return None
    return em[sep + 1:]


def required_multipliers(n: int) -> int:
    """How many conforming multipliers the lattice needs to pin the plaintext."""
    known_bits = n.bit_length() - (8 * ((n.bit_length() + 7) // 8 - 2))  # ~ log2(n/B)
    return max(8, (n.bit_length() // max(1, known_bits)) + 4)


def solve(n: int, multipliers: Sequence[int], klen: Optional[int] = None,
          delta: float = 0.99) -> Optional[bytes]:
    """Recover the padded plaintext integer from conforming multipliers and
    return the unpadded message, or None."""
    if klen is None:
        klen = (n.bit_length() + 7) // 8
    _, lo, hi = conforming_interval(klen)
    mult = [int(r) % n for r in multipliers if 0 < int(r) % n]
    if len(mult) < 8:
        return None
    m = lattice.solve_hidden_number(n, mult, lo, hi, delta)
    if m is None:
        return None
    return unpad_v15(m.to_bytes(klen, "big"))

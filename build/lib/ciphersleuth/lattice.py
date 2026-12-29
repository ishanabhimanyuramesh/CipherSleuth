"""Self-contained lattice reduction and the attacks built on it.

CipherSleuth cannot depend on Sage or fpylll, so it ships its own LLL: the
classic Lenstra-Lenstra-Lovasz algorithm with a floating Gram-Schmidt (via
mpmath, at a precision tied to the entry size so every rounding decision is
exact) and O(n) incremental mu/B updates on each swap (Cohen, *A Course in
Computational Algebraic Number Theory*, Alg. 2.6.3). Lattice vectors stay exact
Python integers throughout.

On top of it sits a hidden-number-problem solver. It recovers a secret x from
many samples of the form "a_i * x mod n lies in a known short interval" by
embedding the constraints in a lattice whose shortest vector reveals x. This is
exactly the information a PKCS#1 v1.5 padding oracle leaks, so it turns a set of
padding-conforming multipliers into the plaintext (see pkcs1.py).
"""
from __future__ import annotations

from typing import List, Optional, Sequence

try:
    import mpmath as mp
    _HAVE_MPMATH = True
except ImportError:  # pragma: no cover - mpmath is an install extra
    _HAVE_MPMATH = False

# Lattices larger than this are refused: LLL here is pure Python and the cost
# grows fast. 1024-bit RSA needs ~80 dimensions, which fits.
MAX_LLL_DIM = 160


def _dot(u: Sequence, v: Sequence):
    return sum(x * y for x, y in zip(u, v))


def lll_reduce(basis: List[List[int]], delta: float = 0.99,
               prec_bits: Optional[int] = None) -> List[List[int]]:
    """Return an LLL-reduced basis (list of integer row vectors), delta in (0.25, 1).

    Raises ValueError if mpmath is unavailable or the lattice is too large.
    """
    if not _HAVE_MPMATH:
        raise ValueError("lattice reduction needs mpmath (install the 'crypto' extra)")
    n = len(basis)
    if n == 0:
        return []
    if n > MAX_LLL_DIM:
        raise ValueError(f"lattice dimension {n} exceeds limit {MAX_LLL_DIM}")
    maxbits = max((max((abs(x) for x in row), default=1).bit_length() for row in basis), default=1)
    with mp.workprec(prec_bits or (2 * maxbits + 256)):
        B = [list(map(int, row)) for row in basis]
        mu = [[mp.mpf(0)] * n for _ in range(n)]
        Bnorm = [mp.mpf(0)] * n

        # Initial Gram-Schmidt (floating). b* kept only for this pass; after it,
        # the reduction runs on mu and Bnorm alone.
        bstar: List[List] = []
        for i in range(n):
            bi = [mp.mpf(x) for x in B[i]]
            bstar_i = list(bi)
            for j in range(i):
                mu[i][j] = _dot(bi, bstar[j]) / Bnorm[j]
                bstar_i = [a - mu[i][j] * b for a, b in zip(bstar_i, bstar[j])]
            bstar.append(bstar_i)
            Bnorm[i] = _dot(bstar_i, bstar_i)

        def reduce(k, l):
            if abs(mu[k][l]) <= 0.5:
                return
            q = int(mp.nint(mu[k][l]))
            if q == 0:
                return
            B[k] = [a - q * b for a, b in zip(B[k], B[l])]
            for j in range(l):
                mu[k][j] -= q * mu[l][j]
            mu[k][l] -= q

        k = 1
        while k < n:
            reduce(k, k - 1)
            if Bnorm[k] >= (mp.mpf(delta) - mu[k][k - 1] ** 2) * Bnorm[k - 1]:
                for l in range(k - 2, -1, -1):
                    reduce(k, l)
                k += 1
            else:
                m_ = mu[k][k - 1]
                Bn = Bnorm[k] + m_ * m_ * Bnorm[k - 1]
                mu[k][k - 1] = m_ * Bnorm[k - 1] / Bn
                Bnorm[k] = Bnorm[k - 1] * Bnorm[k] / Bn
                Bnorm[k - 1] = Bn
                B[k], B[k - 1] = B[k - 1], B[k]
                for j in range(k - 1):
                    mu[k][j], mu[k - 1][j] = mu[k - 1][j], mu[k][j]
                for i in range(k + 1, n):
                    t = mu[i][k]
                    mu[i][k] = mu[i][k - 1] - m_ * t
                    mu[i][k - 1] = t + mu[k][k - 1] * mu[i][k]
                k = max(k - 1, 1)
        return B


def solve_hidden_number(n: int, multipliers: Sequence[int], lo: int, hi: int,
                        delta: float = 0.99) -> Optional[int]:
    """Recover x in [lo, hi) such that (a_i * x) mod n lies in [lo, hi) for every a_i.

    A Boneh-Venkatesan lattice with a Kannan embedding turns the constraints into
    a short-vector problem; the reduced basis exposes x. Returns x, or None if no
    row of the reduced basis yields a value consistent with every multiplier.
    """
    d = len(multipliers)
    if d == 0:
        return None
    center = (lo + hi) // 2
    weight = (hi - lo) // 2 or 1
    basis: List[List[int]] = []
    for i in range(d):
        row = [0] * (d + 2)
        row[i] = n
        basis.append(row)
    basis.append(list(multipliers) + [1, 0])            # coefficient tracks x
    basis.append([center] * d + [center, weight])        # Kannan embedding of the target
    for row in lll_reduce(basis, delta):
        if abs(row[-1]) == weight and row[-1] != 0:
            x = center - (1 if row[-1] == weight else -1) * row[-2]
            if lo <= x < hi and all(lo <= (a * x) % n < hi for a in multipliers):
                return x
    return None

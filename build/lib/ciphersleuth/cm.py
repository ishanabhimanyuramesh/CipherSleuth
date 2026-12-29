"""Complex-multiplication factorisation for "complex prime" RSA challenges.

Some challenges build a prime p so that 4p - 1 = D * s^2 (a prime with complex
multiplication by discriminant -D). Standard RSA checks miss it, but n = p*q can
be factored with the CM method: build the Hilbert class polynomial H_{-D},
construct the CM elliptic curve modulo n (working in Z/nZ[x]/(H) so no square
root mod n is needed), and run an x-only ladder; a point that reduces to
infinity modulo p exposes p through a GCD.

Bounded on purpose: only discriminants with a small class number are attempted,
with a capped number of ladder attempts. Needs mpmath for the class polynomial.
"""
from __future__ import annotations

import random
from math import gcd, isqrt
from typing import List, Optional, Tuple

MAX_CLASS_NUMBER = 6


def reduced_forms(D_abs: int) -> List[Tuple[int, int, int]]:
    """Primitive reduced forms (a,b,c) of discriminant -D_abs (D_abs>0)."""
    forms = []
    disc = -D_abs
    a = 1
    while a <= isqrt(D_abs // 3) + 1:
        for b in range(-a, a + 1):
            if (b * b - disc) % (4 * a):
                continue
            c = (b * b - disc) // (4 * a)
            if c < a:
                continue
            if gcd(gcd(abs(a), abs(b)), abs(c)) != 1:
                continue
            if (a == c or a == abs(b)) and b < 0:
                continue
            forms.append((a, b, c))
        a += 1
    return forms


def class_number(D_abs: int) -> int:
    return len(reduced_forms(D_abs))


def hilbert_class_polynomial(D_abs: int) -> List[int]:
    """Coefficients of H_{-D_abs}(x), constant-term first, monic (leading 1)."""
    import mpmath as mp

    forms = reduced_forms(D_abs)
    h = len(forms)
    dps = max(80, int(h * (D_abs ** 0.5) * 0.9) + 60)
    mp.mp.dps = dps
    roots = []
    for a, b, _ in forms:
        tau = (-b + mp.sqrt(-D_abs)) / (2 * a)
        roots.append(1728 * mp.kleinj(tau))
    # H(x) = prod (x - r), coeffs constant-first.
    cpoly = [mp.mpc(1)]
    for r in roots:
        new = [mp.mpc(0)] * (len(cpoly) + 1)
        for i, c in enumerate(cpoly):
            new[i] += c * (-r)      # constant shift (x^i * -r)
            new[i + 1] += c          # x * x^i
        cpoly = new
    coeffs = []
    for c in cpoly:
        ic = mp.nint(c.real)
        if abs(c.imag) > 1e-3 or abs(c.real - ic) > 1e-2:
            raise ValueError(f"class polynomial for -{D_abs} did not round (need more precision)")
        coeffs.append(int(ic))
    return coeffs  # constant-first, length h+1, leading coeff 1


class Quotient:
    """The ring (Z/nZ)[x] / (H(x)) for monic H, elements as coeff lists len h."""

    def __init__(self, n: int, H: List[int]):
        self.n = n
        self.h = len(H) - 1
        self.red = [(-H[i]) % n for i in range(self.h)]  # x^h == sum red[i] x^i

    def _reduce(self, poly: List[int]) -> List[int]:
        n, h = self.n, self.h
        poly = [c % n for c in poly]
        for deg in range(len(poly) - 1, h - 1, -1):
            c = poly[deg]
            if c:
                poly[deg] = 0
                for i in range(h):
                    poly[deg - h + i] = (poly[deg - h + i] + c * self.red[i]) % n
        return poly[:h] + [0] * (h - len(poly))

    def mul(self, u, v):
        prod = [0] * (len(u) + len(v) - 1)
        for i, a in enumerate(u):
            if a:
                for j, b in enumerate(v):
                    prod[i + j] += a * b
        return self._reduce(prod)

    def add(self, u, v):
        return [(u[i] + v[i]) % self.n for i in range(self.h)]

    def sub(self, u, v):
        return [(u[i] - v[i]) % self.n for i in range(self.h)]

    def smul(self, k, u):
        return [(k * c) % self.n for c in u]

    def const(self, k):
        return [k % self.n] + [0] * (self.h - 1)

    def _matrix_of(self, u):
        cols = [u[:]]
        cur = u[:]
        for _ in range(self.h - 1):
            cur = self.mul(cur, [0, 1] + [0] * (self.h - 2)) if self.h > 1 else cur
            cols.append(cur[:])
        # M[row][col]
        return [[cols[col][row] for col in range(self.h)] for row in range(self.h)]

    def _det(self, M):
        n = self.n
        size = len(M)
        if size == 1:
            return M[0][0] % n
        total = 0
        for col in range(size):
            minor = [row[:col] + row[col + 1:] for row in M[1:]]
            sign = 1 if col % 2 == 0 else -1
            total = (total + sign * M[0][col] * self._det(minor)) % n
        return total % n

    def norm(self, u):
        if self.h == 1:
            return u[0] % self.n
        return self._det(self._matrix_of(u))

    def inv(self, u):
        """Return (inverse, None) or (None, factor) if a GCD exposes one."""
        M = self._matrix_of(u)
        det = self._det(M)
        g = gcd(det, self.n)
        if g != 1:
            return None, g
        dinv = pow(det, -1, self.n)
        # inverse coeffs v_i = cofactor(0,i) * det^{-1}
        v = []
        for i in range(self.h):
            minor = [row[:i] + row[i + 1:] for row in M[1:]] if self.h > 1 else [[1]]
            sign = 1 if i % 2 == 0 else -1
            v.append((sign * self._det(minor) % self.n) * dinv % self.n)
        return v, None


def factor(n: int, D_abs: int, tries: int = 200, seed: int = 0,
           time_budget: float = 60.0) -> Optional[int]:
    """Factor n via CM by discriminant -D_abs. Returns a factor or None."""
    import time

    if class_number(D_abs) > MAX_CLASS_NUMBER:
        return None
    H = hilbert_class_polynomial(D_abs)
    R = Quotient(n, H)
    j = R.const(0)
    j[1 % R.h] = 1 if R.h > 1 else 0
    if R.h == 1:
        j = R.const((-H[0]) % n)   # the single root is -H[0]
    den = R.sub(R.const(1728), j)
    inv, g = R.inv(den)
    if g and 1 < g < n:
        return g
    if inv is None:
        return None
    k = R.mul(j, inv)
    a = R.smul(3, k)
    b = R.smul(2, k)

    def dbl(P):
        X, Z = P
        XX = R.mul(X, X); ZZ = R.mul(Z, Z); XZ = R.mul(X, Z); aZZ = R.mul(a, ZZ)
        t1 = R.sub(XX, aZZ)
        X2 = R.sub(R.mul(t1, t1), R.smul(8, R.mul(b, R.mul(XZ, ZZ))))
        inner = R.add(R.mul(XZ, R.add(XX, aZZ)), R.mul(b, R.mul(ZZ, ZZ)))
        return X2, R.smul(4, inner)

    def dadd(P, Q, x0):
        X1, Z1 = P; X2, Z2 = Q
        X1X2 = R.mul(X1, X2); Z1Z2 = R.mul(Z1, Z2)
        X1Z2 = R.mul(X1, Z2); X2Z1 = R.mul(X2, Z1)
        t = R.sub(X1X2, R.mul(a, Z1Z2))
        num = R.sub(R.mul(t, t), R.smul(4, R.mul(b, R.mul(Z1Z2, R.add(X1Z2, X2Z1)))))
        d = R.sub(X1Z2, X2Z1)
        den = R.mul(x0, R.mul(d, d))
        return num, den

    def ladder(m, x0):
        base = (x0, R.const(1))
        R0 = base; R1 = dbl(base)
        for bit in bin(m)[3:]:
            if bit == "1":
                R0 = dadd(R0, R1, x0); R1 = dbl(R1)
            else:
                R1 = dadd(R0, R1, x0); R0 = dbl(R0)
        return R0

    rng = random.Random(seed)
    start = time.monotonic()
    for _ in range(tries):
        if time.monotonic() - start > time_budget:
            return None
        x0 = [rng.randrange(n) for _ in range(R.h)]
        X, Z = ladder(n, x0)
        for val in (Z, X):
            g = gcd(R.norm(val), n)
            if 1 < g < n:
                return g
    return None

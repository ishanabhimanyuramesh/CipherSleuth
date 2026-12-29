"""Build the RSA sample bundles under samples/rsa/.

One folder per weakness, plus a sound key that must NOT be solved. Primes come
from a seeded PRNG, so the bundles are deterministic.

    python samples/build_rsa.py
"""
from __future__ import annotations

import random
from pathlib import Path

OUT = Path(__file__).resolve().parent / "rsa"
FLAG = b"flag{rsa_weaknesses_are_fun}"


def is_probable_prime(n: int, rng: random.Random) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(40):
        a = rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits: int, rng: random.Random) -> int:
    while True:
        cand = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(cand, rng):
            return cand


def next_prime(n: int, rng: random.Random) -> int:
    n |= 1
    while not is_probable_prime(n, rng):
        n += 2
    return n


def m_int() -> int:
    return int.from_bytes(FLAG, "big")


def write(folder: str, text: str) -> None:
    d = OUT / folder
    d.mkdir(parents=True, exist_ok=True)
    (d / "output.txt").write_text(text)


def build_small_exponent():
    # e = 3, modulus large enough that m^3 < n, so c is a perfect cube.
    rng = random.Random(1)
    p, q = gen_prime(1024, rng), gen_prime(1024, rng)
    n, e, m = p * q, 3, m_int()
    c = pow(m, e)  # no modular reduction: m^3 < n
    assert c < n
    write("small-exponent", f"# textbook RSA, no padding\nn = {n}\ne = {e}\nc = {c}\n")


def build_close_primes():
    rng = random.Random(2)
    p = gen_prime(512, rng)
    q = next_prime(p + rng.randrange(2, 1 << 14), rng)  # q very close to p
    n, e, m = p * q, 65537, m_int()
    c = pow(m, e, n)
    write("close-primes", f"n = {n}\ne = {e}\nc = {c}\n")


def build_shared_prime():
    rng = random.Random(3)
    shared = gen_prime(512, rng)
    q1, q2 = gen_prime(512, rng), gen_prime(512, rng)
    e = 65537
    m = m_int()
    n1, n2 = shared * q1, shared * q2
    (OUT / "shared-prime").mkdir(parents=True, exist_ok=True)
    (OUT / "shared-prime" / "key_a.txt").write_text(f"n = {n1}\ne = {e}\nc = {pow(m, e, n1)}\n")
    (OUT / "shared-prime" / "key_b.txt").write_text(f"n = {n2}\ne = {e}\nc = {pow(m, e, n2)}\n")


def build_common_modulus():
    rng = random.Random(4)
    p, q = gen_prime(512, rng), gen_prime(512, rng)
    n, m = p * q, m_int()
    e1, e2 = 17, 65537  # coprime
    (OUT / "common-modulus").mkdir(parents=True, exist_ok=True)
    (OUT / "common-modulus" / "msg1.txt").write_text(f"n = {n}\ne = {e1}\nc = {pow(m, e1, n)}\n")
    (OUT / "common-modulus" / "msg2.txt").write_text(f"n = {n}\ne = {e2}\nc = {pow(m, e2, n)}\n")


def build_broadcast():
    rng = random.Random(5)
    e, m = 3, m_int()
    (OUT / "broadcast").mkdir(parents=True, exist_ok=True)
    # Moduli small enough that m^3 > n, so each ciphertext is reduced and no
    # single recipient is a perfect cube: the CRT broadcast attack is required.
    for i in range(3):
        p, q = gen_prime(128, rng), gen_prime(128, rng)
        n = p * q
        assert m < n < m ** e
        (OUT / "broadcast" / f"recipient{i + 1}.txt").write_text(f"n = {n}\ne = {e}\nc = {pow(m, e, n)}\n")


def build_wiener():
    rng = random.Random(6)
    # Small d, then derive e = d^-1 mod phi. d < n^0.25 / 3.
    while True:
        p, q = gen_prime(512, rng), gen_prime(512, rng)
        if p == q:
            continue
        n, phi = p * q, (p - 1) * (q - 1)
        d = next_prime(rng.getrandbits(100), rng)
        e = pow(d, -1, phi)
        if e > 1:
            break
    c = pow(m_int(), e, n)
    write("wiener", f"n = {n}\ne = {e}\nc = {c}\n")


def build_general_factor():
    # A multi-prime modulus whose factors are each small enough for Pollard rho
    # but too large for trial division. No single-key weakness applies (e is
    # standard, d is large, the primes are far apart), so only the general
    # bounded-factoring layer can crack it.
    from math import gcd
    rng = random.Random(8)
    flag = b"crypto{sm00th_factors}"
    e = 65537
    while True:
        primes: list[int] = []
        while len(primes) < 8:
            p = gen_prime(32, rng)
            if p not in primes:
                primes.append(p)
        n, phi = 1, 1
        for p in primes:
            n *= p
            phi *= p - 1
        if gcd(e, phi) == 1:
            break
    m = int.from_bytes(flag, "big")
    assert m < n
    c = pow(m, e, n)
    write("general-factor", f"# multi-prime modulus, standard exponent\nn = {n}\ne = {e}\nc = {c}\n")


def build_sound():
    rng = random.Random(7)
    p, q = gen_prime(512, rng), gen_prime(512, rng)
    while abs(p - q) < (1 << 400):
        q = gen_prime(512, rng)
    n, e = p * q, 65537
    c = pow(m_int(), e, n)
    write("sound", f"# correctly generated key; must not be solved\nn = {n}\ne = {e}\nc = {c}\n")


def main():
    build_small_exponent()
    build_close_primes()
    build_shared_prime()
    build_common_modulus()
    build_broadcast()
    build_wiener()
    build_general_factor()
    build_sound()
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()

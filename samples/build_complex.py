"""Build a small, fast 'complex prime' RSA sample (CM factorisation).

A reduced-size analogue of the CryptoHack "Complex Primes" challenge: the prime
satisfies 4p - 1 = 427 * s^2, so n factors by complex multiplication. Kept small
and seeded so the test runs in well under a second.

    python samples/build_complex.py
"""
from __future__ import annotations

import random
from pathlib import Path

OUT = Path(__file__).resolve().parent / "complex-small"
FLAG = b"crypto{cm_factoring_works}"
D = 427


def is_prime(n: int, rng: random.Random) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(30):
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


def complex_prime(bits_s: int, rng: random.Random) -> int:
    while True:
        s = rng.randrange(2 ** (bits_s - 1), 2 ** bits_s)
        tmp = D * s * s + 1
        if tmp % 4 == 0 and is_prime(tmp // 4, rng):
            return tmp // 4


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    rng = random.Random(42)
    p = complex_prime(180, rng)                 # p ~ 367-bit
    while True:
        q = rng.randrange(2 ** 360, 2 ** 361)
        if is_prime(q, rng):
            break
    n, e = p * q, 65537
    m = int.from_bytes(FLAG, "big")
    assert m < n
    c = pow(m, e, n)
    (OUT / "chall.py").write_text(
        "import random\n"
        "from Crypto.Util.number import bytes_to_long, getPrime, isPrime\n\n"
        'FLAG = b"crypto{????????????????}"\n\n'
        "def get_complex_prime():\n"
        "    D = 427\n"
        "    while True:\n"
        "        s = random.randint(2 ** 179, 2 ** 180 - 1)\n"
        "        tmp = D * s ** 2 + 1\n"
        "        if tmp % 4 == 0 and isPrime((tmp // 4)):\n"
        "            return tmp // 4\n\n"
        "p = get_complex_prime()\n"
        "q = getPrime(361)\n"
        "n = p * q\n"
        "e = 0x10001\n"
        "c = pow(bytes_to_long(FLAG), e, n)\n")
    (OUT / "output.txt").write_text(f"n = {n}\ne = {e}\nc = {c}\n")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()

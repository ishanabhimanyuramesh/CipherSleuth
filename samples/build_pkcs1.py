"""Build a small static PKCS#1 v1.5 padding-oracle bundle under samples/pkcs1-oracle/.

Mirrors the CTF shape: an RSA public key, a PKCS#1 v1.5 ciphertext, and a set R
of multipliers that all pad-conform. The modulus is small (256-bit) so the
lattice recovery runs in about a second, but the attack is identical to the
1024-bit original. Deterministic: primes and multipliers come from a seeded PRNG.

    python samples/build_pkcs1.py
"""
from __future__ import annotations

import random
from pathlib import Path

from Crypto.PublicKey import RSA

from ciphersleuth import pkcs1

OUT = Path(__file__).resolve().parent / "pkcs1-oracle"
FLAG = b"HTB{p4dd1ng_0racle}"

SOURCE = '''\
from Crypto.Cipher import PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.number import long_to_bytes as l2b
from data import R

class Verifier:
    def __init__(self):
        self.key = RSA.import_key(open('privkey.pem', 'rb').read())
        self.cipher = PKCS1_v1_5.new(self.key)

    def verify(self, c):
        c = b'\\x00' * (self.key.n.bit_length() // 8 - len(c)) + c
        sentinel = get_random_bytes(self.key.n.bit_length() // 8)
        return int(self.cipher.decrypt(c, sentinel) != sentinel)

    def encrypt(self, m):
        return self.cipher.encrypt(m)

ver = Verifier()
enc_flag = ver.encrypt(open('flag.txt', 'rb').read()).hex()
assert all(ver.verify(l2b(pow(r, ver.key.e, ver.key.n) * int(enc_flag, 16) % ver.key.n)) for r in R)
'''


def _prime(bits: int, rng: random.Random) -> int:
    from samples.build_rsa import gen_prime
    return gen_prime(bits, rng)


def main() -> None:
    rng = random.Random(1337)
    p, q = _prime(128, rng), _prime(128, rng)
    while p == q:
        q = _prime(128, rng)
    n, e = p * q, 65537
    d = pow(e, -1, (p - 1) * (q - 1))
    klen = (n.bit_length() + 7) // 8
    _, lo, hi = pkcs1.conforming_interval(klen)

    pslen = klen - 3 - len(FLAG)
    assert pslen >= 8, "flag too long for this modulus"
    ps = bytes(rng.randrange(1, 256) for _ in range(pslen))
    em = b"\x00\x02" + ps + b"\x00" + FLAG
    m = int.from_bytes(em, "big")
    assert lo <= m < hi
    c = pow(m, e, n)

    need = pkcs1.required_multipliers(n)
    R: list[int] = []
    while len(R) < need + 4:                 # a little margin over the minimum
        r = rng.randrange(2, n)
        if lo <= (r * m) % n < hi:
            R.append(r)

    OUT.mkdir(parents=True, exist_ok=True)
    pub = RSA.construct((n, e)).publickey().export_key()
    (OUT / "pubkey.pem").write_bytes(pub + b"\n")
    (OUT / "output.txt").write_text(f"enc_flag = '{c:x}'\nR = {R!r}\n")
    (OUT / "source.py").write_text(SOURCE)
    print(f"wrote {OUT}  ({n.bit_length()}-bit n, {len(R)} multipliers, need {need})")


if __name__ == "__main__":
    main()

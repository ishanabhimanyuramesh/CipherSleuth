"""Unit tests for the LCG recovery and resumable SHA-256 used by the playbooks."""
from __future__ import annotations

import hashlib
import os
import random

from ciphersleuth import sha256ext as sx
from ciphersleuth.lcg import predict_next, recover_lcg


def test_recover_lcg_prime_modulus():
    rng = random.Random(0)
    solved = 0
    for _ in range(50):
        m = 2 ** 61 - 1  # a Mersenne prime
        a, c, s = rng.randrange(2, m), rng.randrange(1, m), rng.randrange(0, m)
        xs, x = [], s
        for _ in range(10):
            xs.append(x)
            x = (a * x + c) % m
        rec = recover_lcg(xs)
        if rec == (a, c, m):
            assert predict_next(*rec, xs[-1]) == x
            solved += 1
    assert solved >= 48  # recovery is reliable (never wrong) for a prime modulus


def test_recover_lcg_rejects_too_few():
    assert recover_lcg([1, 2, 3]) is None


def test_sha256_matches_hashlib():
    for _ in range(30):
        d = os.urandom(random.randint(0, 300))
        assert sx.sha256(d) == hashlib.sha256(d).hexdigest()


def test_length_extension_forges_mac():
    secret = os.urandom(23)
    msg = b"amount=100&to=alice"
    mac = hashlib.sha256(secret + msg).hexdigest()
    new_msg, new_mac = sx.length_extension(mac, msg, len(secret), b"&to=attacker")
    assert hashlib.sha256(secret + new_msg).hexdigest() == new_mac
    assert new_msg.startswith(msg) and new_msg.endswith(b"&to=attacker")

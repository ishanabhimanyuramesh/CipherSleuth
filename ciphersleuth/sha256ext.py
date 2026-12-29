"""A pure-Python SHA-256 that can resume from a captured internal state, which
is what makes a length-extension forgery possible: given H(secret || message)
and len(secret), continue the hash over an appended suffix without the secret.
"""
from __future__ import annotations

import struct
from typing import List, Tuple

_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]
_H0 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
_MASK = 0xffffffff


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _MASK


def _compress(h: List[int], block: bytes) -> List[int]:
    w = list(struct.unpack(">16L", block))
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & _MASK)
    a, b, c, d, e, f, g, hh = h
    for i in range(64):
        s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ (~e & g)
        t1 = (hh + s1 + ch + _K[i] + w[i]) & _MASK
        s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (s0 + maj) & _MASK
        hh, g, f, e, d, c, b, a = g, f, e, (d + t1) & _MASK, c, b, a, (t1 + t2) & _MASK
    return [(x + y) & _MASK for x, y in zip(h, [a, b, c, d, e, f, g, hh])]


def md_padding(msg_len: int) -> bytes:
    """The glue padding SHA-256 appends to a message of msg_len bytes."""
    pad = b"\x80" + b"\x00" * ((56 - (msg_len + 1) % 64) % 64)
    return pad + struct.pack(">Q", msg_len * 8)


def sha256(data: bytes) -> str:
    h = list(_H0)
    padded = data + md_padding(len(data))
    for i in range(0, len(padded), 64):
        h = _compress(h, padded[i:i + 64])
    return "".join(f"{x:08x}" for x in h)


def resume_digest(state_hex: str, already_hashed_bytes: int, suffix: bytes) -> str:
    """Continue a SHA-256 whose internal state is `state_hex`, after
    `already_hashed_bytes` bytes (which must be a multiple of 64), over `suffix`."""
    assert already_hashed_bytes % 64 == 0
    h = [int(state_hex[i:i + 8], 16) for i in range(0, 64, 8)]
    total = already_hashed_bytes + len(suffix)
    padded = suffix + md_padding(total)
    for i in range(0, len(padded), 64):
        h = _compress(h, padded[i:i + 64])
    return "".join(f"{x:08x}" for x in h)


def length_extension(orig_mac: str, orig_message: bytes, secret_len: int,
                     suffix: bytes) -> Tuple[bytes, str]:
    """Forge (new_message, new_mac) so new_mac == SHA256(secret || new_message),
    given orig_mac == SHA256(secret || orig_message) and len(secret)."""
    glue = md_padding(secret_len + len(orig_message))
    new_message = orig_message + glue + suffix
    processed = secret_len + len(orig_message) + len(glue)
    new_mac = resume_digest(orig_mac, processed, suffix)
    return new_message, new_mac

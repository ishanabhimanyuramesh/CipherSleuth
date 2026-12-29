"""EMSA-PKCS1-v1.5 message encoding (RFC 8017, SHA-256), shared by the forgery
playbook and the reference server so both agree on what a signed digest is."""
from __future__ import annotations

import hashlib

# DigestInfo DER prefix for SHA-256.
SHA256_DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")


def emsa_pkcs1_v15(message: bytes, em_len: int) -> bytes:
    """Encode `message` to an em_len-byte PKCS#1 v1.5 signature block."""
    t = SHA256_DIGESTINFO + hashlib.sha256(message).digest()
    if em_len < len(t) + 11:
        raise ValueError("em_len too small for SHA-256 PKCS#1 v1.5")
    ps = b"\xff" * (em_len - len(t) - 3)
    return b"\x00\x01" + ps + b"\x00" + t


def pkcs1_digest_int(message: bytes, modulus_bits: int) -> int:
    """The integer a signature scheme expects pow(sig, e, n) to equal."""
    return int.from_bytes(emsa_pkcs1_v15(message, modulus_bits // 8), "big")

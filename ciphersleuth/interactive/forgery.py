"""Playbook: RSA signature forgery against a verifier that accepts an
attacker-chosen public key.

The weakness: the server checks pow(signature, e, n) == PKCS1(message) where it
lets you supply n and e. Because *we* pick n, we build one whose multiplicative
group has smooth order, so the discrete log that would forge a valid e is cheap.

Construction (see dlog.build_forgery_modulus): n = p*q, composite (so a server
that rejects prime moduli still accepts it), with the signature a primitive root
mod both p and q and gcd(p-1, q-1) = 2. A forged e then exists for a given
message whenever two per-prime discrete logs agree in parity; we simply vary the
message until they do (about half of messages work), so a few attempts suffice.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from math import gcd
from typing import Callable, Dict, Optional, Sequence

from ..dlog import build_forgery_modulus, crt_pair, pohlig_hellman
from .pkcs1 import pkcs1_digest_int
from .transport import Transport


def _as_int(v) -> int:
    if isinstance(v, int):
        return v
    s = str(v).strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s, 16)


@dataclass
class ForgeryProtocol:
    """How to speak a given forgery challenge. Defaults match the bundled
    reference server and the common CryptoHack-style `listener` shape."""
    get_signature_request: Dict = field(default_factory=lambda: {"option": "get_signature"})
    signature_field: str = "signature"
    set_pubkey_request: Callable[[str], Dict] = field(
        default_factory=lambda: (lambda n_hex: {"option": "set_pubkey", "pubkey": n_hex}))
    suffix_field: str = "suffix"
    claim_request: Callable[[str, str], Dict] = field(
        default_factory=lambda: (lambda msg, e_hex: {"option": "claim", "msg": msg, "e": e_hex}))
    message_for: Callable[[str, int], str] = field(
        default_factory=lambda: (lambda suffix, nonce: f"CipherSleuth owns this key #{nonce} {suffix}"))
    flag_fields: Sequence[str] = ("flag", "secret")


@dataclass
class ForgeryResult:
    flag: str
    message: str
    modulus: int
    exponent: int
    sessions: int
    attempts: int


def forge_signature_flag(open_session: Callable[[], Transport], *, bit_length: int = 1024,
                         protocol: Optional[ForgeryProtocol] = None,
                         rng: Optional[random.Random] = None,
                         log: Callable[[str], None] = lambda _m: None,
                         max_sessions: int = 4, max_messages: int = 128) -> Optional[ForgeryResult]:
    proto = protocol or ForgeryProtocol()
    rng = rng or random.Random()

    for session_i in range(max_sessions):
        t = open_session()
        try:
            t.send(proto.get_signature_request)
            sig = _as_int(t.recv()[proto.signature_field])
            log(f"[session {session_i}] signature obtained ({sig.bit_length()} bits); building a forgeable modulus…")

            built = build_forgery_modulus(sig, bit_length, rng)
            if built is None:
                log("  could not build a smooth modulus; retrying"); continue
            n, ((p, pf), (q, qf)) = built
            log(f"  n = p*q is {n.bit_length()}-bit composite with a smooth group order")

            t.send(proto.set_pubkey_request(hex(n)))
            resp = t.recv()
            if proto.suffix_field not in resp:
                log(f"  server rejected the modulus: {resp}"); continue
            suffix = str(resp[proto.suffix_field])

            for nonce in range(max_messages):
                msg = proto.message_for(suffix, nonce)
                digest = pkcs1_digest_int(msg.encode(), bit_length)
                if digest >= n or gcd(digest, n) != 1:
                    continue
                e_p = pohlig_hellman(sig % p, digest % p, p, pf)
                e_q = pohlig_hellman(sig % q, digest % q, q, qf)
                if e_p is None or e_q is None:
                    continue
                merged = crt_pair(e_p, p - 1, e_q, q - 1)
                if merged is None:
                    continue  # parity clash — vary the message and try again
                e = merged[0]
                if pow(sig, e, n) != digest % n:
                    continue
                t.send(proto.claim_request(msg, hex(e)))
                resp = t.recv()
                for fld in proto.flag_fields:
                    if fld in resp:
                        log(f"  forged a valid signature after {nonce + 1} message(s); flag recovered")
                        return ForgeryResult(flag=str(resp[fld]), message=msg, modulus=n,
                                             exponent=e, sessions=session_i + 1, attempts=nonce + 1)
                log(f"  signature accepted but no flag field in {resp}; continuing")
            log(f"[session {session_i}] exhausted {max_messages} messages")
        finally:
            t.close()
    return None

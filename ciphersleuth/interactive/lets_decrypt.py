"""Playbook: full multi-share chosen-modulus forgery ("Let's Decrypt").

The flag is XOR-split into one share per message pattern, released only on a
forged signature for a message matching that pattern, and the shares are
regenerated per connection — so every share must be forged within one session,
then XOR-recombined. Builds on the chosen-modulus forgery of forgery.py.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from math import gcd
from typing import Callable, Dict, List, Optional, Sequence

from ..dlog import build_forgery_modulus, crt_pair, pohlig_hellman
from .forgery import _as_int
from .pkcs1 import pkcs1_digest_int
from .transport import Transport

# Default message bodies (one per pattern of the reference server), varied by a
# nonce so the forgery's parity obstruction can be cleared.
DEFAULT_TEMPLATES: Sequence[Callable[[int], str]] = (
    lambda nonce: f"id={nonce}",
    lambda nonce: f"tag={nonce:x}",
    lambda nonce: f"n={nonce}z",
)


@dataclass
class LetsDecryptProtocol:
    get_signature_request: Dict = field(default_factory=lambda: {"option": "get_signature"})
    signature_field: str = "signature"
    set_pubkey_request: Callable[[str], Dict] = field(
        default_factory=lambda: (lambda n_hex: {"option": "set_pubkey", "pubkey": n_hex}))
    suffix_field: str = "suffix"
    claim_request: Callable[[str, str, int], Dict] = field(
        default_factory=lambda: (lambda msg, e_hex, index: {"option": "claim", "msg": msg, "e": e_hex, "index": index}))
    share_field: str = "share"
    templates: Sequence[Callable[[int], str]] = DEFAULT_TEMPLATES


@dataclass
class LetsDecryptResult:
    flag: bytes
    shares: int
    sessions: int


def _forge_exponent(sig: int, n: int, p: int, pf, q: int, qf, digest: int) -> Optional[int]:
    if digest >= n or gcd(digest, n) != 1:
        return None
    ep = pohlig_hellman(sig % p, digest % p, p, pf)
    eq = pohlig_hellman(sig % q, digest % q, q, qf)
    if ep is None or eq is None:
        return None
    merged = crt_pair(ep, p - 1, eq, q - 1)
    if merged is None:
        return None
    e = merged[0]
    return e if pow(sig, e, n) == digest % n else None


def solve_lets_decrypt(open_session: Callable[[], Transport], *, bit_length: int = 1024,
                       protocol: Optional[LetsDecryptProtocol] = None,
                       rng: Optional[random.Random] = None,
                       log: Callable[[str], None] = lambda _m: None,
                       max_sessions: int = 10, max_messages: int = 128) -> Optional[LetsDecryptResult]:
    proto = protocol or LetsDecryptProtocol()
    rng = rng or random.Random()
    n_shares = len(proto.templates)

    for session_i in range(max_sessions):
        t = open_session()
        try:
            t.send(proto.get_signature_request)
            sig = _as_int(t.recv()[proto.signature_field])
            built = build_forgery_modulus(sig, bit_length, rng)
            if built is None:
                continue
            n, ((p, pf), (q, qf)) = built
            t.send(proto.set_pubkey_request(hex(n)))
            resp = t.recv()
            if proto.suffix_field not in resp:
                log(f"[session {session_i}] modulus rejected: {resp}"); continue
            suffix = str(resp[proto.suffix_field])

            shares: List[Optional[bytes]] = [None] * n_shares
            for index in range(n_shares):
                for nonce in range(max_messages):
                    msg = proto.templates[index](nonce) + suffix
                    e = _forge_exponent(sig, n, p, pf, q, qf, pkcs1_digest_int(msg.encode(), bit_length))
                    if e is None:
                        continue
                    t.send(proto.claim_request(msg, hex(e), index))
                    out = t.recv()
                    if proto.share_field in out:
                        shares[index] = bytes.fromhex(str(out[proto.share_field]))
                        break
                if shares[index] is None:
                    log(f"[session {session_i}] could not obtain share {index} this session; reconnecting")
                    break
            if all(s is not None for s in shares):
                flag = bytes(shares[0])
                for s in shares[1:]:
                    flag = bytes(a ^ b for a, b in zip(flag, s))  # type: ignore[arg-type]
                log(f"  recovered all {n_shares} shares in session {session_i}; XOR-recombined the flag")
                return LetsDecryptResult(flag=flag, shares=n_shares, sessions=session_i + 1)
        finally:
            t.close()
    return None

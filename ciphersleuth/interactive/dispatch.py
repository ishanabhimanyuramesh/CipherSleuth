"""Phase 4 strategy loop: recognise a challenge's weakness from its source, pick
the matching interactive playbook, and run it against a target.

This ties the static recogniser (modules/script_inspect) to the playbook library
(the other modules in this package). Given the challenge file it chooses what to
run; given a target it runs it and returns the flag.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

from .transport import Transport


@dataclass
class Playbook:
    name: str
    summary: str
    run: Callable[..., Optional[str]]      # (connect, bit_length, rng, log) -> flag or None
    demo: Callable[..., None]              # a serve_* function for --demo
    uses_bits: bool = False


def _forgery(connect, *, bit_length, rng, log):
    from .forgery import forge_signature_flag
    r = forge_signature_flag(connect, bit_length=bit_length, rng=rng, log=log)
    return r.flag if r else None


def _lets_decrypt(connect, *, bit_length, rng, log):
    from .lets_decrypt import solve_lets_decrypt
    r = solve_lets_decrypt(connect, bit_length=bit_length, rng=rng, log=log)
    return r.flag.decode("utf-8", "replace") if r else None


def _padding_oracle(connect, *, bit_length, rng, log):
    from .padding_oracle import PaddingOracleError, padding_oracle_decrypt
    try:
        return padding_oracle_decrypt(connect(), log=log).decode("utf-8", "replace")
    except PaddingOracleError:
        return None


def _lcg(connect, *, bit_length, rng, log):
    from .prng import predict_lcg_flag
    r = predict_lcg_flag(connect(), log=log)
    return r.flag if r else None


def _length_extension(connect, *, bit_length, rng, log):
    from .length_ext import length_extension_flag
    r = length_extension_flag(connect(), log=log)
    return r.flag if r else None


def _demo(name):
    from . import demo_server
    return {
        "chosen-modulus-forgery": demo_server.serve,
        "lets-decrypt": demo_server.serve_lets_decrypt,
        "padding-oracle": demo_server.serve_padding,
        "lcg": demo_server.serve_lcg,
        "length-extension": demo_server.serve_hle,
    }[name]


PLAYBOOKS: Dict[str, Playbook] = {
    "chosen-modulus-forgery": Playbook("chosen-modulus-forgery",
        "RSA signature forgery under an attacker-chosen modulus", _forgery, _demo("chosen-modulus-forgery"), True),
    "lets-decrypt": Playbook("lets-decrypt",
        "multi-share chosen-modulus forgery (collect XOR shares)", _lets_decrypt, _demo("lets-decrypt"), True),
    "padding-oracle": Playbook("padding-oracle",
        "CBC padding-oracle decryption", _padding_oracle, _demo("padding-oracle")),
    "lcg": Playbook("lcg",
        "linear-congruential PRNG prediction", _lcg, _demo("lcg")),
    "length-extension": Playbook("length-extension",
        "SHA-256 hash length-extension forgery", _length_extension, _demo("length-extension")),
}

# Priority order when several match (most specific first).
_ORDER = ["lets-decrypt", "chosen-modulus-forgery", "padding-oracle", "length-extension", "lcg"]


def recognize(path: str) -> List[str]:
    """Return the playbooks whose weakness the file exhibits, most specific first."""
    from ..modules.script_inspect import PySource, rule_interactive_oracle, rule_lcg_nonce
    try:
        src = PySource(open(path, encoding="utf-8", errors="replace").read(), path)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    rules = {f.rule for f in rule_interactive_oracle(src)} | {f.rule for f in rule_lcg_nonce(src)}
    picks = set()
    if "rsa_chosen_modulus_forgery" in rules:
        picks.add("lets-decrypt" if "xor_secret_sharing" in rules else "chosen-modulus-forgery")
    if "padding_oracle" in rules:
        picks.add("padding-oracle")
    if "hash_length_extension" in rules:
        picks.add("length-extension")
    if {"weak_rng_lcg", "weak_rng_nonce"} & rules:
        picks.add("lcg")
    return [name for name in _ORDER if name in picks]


def run_playbook(name: str, connect: Callable[[], Transport], *, bit_length: int = 1024,
                 rng: Optional[random.Random] = None, log=lambda _m: None) -> Optional[str]:
    """Run a named playbook with a transport factory; returns the flag or None."""
    spec = PLAYBOOKS[name]
    return spec.run(connect, bit_length=bit_length, rng=rng or random.Random(), log=log)

"""RSA e=3 signature forgery against a naive-padding verifier.

Some challenges "verify a signature" by computing pow(sig, e, N) and then
stripping NUL bytes (``split(b'\\x00')[-1]``) before comparing to a fixed
message. With a small public exponent this is forgeable with no private key:
pick a value whose e-th power ends in ``\\x00`` + the expected message.

This module is static by default. It detects the pattern, forges the input,
and -- only when the caller explicitly opts in to an interactive target --
submits it to the challenge server and returns the flag.
"""
from __future__ import annotations

import json
import re
import socket
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


def cube_root_mod_2k(m: int, k: int) -> Optional[int]:
    """The unique x with x**3 == m (mod 2**k), for odd m. None if m is even."""
    if m % 2 == 0:
        return None
    x = 1
    for i in range(1, k):
        if (pow(x, 3, 1 << (i + 1)) - m) % (1 << (i + 1)) != 0:
            x += 1 << i
    return x


def forge_small_e_signature(n: int, e: int, message: bytes) -> Optional[int]:
    """Find sig such that long_to_bytes(sig**e mod n) ends in \\x00 + message.

    Works for e == 3 and an odd message by taking a cube root modulo a power of
    two, so the low bytes land exactly on ``\\x00`` + message while sig**e stays
    below n (hence unreduced). Verified before returning.
    """
    if e != 3:
        return None
    m = int.from_bytes(message, "big")
    if m % 2 == 0:
        return None
    k = 8 * (len(message) + 1)              # low (len+1) bytes = \x00 + message
    sig = cube_root_mod_2k(m, k)
    if sig is None or sig ** e >= n:
        return None
    produced = pow(sig, e, n)
    recovered = produced.to_bytes((produced.bit_length() + 7) // 8 or 1, "big").split(b"\x00")[-1]
    return sig if recovered == message else None


# --- static detection of the vulnerable verifier ---------------------------

# Accept the many spellings of a NUL byte literal: \x00, \00, \0, \000.
_SPLIT_NUL = re.compile(r"\.split\(\s*b?['\"]\\x?0{1,3}['\"]\s*\)")
_POW_VERIFY = re.compile(r"pow\(\s*\w+\s*,\s*\w*[eE]\w*\s*,\s*\w*[nN]\w*\s*\)")
# The verified message is a bytes literal: == b'...'. Require the b prefix so a
# nearby string comparison (e.g. the option value) is not mistaken for it.
_MESSAGE = re.compile(rb"==\s*b(['\"])((?:(?!\1).)+)\1")


@dataclass
class ForgeTarget:
    message: bytes
    option_field: Optional[str]   # e.g. "option"
    option_value: Optional[str]   # e.g. "vote"
    vote_field: Optional[str]     # e.g. "vote"
    evidence_line: int


def detect(source: str) -> Optional[ForgeTarget]:
    """Spot a pow(x,e,N) result compared, after NUL-splitting, to a literal."""
    if not (_SPLIT_NUL.search(source) and _POW_VERIFY.search(source)):
        return None
    mm = _MESSAGE.search(source.encode())
    if not mm:
        return None
    message = mm.group(2)
    line = source.encode()[: mm.start()].count(b"\n") + 1
    # Best-effort field names from a JSON-style protocol.
    opt_field = _first(re.findall(r"['\"](\w+)['\"]\s*not in your_input", source)) or \
        _first(re.findall(r"your_input\[['\"](\w+)['\"]\]\s*==", source))
    opt_value = _first(re.findall(r"==\s*['\"](\w+)['\"]", source))
    vote_field = _first(re.findall(r"your_input\[['\"](\w+)['\"]\]\s*\)?\s*,?\s*16", source)) or \
        _first([v for v in re.findall(r"int\(\s*your_input\[['\"](\w+)['\"]\]", source)])
    return ForgeTarget(message, opt_field, opt_value, vote_field, line)


def _first(xs: List[str]) -> Optional[str]:
    return xs[0] if xs else None


# --- optional interactive submission (opt-in only) -------------------------

@dataclass
class Target:
    host: str
    port: int


def submit(target: Target, payload: Dict, timeout: float = 15.0) -> Tuple[str, Optional[str]]:
    """Send one JSON request to a line-based challenge server, read one reply.

    Returns (raw_response, flag_or_None). Caller must have opted in: this is the
    only place in CipherSleuth that opens a network connection.
    """
    with socket.create_connection((target.host, target.port), timeout=timeout) as s:
        s.settimeout(timeout)
        f = s.makefile("rwb")
        banner = f.readline()  # challenge greeting, discarded
        _ = banner
        f.write((json.dumps(payload) + "\n").encode())
        f.flush()
        line = f.readline().decode("utf-8", "replace").strip()
    flag = None
    try:
        data = json.loads(line)
        if isinstance(data, dict):
            flag = data.get("flag") or _scan_flag(json.dumps(data))
    except ValueError:
        flag = _scan_flag(line)
    return line, flag


def _scan_flag(text: str) -> Optional[str]:
    m = re.search(r"[A-Za-z0-9_]+\{[^}\s]{3,200}\}", text)
    return m.group(0) if m else None


def build_payload(target: ForgeTarget, sig_hex: str) -> Dict:
    payload: Dict[str, str] = {}
    if target.option_field and target.option_value:
        payload[target.option_field] = target.option_value
    payload[target.vote_field or "vote"] = sig_hex
    return payload


def parse_target(spec: Optional[str]) -> Optional[Target]:
    if not spec:
        return None
    m = re.match(r"^(?:tcp://)?\[?([^\]]+?)\]?:(\d+)$", spec.strip())
    if not m:
        raise ValueError(f"interactive target must be host:port, got {spec!r}")
    return Target(m.group(1), int(m.group(2)))

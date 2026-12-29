"""Cross-file stage: static PKCS#1 v1.5 padding-oracle recovery.

Some challenges hand you an RSA public key, a PKCS#1 v1.5 ciphertext, and a list
of multipliers R for which every product r^e * c is padding-conforming. That is
a padding oracle whose answers have already been collected: each r pins the
plaintext into the conforming interval, and a single lattice reduction recovers
it (see pkcs1.py). This stage finds those three ingredients anywhere in the
challenge, runs the attack when they line up, and writes out the message so the
flag stage can read the flag from it.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from . import config, pkcs1
from .lattice import MAX_LLL_DIM
from .models import Evidence, Finding
from .store import Store
from .workspace import Workspace

MODULE = "pkcs1-oracle"
VERSION = "0.1"
MAX_READ = 4 << 20
MAX_MODULUS_BITS = 4096

_LIST_RX = re.compile(r"([A-Za-z_]\w*)\s*=\s*\[([^\]]*)\]", re.S)
_HEX_RX = re.compile(r"""([A-Za-z_]\w*)\s*=\s*['"]([0-9a-fA-F]{32,})['"]""")
_INT_RX = re.compile(r"-?\d{3,}")
# Textual signals that a PKCS#1 v1.5 padding oracle is in play (raises confidence).
_HINT_RX = re.compile(r"PKCS1_v1_5|PKCS#?1|pow\(\s*\w+\s*,\s*\w+\s*,\s*\w+\s*\)\s*\*|sentinel|\.decrypt\(", re.I)


def _read(ws: Workspace, stored_path: str) -> str:
    try:
        with open(ws.abs_path(stored_path), "rb") as f:
            return f.read(MAX_READ).decode("latin-1")
    except OSError:
        return ""


def _pubkeys(texts: List[Tuple[str, str]]) -> List[Tuple[int, int, str]]:
    try:
        from Crypto.PublicKey import RSA
    except ImportError:
        return []
    out = []
    for src, text in texts:
        for m in re.finditer(r"-----BEGIN [A-Z ]*KEY-----.*?-----END [A-Z ]*KEY-----", text, re.S):
            try:
                key = RSA.import_key(m.group(0))
                out.append((int(key.n), int(key.e), src))
            except (ValueError, IndexError, TypeError):
                continue
    return out


def _int_lists(texts: List[Tuple[str, str]]) -> List[Tuple[str, str, List[int]]]:
    out = []
    for src, text in texts:
        for m in _LIST_RX.finditer(text):
            vals = [int(x) for x in _INT_RX.findall(m.group(2))]
            if len(vals) >= 8:
                out.append((src, m.group(1), vals))
    return out


def _hex_values(texts: List[Tuple[str, str]]) -> List[Tuple[str, str, int]]:
    out = []
    for src, text in texts:
        for m in _HEX_RX.finditer(text):
            try:
                out.append((src, m.group(1), int(m.group(2), 16)))
            except ValueError:
                continue
    return out


def run(store: Store, cid: int, ws: Workspace, scope: Dict) -> int:
    texts = [(a["display_path"], _read(ws, a["stored_path"])) for a in store.artifacts(cid)
             if a["stored_path"] and a["stored_path"] != "pending"]
    pubs = _pubkeys(texts)
    if not pubs:
        return 0
    lists = _int_lists(texts)
    hexes = _hex_values(texts)
    hint = any(_HINT_RX.search(t) for _, t in texts)

    for n, e, pub_src in pubs:
        if not (0 < n) or n.bit_length() > MAX_MODULUS_BITS:
            continue
        need = pkcs1.required_multipliers(n)
        # a multiplier set: enough entries, all reduced non-trivially below n
        cand_R = [(src, name, vals) for src, name, vals in lists
                  if len(vals) >= need and all(0 < v % n for v in vals)
                  and sum(1 for v in vals if v < n) >= 0.9 * len(vals)]
        if not cand_R:
            continue
        r_src, r_name, R = max(cand_R, key=lambda t: len(t[2]))
        if len(R) + 2 > MAX_LLL_DIM:
            store.event(cid, MODULE, f"multiplier set {r_name} ({len(R)}) exceeds lattice limit {MAX_LLL_DIM}")
            continue
        # a ciphertext: a hex value below n, preferring flag/cipher-ish names
        cts = [(src, name, v) for src, name, v in hexes if 0 < v < n]
        cts.sort(key=lambda t: (0 if re.search(r"enc|flag|cipher|ct|msg", t[1], re.I) else 1))
        c_desc = f"{cts[0][1]} in {cts[0][0]}" if cts else "the conforming plaintext"

        try:
            message = pkcs1.solve(n, R, (n.bit_length() + 7) // 8)
        except ValueError as e:                      # mpmath missing, or lattice too large
            store.event(cid, MODULE, f"lattice recovery unavailable: {e}")
            continue
        if message is None:
            store.event(cid, MODULE, f"lattice recovery over {len(R)} multipliers found no consistent plaintext")
            continue

        ev = [Evidence(pub_src, None, f"RSA public key, {n.bit_length()}-bit modulus, e = {e}"),
              Evidence(r_src, None, f"{r_name}: {len(R)} padding-conforming multipliers"),
              Evidence("recovered", None, message.decode("latin-1")[:120])]
        finding = Finding(
            rule="pkcs1_bleichenbacher",
            title="PKCS#1 v1.5 plaintext recovered from a padding oracle (static Bleichenbacher)",
            severity="high",
            description=(
                f"The challenge supplies a {n.bit_length()}-bit RSA key, a PKCS#1 v1.5 ciphertext ({c_desc}), "
                f"and {len(R)} multipliers that all pad-conform. Each multiplier r forces r*m mod n into the "
                f"conforming interval [2B, 3B), so the plaintext m is a hidden number fixed by those constraints. "
                f"Lattice reduction (LLL on a Boneh-Venkatesan / Kannan embedding) recovers m; stripping the "
                f"PKCS#1 v1.5 padding yields the message."
                + ("" if hint else " No PKCS#1 source was present; the structure alone identified the attack.")),
            evidence=ev, label="decrypted", confidence=0.95 if hint else 0.85,
            data={"modulus_bits": n.bit_length(), "multipliers": len(R)})
        fid = store.add_finding(cid, None, None, MODULE, VERSION, finding)
        store.add_fact(cid, None, MODULE, {"kind": "pkcs1_result", "rule": "pkcs1_bleichenbacher"})
        _write_message(store, cid, ws, message, fid, r_src)
        store.event(cid, MODULE, f"recovered {len(message)}-byte plaintext via {len(R)}-multiplier lattice")
        return 1
    return 0


def _write_message(store: Store, cid: int, ws: Workspace, message: bytes, finding_id: int, source: str) -> None:
    import hashlib
    sha = hashlib.sha256(message).hexdigest()
    if store.artifact_by_hash(cid, sha):
        return
    aid = store.add_artifact(
        challenge_id=cid, rel_path="pkcs1.plaintext", display_path=f"{source}#pkcs1.plaintext",
        stored_path="pending", size=len(message), sha256=sha, parent_id=None, parent_finding_id=finding_id,
        transformation="PKCS#1 v1.5 padding-oracle recovery", label="decrypted", depth=0,
        archive_depth=0, origin="derived")
    stored = ws.write_derived(aid, "pkcs1.plaintext", message)
    store.update_artifact(aid, stored_path=stored)

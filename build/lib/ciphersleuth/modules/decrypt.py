"""Key-assisted decryption (proposal section 07, stage 6).

Runs only when a candidate key has been found in the challenge. It never
searches for keys.
"""
from __future__ import annotations

import hashlib
import re
from typing import List, Optional, Tuple

from ..models import DerivedArtifact, Evidence, Finding, Result
from ..scoring import find_flags, printable_ratio
from .base import Module

try:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad
except ImportError:  # optional dependency
    AES = None


def _key_variants(kf, derivations) -> List[Tuple[bytes, str]]:
    v = str(kf.get("value", ""))
    raw = []
    if kf.get("encoding") == "hex" or re.fullmatch(r"(?:[0-9a-fA-F]{2}){16,32}", v):
        try:
            raw.append((bytes.fromhex(v), "hex"))
        except ValueError:
            pass
    raw.append((v.encode(), "text"))
    out = [(k, how) for k, how in raw if len(k) in (16, 24, 32)]
    for d in derivations:
        h = d.get("hash")
        if h in hashlib.algorithms_available:
            for k, how in raw:
                out.append((hashlib.new(h, k).digest()[:32], f"{h}({how})"))
    return out


class Decrypt(Module):
    name = "decrypt"
    core = False
    phases = ("assisted",)

    def accepts(self, a, ctx):
        if AES is None:
            return False, "pycryptodome not installed"
        if a.is_text:
            return False, "text content"
        if not ctx.candidate_keys:
            return False, "no candidate keys"
        if a.size < 16 or a.size > (8 << 20):
            return False, "size outside AES bounds"
        if not ctx.params.get("cipher_calls") and a.detected_type != "Binary data":
            return False, "no AES usage seen and content is a known format"
        return True, f"{len(ctx.candidate_keys)} candidate key(s) and binary ciphertext"

    def run(self, a, ctx):
        data = self.read(a)
        res = Result()
        modes = [m for m in (c.get("mode") for c in ctx.params.get("cipher_calls", [])) if m] or ["ECB", "CBC", "CTR"]
        ivs = [bytes.fromhex(f["value"]) for f in ctx.params.get("iv_values", []) if f.get("encoding") == "hex"]
        pattern = ctx.scope.get("flag_pattern")
        for kf in ctx.candidate_keys:
            for key, how in _key_variants(kf, ctx.params.get("key_derivations", [])):
                for mode in dict.fromkeys(modes):
                    for out, detail in self._attempt(data, key, mode, ivs):
                        text = out.decode("latin-1")
                        if printable_ratio(out) >= 0.95 or find_flags(text, pattern):
                            flags = find_flags(text, pattern)
                            idx = len(res.findings)
                            res.findings.append(Finding(
                                rule="aes_decrypt", title=f"AES-{mode} decryption succeeded",
                                severity="high" if flags else "medium",
                                description=f"Key {how} from {kf['path']}:{kf.get('line')} with {detail} produced "
                                            "readable output.",
                                evidence=[Evidence(a.display_path, None, text[:160])], label="decrypted",
                                confidence=0.95 if flags else 0.8,
                                data={"mode": mode, "key_fact": kf, "flags": flags}))
                            res.derived.append(DerivedArtifact(
                                name=f"{a.rel_path.rsplit('/', 1)[-1]}.aes.txt", content=out,
                                transformation=f"AES-{mode} decrypt with key {how} from {kf['path']}:{kf.get('line')}",
                                label="decrypted", finding_index=idx))
                            return res
        return res

    @staticmethod
    def _attempt(data: bytes, key: bytes, mode: str, ivs: List[bytes]):
        try:
            if mode == "ECB" and len(data) % 16 == 0:
                out = AES.new(key, AES.MODE_ECB).decrypt(data)
                yield _unpad(out), "ECB"
            elif mode == "CBC" and len(data) % 16 == 0:
                for iv in [i for i in ivs if len(i) == 16]:
                    yield _unpad(AES.new(key, AES.MODE_CBC, iv=iv).decrypt(data)), "supplied IV"
                if len(data) >= 32:
                    yield _unpad(AES.new(key, AES.MODE_CBC, iv=data[:16]).decrypt(data[16:])), "IV prefix"
            elif mode == "CTR":
                for nonce in [i for i in ivs if 0 < len(i) < 16]:
                    yield AES.new(key, AES.MODE_CTR, nonce=nonce).decrypt(data), f"{len(nonce)}-byte nonce"
        except ValueError:
            return


def _unpad(b: bytes) -> bytes:
    try:
        return unpad(b, 16)
    except ValueError:
        return b

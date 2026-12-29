"""7. XOR analysis: single-byte, known flag prefix, bounded repeating key."""
from __future__ import annotations

import re
from itertools import cycle
from typing import List, Optional, Tuple

from ..models import DerivedArtifact, Evidence, Finding, Result
from ..scoring import english_score, find_flags, printable_ratio
from .base import Module

MIN_BYTES = 12
MAX_BYTES = 1 << 20
MAX_KEY = 32
PREFIXES = [b"flag{", b"FLAG{", b"ctf{", b"CTF{", b"picoCTF{", b"HTB{", b"THM{", b"DUCTF{"]
SKIP_TYPES = ("Zip archive", "Gzip data", "Bzip2 data", "XZ data", "Tar archive", "7-Zip archive", "RAR archive",
              "PDF document", "PNG image", "JPEG image", "GIF image", "ELF executable", "Windows executable",
              "SQLite database", "Mach-O executable", "PCAP capture", "PCAPNG capture", "BMP image", "MP3 audio")


def xor(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ k for b, k in zip(data, cycle(key)))


def _hamming(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def _byte_score(chunk: bytes) -> float:
    s = 0.0
    for b in chunk:
        if b == 32:
            s += 2.0
        elif 97 <= b <= 122:
            s += 1.5 if chr(b) in "etaoinshr" else 1.0
        elif 65 <= b <= 90 or 48 <= b <= 57 or b in (95, 123, 125, 44, 46, 10):
            s += 0.6
        elif 33 <= b <= 126:
            s += 0.1
        else:
            s -= 3.0
    return s


def likely_keysizes(data: bytes, max_key: int) -> List[int]:
    scores = []
    for size in range(2, min(max_key, len(data) // 3) + 1):
        blocks = [data[i:i + size] for i in range(0, min(len(data), size * 8), size)]
        blocks = [b for b in blocks if len(b) == size]
        if len(blocks) < 3:
            continue
        pairs = list(zip(blocks, blocks[1:]))
        scores.append((sum(_hamming(x, y) for x, y in pairs) / len(pairs) / size, size))
    return [s for _, s in sorted(scores)[:3]]


def solve_repeating(data: bytes, size: int) -> bytes:
    key = bytearray()
    for i in range(size):
        col = data[i::size]
        key.append(max(range(256), key=lambda k: _byte_score(bytes(c ^ k for c in col))))
    return bytes(key)


def literal_prefix(pattern: Optional[str]) -> Optional[bytes]:
    if not pattern:
        return None
    m = re.match(r"\^?((?:[A-Za-z0-9_]|\\\{|\{)+)", pattern)
    if not m:
        return None
    lit = m.group(1).replace("\\{", "{")
    return lit.encode() if len(lit) >= 3 else None


class Xor(Module):
    name = "xor"
    phases = ("analyse", "assisted")

    def accepts(self, a, ctx):
        if a.is_text:
            return False, "text content: XOR output is binary"
        if a.detected_type in SKIP_TYPES:
            return False, f"{a.detected_type}: a known format, not XOR output"
        if a.size < MIN_BYTES:
            return False, f"only {a.size} bytes"
        if a.size > MAX_BYTES:
            return False, "larger than 1 MiB bound"
        if ctx.phase == "assisted" and not ctx.candidate_keys:
            return False, "no candidate keys to try"
        return True, f"{a.size} bytes of unrecognised binary"

    def run(self, a, ctx):
        data = self.read(a)
        pattern = ctx.scope.get("flag_pattern")
        res = Result()
        if ctx.phase == "assisted":
            for kf in ctx.candidate_keys:
                for key in _key_bytes(kf):
                    out = xor(data, key)
                    if self._acceptable(out, pattern, 0.5):
                        self._emit(a, res, "known key", key, out, pattern, "decrypted", kf)
                        return res
            return res

        # Single byte.
        best: Optional[Tuple[float, int, bytes]] = None
        for k in range(1, 256):
            out = bytes(b ^ k for b in data)
            if printable_ratio(out) < 0.97:
                continue
            sc = english_score(out.decode("latin-1"))
            flagged = bool(find_flags(out.decode("latin-1"), pattern))
            rank = sc + (1.0 if flagged else 0.0)
            if best is None or rank > best[0]:
                best = (rank, k, out)
        if best and (best[0] >= 1.0 or best[0] >= 0.6):
            self._emit(a, res, "single-byte", bytes([best[1]]), best[2], pattern, "candidate_plaintext", None)
            return res

        # Known flag prefix: the key's first bytes fall out of the plaintext.
        prefixes = ([literal_prefix(pattern)] if literal_prefix(pattern) else []) + PREFIXES
        for prefix in prefixes:
            for size in range(1, len(prefix) + 1):
                key = xor(data[:size], prefix[:size])
                out = xor(data, key)
                if out.startswith(prefix) and printable_ratio(out) >= 0.97 and find_flags(out.decode("latin-1"), pattern):
                    self._emit(a, res, f"known prefix {prefix.decode()!r}", key, out, pattern, "candidate_plaintext", None)
                    return res

        # Repeating key.
        if len(data) >= 48:
            for size in likely_keysizes(data, MAX_KEY):
                key = solve_repeating(data, size)
                out = xor(data, key)
                if self._acceptable(out, pattern, 0.6):
                    self._emit(a, res, "repeating-key", key, out, pattern, "candidate_plaintext", None)
                    return res
        return res

    @staticmethod
    def _acceptable(out: bytes, pattern, threshold: float) -> bool:
        if printable_ratio(out) < 0.97:
            return False
        text = out.decode("latin-1")
        return bool(find_flags(text, pattern)) or english_score(text) >= threshold

    def _emit(self, a, res, method, key, out, pattern, label, key_fact):
        text = out.decode("latin-1")
        flags = find_flags(text, pattern)
        score = english_score(text)
        shown = key.decode("latin-1") if printable_ratio(key) == 1.0 else key.hex()
        source = f" from {key_fact['path']}:{key_fact.get('line')}" if key_fact else ""
        idx = len(res.findings)
        res.findings.append(Finding(
            rule=f"xor_{method.split()[0].replace('-', '_')}",
            title=f"XOR ({method}) with key {shown!r} gives {'a flag-shaped string' if flags else 'readable text'}",
            severity="high" if flags else "medium",
            description=(f"XOR with the key{source} produces readable output." if label == "decrypted" else
                         f"Best {method} XOR candidate scores {score:.2f} for English. A high score is not proof."),
            evidence=[Evidence(a.display_path, None, text[:160])], label=label,
            confidence=0.9 if flags else min(0.8, score),
            data={"method": method, "key_hex": key.hex(), "english_score": score, "flags": flags,
                  **({"key_fact": key_fact} if key_fact else {})}))
        res.derived.append(DerivedArtifact(
            name=f"{a.rel_path.rsplit('/', 1)[-1]}.xor.txt", content=out,
            transformation=f"XOR ({method}) with key {key.hex()}{source} applied to {a.display_path}",
            label=label, finding_index=idx))


def _key_bytes(kf) -> List[bytes]:
    v = str(kf.get("value", ""))
    out = []
    if kf.get("encoding") == "hex" or re.fullmatch(r"(?:[0-9a-fA-F]{2})+", v):
        try:
            out.append(bytes.fromhex(v))
        except ValueError:
            pass
    if v:
        out.append(v.encode())
    return [k for k in out if 1 <= len(k) <= 256]

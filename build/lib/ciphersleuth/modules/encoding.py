"""5. Encoding detection: reversible text representations, validated by structure."""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import urllib.parse
from typing import Callable, List, Optional, Tuple

from ..models import DerivedArtifact, Evidence, Finding, Result
from ..scoring import printable_ratio
from .base import Module
from .identify import detect_binary

MAX_TOKENS = 40
MAX_FINDINGS = 10


def _b64(s: str) -> bytes:
    s = re.sub(r"\s+", "", s)
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s, validate=True)


def _b64url(s: str) -> bytes:
    s = re.sub(r"\s+", "", s)
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def _b32(s: str) -> bytes:
    s = re.sub(r"\s+", "", s).upper()
    s += "=" * (-len(s) % 8)
    return base64.b32decode(s)


def _hex(s: str) -> bytes:
    return binascii.unhexlify(re.sub(r"[\s:]|0x|\\x", "", s))


def _bin(s: str) -> bytes:
    bits = re.sub(r"\s+", "", s)
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) - len(bits) % 8, 8))


def _dec(s: str) -> bytes:
    return bytes(int(x) for x in re.findall(r"\d+", s))


def _url(s: str) -> bytes:
    return urllib.parse.unquote_to_bytes(s)


def _b85(s: str) -> bytes:
    inner = s.strip()
    if inner.startswith("<~") and inner.endswith("~>"):
        return base64.a85decode(inner, adobe=True)
    return base64.b85decode(inner)


def _escapes(s: str) -> bytes:
    return codecs.escape_decode(s.encode())[0]


# (name, token regex, decoder, extra check)
DETECTORS: List[Tuple[str, re.Pattern, Callable[[str], bytes], Callable[[str], bool]]] = [
    ("hex", re.compile(r"(?<![0-9A-Za-z])(?:0x)?(?:[0-9a-fA-F]{2}[\s:]?){8,}(?![0-9A-Za-z])"), _hex,
     lambda t: bool(re.search(r"[a-fA-F]", t)) and bool(re.search(r"\d", t))),
    ("hex escapes", re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}"), _hex, lambda t: True),
    ("binary", re.compile(r"(?<![0-9])(?:[01]{8}[\s]?){4,}(?![0-9])"), _bin, lambda t: True),
    ("decimal bytes", re.compile(r"(?<![\d.])(?:(?:3[2-9]|[4-9]\d|1[01]\d|12[0-6])[\s,]+){5,}(?:3[2-9]|[4-9]\d|1[01]\d|12[0-6])(?![\d.])"),
     _dec, lambda t: True),
    ("base32", re.compile(r"(?<![A-Za-z0-9])[A-Z2-7]{16,}={0,6}(?![A-Za-z0-9])"), _b32,
     lambda t: bool(re.search(r"[2-7]", t)) or t.endswith("=")),
    ("base64", re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])"), _b64,
     lambda t: bool(re.search(r"[a-z]", t)) and bool(re.search(r"[A-Z]", t))),
    ("base64url", re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{20,}={0,2}(?![A-Za-z0-9_=-])"), _b64url,
     lambda t: ("-" in t or "_" in t) and bool(re.search(r"[a-z]", t)) and bool(re.search(r"[A-Z]", t))),
    ("ascii85", re.compile(r"<~[\x21-\x75\s]{10,}~>"), _b85, lambda t: True),
    ("URL encoding", re.compile(r"(?:[^\s%]*%[0-9A-Fa-f]{2}){4,}[^\s%]*"), _url, lambda t: True),
]


def valid_output(data: bytes) -> Optional[str]:
    """Why decoded bytes look meaningful, or None."""
    if len(data) < 4:
        return None
    magic = detect_binary(data[:512])
    if magic:
        return magic[0]
    if printable_ratio(data) >= 0.95 and len(data.strip()) >= 4:
        return "printable text"
    return None


class Encoding(Module):
    name = "encoding"

    def accepts(self, a, ctx):
        if not a.is_text:
            return False, "binary content: not a text encoding"
        if a.size < 8:
            return False, "too short to hold an encoding"
        return True, "text may contain encoded runs"

    def run(self, a, ctx):
        text = self.read_text(a, 4 << 20)
        res = Result()
        seen = set()
        whole = text.strip()
        candidates: List[Tuple[str, str, int]] = []
        for name, rx, _, check in DETECTORS:
            for m in rx.finditer(text):
                tok = m.group(0).strip()
                if tok in seen or not check(tok):
                    continue
                seen.add(tok)
                line = text.count("\n", 0, m.start()) + 1
                candidates.append((name, tok, line))
                if len(candidates) >= MAX_TOKENS:
                    break
        # Prefer whole-content matches, then longer tokens.
        candidates.sort(key=lambda c: (c[1] != whole, -len(c[1])))
        decoders = {n: d for n, _, d, _ in DETECTORS}
        produced = set()
        for name, tok, line in candidates:
            if len(res.findings) >= MAX_FINDINGS:
                break
            try:
                out = decoders[name](tok)
            except Exception:
                continue
            why = valid_output(out)
            if not why or out in produced or out.strip() == tok.encode():
                continue
            produced.add(out)
            preview = out[:120].decode("utf-8", "replace") if why == "printable text" else out[:16].hex(" ")
            idx = len(res.findings)
            res.findings.append(Finding(
                rule=f"encoding_{name.replace(' ', '_')}",
                title=f"{name[0].upper() + name[1:]} decodes to {why}",
                severity="low",
                description=f"A {len(tok)}-character {name} run decodes to {len(out)} bytes of {why}.",
                evidence=[Evidence(a.display_path, line, (tok[:80] + ("…" if len(tok) > 80 else ""))),
                          Evidence("decoded", None, preview)],
                label="decoded", confidence=0.85 if why != "printable text" or len(out) >= 12 else 0.6))
            res.derived.append(DerivedArtifact(
                name=f"{a.rel_path.rsplit('/', 1)[-1]}.{name.replace(' ', '_')}.bin" if why != "printable text"
                else f"{a.rel_path.rsplit('/', 1)[-1]}.{name.replace(' ', '_')}.txt",
                content=out, transformation=f"{name} decode of {a.display_path}:{line}", label="decoded",
                finding_index=idx))
        return res

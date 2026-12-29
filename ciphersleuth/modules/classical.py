"""6. Classical cryptanalysis: Caesar/ROT, ROT47, Atbash and Vigenère.

Statistical results are labelled candidate_plaintext. Decryption with a key
found elsewhere in the challenge is labelled decrypted.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from ..models import DerivedArtifact, Evidence, Finding, Result
from ..scoring import ENGLISH_FREQ, english_score, find_flags, index_of_coincidence
from .base import Module

A = ord("a")
_EXP = [ENGLISH_FREQ[chr(A + i)] / 100 for i in range(26)]
MIN_LETTERS = 12
VIG_MIN_LETTERS = 40
ACCEPT = 0.6


def shift_text(text: str, shift: int) -> str:
    out = []
    for c in text:
        if "a" <= c <= "z":
            out.append(chr((ord(c) - A - shift) % 26 + A))
        elif "A" <= c <= "Z":
            out.append(chr((ord(c) - 65 - shift) % 26 + 65))
        else:
            out.append(c)
    return "".join(out)


def rot47(text: str) -> str:
    return "".join(chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c for c in text)


def atbash(text: str) -> str:
    out = []
    for c in text:
        if "a" <= c <= "z":
            out.append(chr(A + 25 - (ord(c) - A)))
        elif "A" <= c <= "Z":
            out.append(chr(65 + 25 - (ord(c) - 65)))
        else:
            out.append(c)
    return "".join(out)


def vigenere_decrypt(text: str, key: str) -> str:
    shifts = [ord(k) - A for k in key.lower() if "a" <= k <= "z"]
    if not shifts:
        return text
    out, i = [], 0
    for c in text:
        if c.isascii() and c.isalpha():
            out.append(shift_text(c, shifts[i % len(shifts)]))
            i += 1
        else:
            out.append(c)
    return "".join(out)


def _chi_shift(column: str) -> int:
    n = len(column)
    counts = [0] * 26
    for c in column:
        counts[ord(c) - A] += 1
    best, best_chi = 0, float("inf")
    for s in range(26):
        chi = sum((counts[(i + s) % 26] - n * _EXP[i]) ** 2 / (n * _EXP[i]) for i in range(26))
        if chi < best_chi:
            best, best_chi = s, chi
    return best


def _reduce_key(key: str) -> str:
    for size in range(1, len(key)):
        if len(key) % size == 0 and key[:size] * (len(key) // size) == key:
            return key[:size]
    return key


def vigenere_solve(text: str, max_len: int = 20) -> List[Tuple[str, str, float]]:
    """Return (key, plaintext, mean column IoC) for the most likely key lengths."""
    letters = "".join(c for c in text.lower() if "a" <= c <= "z")
    n = len(letters)
    if n < VIG_MIN_LETTERS:
        return []
    scored = []
    for length in range(2, min(max_len, n // 5) + 1):
        cols = [letters[i::length] for i in range(length)]
        scored.append((sum(index_of_coincidence(c) for c in cols) / length, length))
    if not scored:
        return []
    likely = [l for ioc, l in sorted(scored, key=lambda x: x[1]) if ioc >= 0.058][:2]
    likely += [l for _, l in sorted(scored, reverse=True)[:2] if l not in likely]
    out = []
    for length in likely:
        key = "".join(chr(A + _chi_shift(letters[i::length])) for i in range(length))
        key = _reduce_key(key)
        ioc = dict((l, i) for i, l in scored).get(length, 0.0)
        out.append((key, vigenere_decrypt(text, key), ioc))
    return out


def _segment(text: str) -> str:
    return text if len(text) <= 20000 else text[:20000]


class Classical(Module):
    name = "classical"
    phases = ("analyse", "assisted")

    def accepts(self, a, ctx):
        if not a.is_text:
            return False, "binary content: classical ciphers act on text"
        if a.detected_type.startswith(("Python source", "JavaScript", "C ", "Go ", "Rust ", "Shell", "Sage", "JSON", "PEM")):
            return False, f"{a.detected_type}: not ciphertext"
        if any(f.get("kind") == "assignment" for f in ctx.artifact_facts):
            return False, "structured literal data, not prose ciphertext"
        text = self.read_text(a, 65536)
        letters = sum(1 for c in text if c.isascii() and c.isalpha())
        visible = sum(1 for c in text if not c.isspace())
        if letters < MIN_LETTERS:
            return False, f"only {letters} letters"
        if visible and letters / visible < 0.5:
            return False, "mostly non-letters"
        if ctx.phase == "assisted" and not ctx.candidate_keys:
            return False, "no candidate keys to try"
        return True, f"{letters} letters of text"

    def run(self, a, ctx):
        text = _segment(self.read_text(a))
        pattern = ctx.scope.get("flag_pattern")
        res = Result()
        base_score = english_score(text)
        base_flags = set(find_flags(text, pattern))
        res.facts.append({"kind": "text_stats", "english_score": base_score,
                          "ioc": round(index_of_coincidence("".join(c for c in text.lower() if "a" <= c <= "z")), 4)})

        if ctx.phase == "assisted":
            self._known_keys(a, ctx, text, base_score, base_flags, pattern, res)
            return res

        tries: List[Tuple[str, str, str]] = []  # (method, key, plaintext)
        for s in range(1, 26):
            tries.append(("Caesar" if s != 13 else "ROT13", str(s), shift_text(text, s)))
        tries.append(("ROT47", "", rot47(text)))
        tries.append(("Atbash", "", atbash(text)))
        best = self._best(tries, base_score, base_flags, pattern)
        if not best:
            for key, plain, ioc in vigenere_solve(text):
                if len(key) > 1:
                    tries.append(("Vigenère", key, plain))
            best = self._best(tries, base_score, base_flags, pattern)
        if best:
            method, key, plain, score, flags = best
            self._emit(a, res, method, key, plain, score, flags, "candidate_plaintext", None)
        return res

    @staticmethod
    def _best(tries, base_score, base_flags, pattern):
        best = None
        for method, key, plain in tries:
            score = english_score(plain)
            flags = [f for f in find_flags(plain, pattern) if f not in base_flags]
            ok = flags or (score >= ACCEPT and score - base_score >= 0.2)
            if ok and (best is None or (bool(flags), score) > (bool(best[4]), best[3])):
                best = (method, key, plain, score, flags)
        return best

    def _known_keys(self, a, ctx, text, base_score, base_flags, pattern, res):
        for kf in ctx.candidate_keys:
            key = re.sub(r"[^A-Za-z]", "", str(kf.get("value", "")))
            if len(key) < 2 or kf.get("encoding") == "hex":
                continue
            plain = vigenere_decrypt(text, key)
            score = english_score(plain)
            flags = [f for f in find_flags(plain, pattern) if f not in base_flags]
            if flags or (score >= 0.55 and score - base_score >= 0.15):
                self._emit(a, res, "Vigenère", key, plain, score, flags, "decrypted", kf)
                return

    def _emit(self, a, res, method, key, plain, score, flags, label, key_fact):
        keytxt = f" with key {key!r}" if key and method not in ("Caesar", "ROT13") else (f" shift {key}" if key else "")
        source = f" from {key_fact['path']}:{key_fact.get('line')}" if key_fact else ""
        idx = len(res.findings)
        res.findings.append(Finding(
            rule=f"classical_{method.lower().replace('è', 'e').replace('ö', 'o')}",
            title=f"{method}{keytxt} gives {'a flag-shaped string' if flags else 'English-like text'}",
            severity="high" if flags else "medium",
            description=(f"Decrypting with the {method} key{source} produces readable output."
                         if label == "decrypted" else
                         f"{method}{keytxt} scores {score:.2f} for English (heuristic, not proof)."),
            evidence=[Evidence(a.display_path, 1, plain[:160])],
            label=label, confidence=0.9 if flags else min(0.85, score),
            data={"method": method, "key": key, "english_score": score, "flags": flags,
                  **({"key_fact": key_fact} if key_fact else {})}))
        res.derived.append(DerivedArtifact(
            name=f"{a.rel_path.rsplit('/', 1)[-1]}.{method.lower()[:8]}.txt", content=plain.encode(),
            transformation=f"{method}{keytxt}{source} applied to {a.display_path}", label=label,
            finding_index=idx))

"""Language and structure heuristics.

Scores are heuristics between 0 and 1, not probabilities. A high score never
proves a plaintext is correct.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from typing import Iterable, List, Optional, Pattern

ENGLISH_FREQ = {
    "a": 8.167, "b": 1.492, "c": 2.782, "d": 4.253, "e": 12.702, "f": 2.228, "g": 2.015,
    "h": 6.094, "i": 6.966, "j": 0.153, "k": 0.772, "l": 4.025, "m": 2.406, "n": 6.749,
    "o": 7.507, "p": 1.929, "q": 0.095, "r": 5.987, "s": 6.327, "t": 9.056, "u": 2.758,
    "v": 0.978, "w": 2.360, "x": 0.150, "y": 1.974, "z": 0.074,
}
_EXP = {k: v / 100 for k, v in ENGLISH_FREQ.items()}

COMMON_WORDS = set("""
the be to of and a in that have i it for not on with he as you do at this but his by from they we
say her she or an will my one all would there their what so up out if about who get which go me when
make can like time no just him know take people into year your good some could them see other than
then now look only come its over think also back after use two how our work first well way even new
want because any these give day most us is are was were been has had did key flag secret message
password hidden find here text cipher code clue note vault agent layer layers deep door open answer
solve solution plain word words where why very more much many must should may might each every send
sent read write found keep under above near far right left there part this those him her yes ctf
challenge welcome congratulations correct well done nice great hello world attack dawn meet
""".split())

COMMON_BIGRAMS = set("th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce".split())

# Common CTF prefixes. Supply a pattern for other events.
DEFAULT_FLAG_PATTERN = r"(?:[Ff][Ll][Aa][Gg]|[A-Za-z0-9]{0,12}[Cc][Tt][Ff]|[Cc]rypto|HTB|THM)\{[^\s{}]{3,200}\}"


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    ok = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return ok / len(data)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def letter_chi(text: str) -> Optional[float]:
    """Chi-square per letter against English frequencies (lower is better)."""
    letters = [c for c in text.lower() if "a" <= c <= "z"]
    n = len(letters)
    if n < 8:
        return None
    counts = Counter(letters)
    return sum((counts.get(ch, 0) / n - p) ** 2 / p for ch, p in _EXP.items())


def index_of_coincidence(letters: str) -> float:
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def english_score(text: str) -> float:
    """0..1: how much text resembles English prose (or a flag made of words)."""
    if not text:
        return 0.0
    raw = text.encode("utf-8", "replace")
    pr = printable_ratio(raw)
    if pr < 0.85:
        return round(pr * 0.2, 3)
    chi = letter_chi(text)
    letters = sum(1 for c in text if c.isalpha())
    if chi is None or letters / max(len(text), 1) < 0.4:
        return round(0.2 * pr, 3)
    s_freq = max(0.0, 1.0 - chi / 0.9)
    words = re.findall(r"[a-z]+", text.lower().replace("_", " "))
    long_words = [w for w in words if len(w) >= 2]
    s_words = (sum(1 for w in long_words if w in COMMON_WORDS) / len(long_words)) if long_words else 0.0
    lowered = re.sub(r"[^a-z]", "", text.lower())
    pairs = [lowered[i:i + 2] for i in range(len(lowered) - 1)]
    s_bigram = (sum(1 for p in pairs if p in COMMON_BIGRAMS) / len(pairs)) / 0.45 if pairs else 0.0
    s_bigram = min(1.0, s_bigram)
    score = 0.35 * s_freq + 0.35 * min(1.0, s_words * 1.6) + 0.2 * s_bigram + 0.1 * pr
    return round(min(1.0, score), 3)


def looks_like_english(text: str, threshold: float = 0.6) -> bool:
    return english_score(text) >= threshold


def compile_flag_pattern(pattern: Optional[str]) -> Pattern:
    return re.compile(pattern or DEFAULT_FLAG_PATTERN)


def find_flags(text: str, pattern: Optional[str] = None) -> List[str]:
    rx = compile_flag_pattern(pattern)
    return [m.group(0) for m in rx.finditer(text)]


def top(items: Iterable, key, n: int) -> list:
    return sorted(items, key=key, reverse=True)[:n]

"""3. Content extraction: printable strings, literal assignments, key=value leads."""
from __future__ import annotations

import ast
import re
from typing import Any, Dict, List, Tuple

from ..config import MAX_PARSE_BYTES
from ..models import DerivedArtifact, Evidence, Finding, Result
from .base import Module

ASSIGN_RX = re.compile(r"^\s*([A-Za-z_]\w{0,63})\s*=\s*(.+?)\s*$")
KEY_RX = re.compile(
    r"^\s*(?:the\s+)?(key|password|passphrase|pass|secret|pwd|xor[_ ]?key|vigen[eè]re[_ ]?key|aes[_ ]?key|iv|nonce)"
    r"\s*(?:is)?\s*[:=]\s*[\"']?([^\s\"']{2,128})[\"']?\s*$", re.I)
KEY_NAMES = {"key", "password", "passphrase", "secret", "pwd", "xor_key", "xorkey", "aes_key", "vigenere_key"}
STRINGS_MIN = 6
MAX_STRINGS = 5000


def printable_strings(data: bytes, min_len: int = STRINGS_MIN) -> List[Tuple[int, str]]:
    out = []
    for m in re.finditer(rb"[\x20-\x7e\t]{%d,}" % min_len, data):
        out.append((m.start(), m.group(0).decode("ascii")))
        if len(out) >= MAX_STRINGS:
            break
    return out


def describe(value: Any) -> Tuple[str, Dict[str, Any]]:
    """Short human description plus structured facts for a parsed literal."""
    if isinstance(value, bool):
        return "boolean", {"value_type": "bool"}
    if isinstance(value, int):
        return f"{value.bit_length()}-bit integer", {"value_type": "int", "bits": value.bit_length(),
                                                       **({"value": str(value)} if value.bit_length() <= 8192 else {})}
    if isinstance(value, (bytes, bytearray)):
        info: Dict[str, Any] = {"value_type": "bytes", "length": len(value)}
        if len(value) <= 64:
            info["hex"] = bytes(value).hex()
        return f"{len(value)} bytes", info
    if isinstance(value, str):
        info = {"value_type": "str", "length": len(value)}
        if len(value) <= 256:
            info["value"] = value
        return f"string, {len(value)} chars", info
    if isinstance(value, (list, tuple)):
        n = len(value)
        info = {"value_type": "list", "length": n}
        if n and all(isinstance(v, (list, tuple)) for v in value):
            widths = {len(v) for v in value}
            inner = [x for v in value for x in v]
            kind = {2: "pairs", 3: "triples"}.get(widths.pop(), "tuples") if len(widths) == 1 else "tuples"
            desc = f"{n} {kind}"
            if inner and all(isinstance(x, int) for x in inner):
                bits = max(x.bit_length() for x in inner)
                desc += f", {bits}-bit integers"
                info["max_bits"] = bits
            return desc, info
        if n and all(isinstance(v, int) for v in value):
            return f"{n} integers", info
        if n and all(isinstance(v, (bytes, str)) for v in value):
            return f"{n} strings", info
        return f"{n} items", info
    if isinstance(value, dict):
        return f"dict, {len(value)} keys", {"value_type": "dict", "length": len(value)}
    return type(value).__name__, {"value_type": type(value).__name__}


class Strings(Module):
    name = "strings"

    def accepts(self, a, ctx):
        if a.size == 0:
            return False, "empty file"
        if a.is_text:
            return True, "text: literal assignments and key=value leads"
        if a.detected_type in ("Zip archive", "Gzip data", "Bzip2 data", "XZ data", "Tar archive", "7-Zip archive"):
            return False, "archive: listed by the archive module instead"
        if a.origin == "derived" and a.size < 64:
            return False, "short derived bytes: no strings to extract"
        return True, "binary: printable strings"

    def run(self, a, ctx):
        if a.is_text:
            return self._text(a)
        return self._binary(a)

    def _binary(self, a):
        data = self.read(a, 32 << 20)
        found = printable_strings(data)
        res = Result(facts=[{"kind": "strings_count", "count": len(found), "min_len": STRINGS_MIN}])
        if found:
            body = "\n".join(s for _, s in found).encode()
            res.derived.append(DerivedArtifact(
                name=f"{a.rel_path.rsplit('/', 1)[-1]}.strings.txt", content=body,
                transformation=f"printable strings, min length {STRINGS_MIN} ({len(found)} found)",
                label="decoded"))
        return res

    def _text(self, a):
        res = Result()
        if a.detected_type.startswith(("Python source", "JavaScript", "C ", "Go ", "Rust ", "Shell", "Sage")):
            res.not_applicable = "source file: handled by script-inspect"
            return res
        raw = self.read(a, MAX_PARSE_BYTES + 1)
        if len(raw) > MAX_PARSE_BYTES:
            res.errors.append("file larger than parse limit; literal parsing skipped")
            return res
        text = raw.decode("utf-8", "replace")
        lines = text.splitlines()
        nonempty = [l for l in lines if l.strip()]
        parsed = []
        for i, line in enumerate(lines, 1):
            m = ASSIGN_RX.match(line)
            if m:
                try:
                    value = ast.literal_eval(m.group(2))
                except (ValueError, SyntaxError, MemoryError, RecursionError, TypeError):
                    value = None
                    if not m.group(2)[:1].isdigit() and len(m.group(2)) <= 256:
                        # Unquoted value: keep as a plain string assignment.
                        value = m.group(2)
                if value is not None:
                    parsed.append((i, m.group(1), value))
            k = KEY_RX.match(line)
            if k:
                name, value = k.group(1).lower().replace(" ", "_"), k.group(2)
                fact_kind = "iv_value" if name in ("iv", "nonce") else "candidate_key"
                res.facts.append({"kind": fact_kind, "name": name, "value": value,
                                  "path": a.display_path, "line": i})
                if fact_kind == "candidate_key":
                    res.findings.append(Finding(
                        rule="key_value", title=f"Possible {name} in {a.rel_path.rsplit('/', 1)[-1]}",
                        severity="low",
                        description="A line labels a value as a key or password. It may decrypt another artifact; "
                                    "correlation will try it where it fits.",
                        evidence=[Evidence(a.display_path, i, line.strip()[:200])], confidence=0.7))

        structured = [p for p in parsed if not isinstance(p[2], str) or p[1].lower() in KEY_NAMES or len(p[2]) >= 16]
        if structured and len(parsed) >= max(1, len(nonempty) // 2):
            ev, names = [], []
            width = max(len(n) for _, n, _ in parsed)
            for line_no, name, value in parsed:
                desc, info = describe(value)
                names.append(f"{name} ({desc.split(',')[0]})")
                ev.append(Evidence(a.display_path, line_no, f"{name.ljust(width)} = {desc}"))
                res.facts.append({"kind": "assignment", "name": name, "line": line_no,
                                  "path": a.display_path, **info})
                if name.lower() in KEY_NAMES and isinstance(value, (str, bytes)):
                    res.facts.append({"kind": "candidate_key", "name": name.lower(),
                                      "value": value if isinstance(value, str) else value.hex(),
                                      "encoding": "text" if isinstance(value, str) else "hex",
                                      "path": a.display_path, "line": line_no})
                if name.lower() in ("iv", "nonce") and isinstance(value, bytes):
                    res.facts.append({"kind": "iv_value", "name": name.lower(), "value": value.hex(),
                                      "encoding": "hex", "path": a.display_path, "line": line_no})
                if isinstance(value, (bytes, bytearray)) and len(value) >= 16:
                    res.derived.append(DerivedArtifact(
                        name=f"{name}.bin", content=bytes(value),
                        transformation=f"Python bytes literal `{name}` from {a.display_path}:{line_no}",
                        label="decoded"))
                elif isinstance(value, str) and len(value) >= 16 and name.lower() not in KEY_NAMES:
                    res.derived.append(DerivedArtifact(
                        name=f"{name}.txt", content=value.encode("utf-8", "replace"),
                        transformation=f"Python string literal `{name}` from {a.display_path}:{line_no}",
                        label="decoded"))
            n = len(parsed)
            res.findings.append(Finding(
                rule="python_repr",
                title="Parsed " + ", ".join(names),
                severity="info",
                description=f"{_count_word(n)} assignment{'s' if n != 1 else ''} recovered from the output file "
                            "as Python literals.",
                evidence=ev, confidence=0.99))
        return res


def _count_word(n: int) -> str:
    words = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten"]
    return words[n] if n < len(words) else str(n)

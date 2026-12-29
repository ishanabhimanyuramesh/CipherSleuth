"""8. Cryptographic script inspection (static only; supplied code is never run)."""
from __future__ import annotations

import ast
import re
from typing import Dict, Iterable, List, Optional, Set, Tuple

from ..config import MAX_PARSE_BYTES
from ..models import Evidence, Finding, Result
from .base import Module

HASHES = {"sha256", "sha1", "md5", "sha512", "sha384", "sha224", "sha3_256", "blake2b", "blake2s"}
INVERSE_FUNCS = {"inverse", "invert", "mod_inverse", "modinv", "inverse_mod"}
CIPHER_NEW = {"AES", "DES", "DES3", "ChaCha20", "Salsa20", "Blowfish", "ARC4", "CAST"}
KEY_NAMES = re.compile(r"^(key|secret|password|passphrase|aes_key|xor_key|enc_key|k3y)$", re.I)
FAMILY_WORDS = {
    "vigenere": "Vigenère", "vigenère": "Vigenère", "caesar": "Caesar", "rot13": "ROT13", "rot47": "ROT47",
    "atbash": "Atbash", "affine": "Affine", "substitution": "Substitution", "playfair": "Playfair",
    "railfence": "Rail fence", "rail_fence": "Rail fence", "xor": "XOR",
}


def _names(node: ast.AST) -> Set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _call_name(node.value) if isinstance(node.value, (ast.Name, ast.Attribute, ast.Call)) else ""
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _target_key(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return None


def _refs(node: ast.AST, key: str) -> bool:
    for n in ast.walk(node):
        if _target_key(n) == key:
            return True
    return False


def _is_neg_one(node: ast.AST) -> bool:
    return (isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub)
            and isinstance(node.operand, ast.Constant) and node.operand.value == 1) or \
           (isinstance(node, ast.Constant) and node.value == -1)


class PySource:
    def __init__(self, text: str, path: str):
        self.text = text
        self.path = path
        self.lines = text.splitlines()
        self.tree = ast.parse(text)
        self.parent: Dict[ast.AST, ast.AST] = {}
        for p in ast.walk(self.tree):
            for c in ast.iter_child_nodes(p):
                self.parent[c] = p
        self.funcs: Dict[str, ast.FunctionDef] = {}
        self.classes: Dict[str, ast.ClassDef] = {}
        for n in ast.walk(self.tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.funcs.setdefault(n.name, n)
            elif isinstance(n, ast.ClassDef):
                self.classes.setdefault(n.name, n)

    def ev(self, node_or_line, note: str = "") -> Evidence:
        line = node_or_line if isinstance(node_or_line, int) else node_or_line.lineno
        src = self.lines[line - 1].rstrip() if 0 < line <= len(self.lines) else ""
        return Evidence(self.path, line, (src.strip() if not note else note)[:200])

    def enclosing(self, node: ast.AST, kinds=(ast.FunctionDef, ast.AsyncFunctionDef)) -> Optional[ast.AST]:
        while node in self.parent:
            node = self.parent[node]
            if isinstance(node, kinds):
                return node
        return None

    def assignments(self, name: str, before: Optional[int] = None) -> List[ast.Assign]:
        out = []
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Assign) and any(_target_key(t) == name for t in n.targets):
                if before is None or n.lineno <= before:
                    out.append(n)
        return sorted(out, key=lambda n: n.lineno)

    def calls(self) -> Iterable[ast.Call]:
        return (n for n in ast.walk(self.tree) if isinstance(n, ast.Call))


# ---------------------------------------------------------------- rules ---

def rule_lcg_nonce(src: PySource) -> List[Finding]:
    """A linear congruential state update whose output reaches a modular inverse."""
    updates = []
    for n in ast.walk(src.tree):
        if isinstance(n, ast.Return) and n.value is not None:
            # Stateless form: def step(x): return (a * x + b) % m
            func = src.enclosing(n)
            params = [a.arg for a in func.args.args] if func is not None else []
            val = n.value
            if isinstance(val, ast.BinOp) and isinstance(val.op, (ast.Mod, ast.BitAnd)):
                mults = [m for m in ast.walk(val.left) if isinstance(m, ast.BinOp) and isinstance(m.op, ast.Mult)]
                adds = [m for m in ast.walk(val.left) if isinstance(m, ast.BinOp) and isinstance(m.op, ast.Add)]
                hit = next((p for p in params if any(_refs(m, p) for m in mults)), None)
                if hit and adds:
                    updates.append((n, hit))
            continue
        if isinstance(n, (ast.Assign, ast.AugAssign)):
            target = n.targets[0] if isinstance(n, ast.Assign) else n.target
            key = _target_key(target)
            val = n.value
            if not key or not isinstance(val, ast.BinOp) or not isinstance(val.op, (ast.Mod, ast.BitAnd)):
                continue
            mults = [m for m in ast.walk(val.left) if isinstance(m, ast.BinOp) and isinstance(m.op, ast.Mult)]
            adds = [m for m in ast.walk(val.left) if isinstance(m, ast.BinOp) and isinstance(m.op, ast.Add)]
            if any(_refs(m, key) for m in mults) and adds:
                updates.append((n, key))
    findings = []
    for upd, key in updates:
        func = src.enclosing(upd)
        cls = src.enclosing(upd, (ast.ClassDef,))
        gen_name = cls.name if cls is not None else (func.name if func is not None else None)
        def_node = cls if cls is not None else func
        producers, tainted = [], set()
        if gen_name:
            for a in ast.walk(src.tree):
                if isinstance(a, ast.Assign) and isinstance(a.value, ast.Call) and _call_name(a.value) == gen_name:
                    for t in a.targets:
                        if isinstance(t, ast.Name):
                            tainted.add(t.id)
                            producers.append(a)
        values = _flow(src, tainted, gen_name)
        sink = _inverse_sink(src, values)
        evidence = []
        if def_node is not None:
            evidence.append(src.ev(def_node))
        evidence.append(src.ev(upd))
        evidence += [src.ev(p) for p in producers[:2]]
        if sink:
            sink_func, sink_node, arg_line = sink
            ecdsa = bool(re.search(r"sign", sink_func or "", re.I)) or "secp" in src.text or ".x" in src.text
            what = "signature nonce" if ecdsa else "value that is inverted modulo a prime"
            prod_line = producers[0].lineno if producers else upd.lineno
            findings.append(Finding(
                rule="weak_rng_nonce", title="Nonces generated by an LCG, not a CSPRNG", severity="high",
                description=(f"Each {what} comes from a linear congruential generator seeded once "
                             f"({src.path}:{prod_line}). Successive nonces are algebraically related, which is a "
                             f"known {'ECDSA ' if ecdsa else ''}private-key recovery route. Not exploited by this tool."),
                evidence=evidence, confidence=0.9,
                data={"generator": gen_name, "state": key, "sink": sink_func, "sink_line": sink_node.lineno,
                      "flow_line": arg_line}))
        else:
            findings.append(Finding(
                rule="weak_rng_lcg", title="Linear congruential generator in use", severity="medium",
                description="A linear congruential state update was found. Its outputs are predictable from a few "
                            "observed values; check whether it produces keys or nonces.",
                evidence=evidence, confidence=0.6, data={"generator": gen_name, "state": key}))
    return findings


def _flow(src: PySource, tainted: Set[str], gen_name: Optional[str]) -> Set[str]:
    """Names that hold generator output: loop targets over it, next() results."""
    values: Set[str] = set()

    def is_source(node) -> bool:
        if isinstance(node, ast.Name) and node.id in tainted:
            return True
        return isinstance(node, ast.Call) and gen_name is not None and _call_name(node) == gen_name

    for n in ast.walk(src.tree):
        if isinstance(n, (ast.For, ast.comprehension)):
            it, target = n.iter, n.target
            if is_source(it) and isinstance(target, ast.Name):
                values.add(target.id)
            elif isinstance(it, ast.Call) and _call_name(it) in ("zip", "enumerate") and isinstance(target, ast.Tuple):
                args = it.args
                offset = 1 if _call_name(it) == "enumerate" else 0
                for i, arg in enumerate(args):
                    if is_source(arg) and i + offset < len(target.elts) and isinstance(target.elts[i + offset], ast.Name):
                        values.add(target.elts[i + offset].id)
        elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Call):
            c = n.value
            if (_call_name(c) == "next" and c.args and is_source(c.args[0])) or \
               (isinstance(c.func, ast.Attribute) and is_source(c.func.value)):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        values.add(t.id)
    return values


def _inverse_sink(src: PySource, values: Set[str]):
    """Find where a generated value is inverted mod q, directly or via a callee parameter."""
    if not values:
        return None

    def inverts(node: ast.AST, name: str):
        for c in ast.walk(node):
            if isinstance(c, ast.Call):
                cn = _call_name(c).split(".")[-1]
                if cn == "pow" and len(c.args) == 3 and isinstance(c.args[0], ast.Name) and c.args[0].id == name \
                        and _is_neg_one(c.args[1]):
                    return c
                if cn in INVERSE_FUNCS and c.args and isinstance(c.args[0], ast.Name) and c.args[0].id == name:
                    return c
        return None

    for call in src.calls():
        for i, arg in enumerate(call.args):
            if isinstance(arg, ast.Name) and arg.id in values:
                callee = src.funcs.get(_call_name(call))
                if callee and i < len(callee.args.args):
                    hit = inverts(callee, callee.args.args[i].arg)
                    if hit:
                        return callee.name, hit, call.lineno
    for v in values:
        hit = inverts(src.tree, v)
        if hit:
            return None, hit, hit.lineno
    return None


def _role_of(src: PySource, name: str) -> Optional[Tuple[str, str]]:
    """What a secret variable is used as elsewhere: (long description, short noun)."""
    for n in ast.walk(src.tree):
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mult):
            l, r = _target_key(n.left), _target_key(n.right)
            pair = {l, r}
            if name in pair and pair & {"G", "secp256k1.G", "curve.G", "g", "generator"}:
                return "the ECDSA private key", "key"
        if isinstance(n, ast.Call):
            cn = _call_name(n).split(".")[-1]
            if cn == "pow" and len(n.args) == 3 and isinstance(n.args[1], ast.Name) and n.args[1].id == name:
                return "a private exponent", "exponent"
            if re.search(r"sign", cn, re.I) and any(isinstance(a, ast.Name) and a.id == name for a in n.args):
                return "the signing key", "key"
    return None


def rule_cipher_usage(src: PySource) -> Tuple[List[Finding], List[Dict]]:
    findings: List[Finding] = []
    facts: List[Dict] = []
    for call in src.calls():
        cn = _call_name(call)
        parts = cn.split(".")
        if len(parts) < 2 or parts[-1] != "new" or parts[-2] not in CIPHER_NEW:
            continue
        algo = parts[-2]
        key_node = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "key"), None)
        mode_node = call.args[1] if len(call.args) > 1 else next((k.value for k in call.keywords if k.arg == "mode"), None)
        mode = mode_node.attr.replace("MODE_", "") if isinstance(mode_node, ast.Attribute) else None
        facts.append({"kind": "cipher_call", "algorithm": algo, "mode": mode, "line": call.lineno, "path": src.path})

        if mode == "ECB":
            findings.append(Finding(
                rule="ecb_mode", title=f"{algo} used in ECB mode", severity="medium",
                description="ECB encrypts identical blocks identically, leaking plaintext structure and allowing "
                            "block cut-and-paste.", evidence=[src.ev(call)], confidence=0.95))
        for kw in call.keywords:
            if kw.arg in ("iv", "nonce") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, (bytes, str)):
                val = kw.value.value if isinstance(kw.value.value, bytes) else kw.value.value.encode()
                facts.append({"kind": "iv_value", "name": kw.arg, "value": val.hex(), "encoding": "hex",
                              "path": src.path, "line": call.lineno})
                findings.append(Finding(
                    rule="static_iv", title=f"Fixed {kw.arg.upper() if kw.arg == 'iv' else kw.arg} for {algo}",
                    severity="medium", description=f"A constant {kw.arg} makes every encryption under this key "
                                                   "repeat its keystream or first block.",
                    evidence=[src.ev(call)], confidence=0.9))
        if key_node is None:
            continue
        key_assign = None
        expr = key_node
        if isinstance(key_node, ast.Name):
            assigns = src.assignments(key_node.id, before=call.lineno)
            if assigns:
                key_assign = assigns[-1]
                expr = key_assign.value
        if isinstance(expr, ast.Constant) and isinstance(expr.value, (bytes, str)):
            val = expr.value if isinstance(expr.value, str) else expr.value.hex()
            facts.append({"kind": "candidate_key", "name": "key", "value": val,
                          "encoding": "text" if isinstance(expr.value, str) else "hex",
                          "path": src.path, "line": (key_assign or call).lineno})
            findings.append(Finding(
                rule="hardcoded_key", title=f"Hard-coded {algo} key", severity="high",
                description="The encryption key is a literal in the source. Anyone with the script can decrypt.",
                evidence=[src.ev(key_assign or call), src.ev(call)] if key_assign else [src.ev(call)],
                confidence=0.95))
            continue
        hash_name = None
        for c in ast.walk(expr):
            if isinstance(c, ast.Call):
                parts_ = _call_name(c).split(".")
                if parts_[-1].lower() in HASHES:
                    hash_name = parts_[-1].lower()
                elif parts_[-1] == "new" and len(parts_) > 1 and parts_[-2].lower() in HASHES:
                    hash_name = parts_[-2].lower()
                if hash_name:
                    break
        callee_names = {_call_name(c).split(".")[-1] for c in ast.walk(expr) if isinstance(c, ast.Call)}
        sources = _names(expr) - callee_names - {"hashlib", "str", "bytes", "int", "repr", "hex", "long_to_bytes"}
        if hash_name:
            facts.append({"kind": "key_derivation", "hash": hash_name, "expression": ast.unparse(expr)[:200],
                          "sources": sorted(sources), "algorithm": algo, "mode": mode,
                          "line": (key_assign or call).lineno, "path": src.path})
        for s in sorted(sources):
            role = _role_of(src, s)
            if not role:
                continue
            long_role, noun = role
            reads_flag = any("flag" in ast.unparse(c).lower() for c in src.calls() if _call_name(c) == "open")
            what = "flag" if reads_flag else "data"
            derived = f"{hash_name} of {long_role.replace('the ECDSA private key', 'the signing key')}" if hash_name else long_role
            findings.append(Finding(
                rule="key_from_secret", title=f"{algo} key derived from {long_role}", severity="medium",
                description=(f"The {what} is encrypted under {derived}. Recovering that {noun} yields the plaintext "
                             f"directly, so the {algo}{'-' + mode if mode else ''} layer adds no independent difficulty."),
                evidence=([src.ev(key_assign)] if key_assign else []) + [src.ev(call)], confidence=0.95,
                data={"secret": s, "hash": hash_name, "mode": mode}))
            break
    return findings, facts


def rule_weak_prng(src: PySource) -> List[Finding]:
    findings = []
    imports_random = any(isinstance(n, ast.Import) and any(a.name == "random" for a in n.names) or
                         isinstance(n, ast.ImportFrom) and n.module == "random" for n in ast.walk(src.tree))
    if not imports_random:
        return findings
    for call in src.calls():
        cn = _call_name(call)
        if cn in ("random.seed", "seed") and call.args:
            arg = call.args[0]
            if isinstance(arg, ast.Constant) or "time" in ast.unparse(arg):
                findings.append(Finding(
                    rule="predictable_seed", title="PRNG seeded with a predictable value", severity="high",
                    description="random is seeded with a constant or the current time, so every later output can "
                                "be reproduced.", evidence=[src.ev(call)], confidence=0.9))
    for n in ast.walk(src.tree):
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call):
            cn = _call_name(n.value)
            if cn.startswith("random.") or cn in ("randint", "getrandbits", "randrange", "randbytes", "choice"):
                names = [t.id for t in n.targets if isinstance(t, ast.Name)]
                if any(re.match(r"^(k|key|nonce|iv|secret|priv|d|x|seed|salt)\w*$", nm, re.I) for nm in names):
                    findings.append(Finding(
                        rule="weak_prng", title="Key material from the non-cryptographic random module",
                        severity="medium",
                        description="Python's random module is a Mersenne Twister; 624 observed outputs reveal its "
                                    "state. Use secrets for keys and nonces.", evidence=[src.ev(n)], confidence=0.8))
    return findings


def rule_cipher_family(src: PySource) -> Tuple[List[Finding], List[str]]:
    families: Dict[str, List[int]] = {}
    for n in ast.walk(src.tree):
        name = n.name if isinstance(n, (ast.FunctionDef, ast.ClassDef)) else None
        if name:
            low = name.lower()
            for word, fam in FAMILY_WORDS.items():
                if word in low:
                    families.setdefault(fam, []).append(n.lineno)
    # Shape-based detection: shift arithmetic mod 26 indexed by a repeating key.
    for n in ast.walk(src.tree):
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mod) and isinstance(n.right, ast.Constant) and n.right.value == 26:
            snippet = ast.unparse(n)
            func = src.enclosing(n)
            body = ast.unparse(func) if func is not None else snippet
            fam = "Vigenère" if re.search(r"%\s*len\(\s*\w+\s*\)", body) else "Caesar"
            families.setdefault(fam, []).append(n.lineno)
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.BitXor):
            func = src.enclosing(n)
            body = ast.unparse(func) if func is not None else ""
            if re.search(r"%\s*len\(\s*\w+\s*\)|cycle\(", body):
                families.setdefault("XOR", []).append(n.lineno)
    findings = []
    for fam, lines in families.items():
        lines = sorted(set(lines))[:3]
        findings.append(Finding(
            rule="cipher_family", title=f"Script implements a {fam} cipher", severity="info",
            description=f"Function names or arithmetic match a {fam} implementation. Related ciphertext will be "
                        f"tried against {fam} first, with any keys found in the challenge.",
            evidence=[src.ev(l) for l in lines], confidence=0.8, data={"family": fam}))
    return findings, list(families)


_CM_FORM = re.compile(r"(\w+|\d+)\s*\*\s*\w+\s*\*\*\s*2\s*\+\s*1")
_CM_FORM2 = re.compile(r"\w+\s*\*\*\s*2\s*\*\s*(\w+|\d+)\s*\+\s*1")


def detect_complex_prime(text: str) -> Optional[int]:
    """Spot a prime built as (D * s**2 + 1) / 4 and return D (the discriminant)."""
    if not re.search(r"//\s*4|/\s*4\b", text):
        return None
    m = _CM_FORM.search(text) or _CM_FORM2.search(text)
    if not m:
        return None
    term = m.group(1)
    if term.isdigit():
        d = int(term)
    else:
        am = re.search(rf"\b{re.escape(term)}\s*=\s*(\d+)", text)
        if not am:
            return None
        d = int(am.group(1))
    return d if 0 < d < 10_000_000 else None


def source_facts(src: PySource) -> List[Dict]:
    facts = []
    for n in src.tree.body:
        if isinstance(n, ast.Assign) and isinstance(n.value, (ast.List, ast.Tuple)):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    facts.append({"kind": "assignment", "name": t.id, "value_type": "list",
                                  "length": len(n.value.elts), "line": n.lineno, "path": src.path, "in_source": True})
        int_val = None
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, int) \
                and not isinstance(n.value.value, bool):
            int_val = n.value.value
        elif isinstance(n, ast.Assign) and isinstance(n.value, ast.UnaryOp) and isinstance(n.value.op, ast.USub) \
                and isinstance(n.value.operand, ast.Constant) and isinstance(n.value.operand.value, int):
            int_val = -n.value.operand.value
        if int_val is not None:
            for t in n.targets:
                if isinstance(t, ast.Name) and int_val.bit_length() <= 8192:
                    facts.append({"kind": "assignment", "name": t.id, "value_type": "int",
                                  "bits": int_val.bit_length(), "value": str(int_val), "line": n.lineno,
                                  "path": src.path, "in_source": True})
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, (str, bytes)):
            for t in n.targets:
                if isinstance(t, ast.Name) and KEY_NAMES.match(t.id):
                    v = n.value.value
                    facts.append({"kind": "candidate_key", "name": t.id.lower(),
                                  "value": v if isinstance(v, str) else v.hex(),
                                  "encoding": "text" if isinstance(v, str) else "hex", "path": src.path, "line": n.lineno})
    for call in src.calls():
        cn = _call_name(call)
        if cn == "print":
            for arg in call.args:
                if isinstance(arg, ast.JoinedStr):
                    for v in arg.values:
                        if isinstance(v, ast.FormattedValue) and isinstance(v.value, ast.Name):
                            facts.append({"kind": "printed", "name": v.value.id, "line": call.lineno, "path": src.path})
                elif isinstance(arg, ast.Name):
                    facts.append({"kind": "printed", "name": arg.id, "line": call.lineno, "path": src.path})
        elif cn == "open" and call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
            facts.append({"kind": "opens_file", "file": call.args[0].value, "line": call.lineno, "path": src.path})
    cm_d = detect_complex_prime(src.text)
    if cm_d is not None:
        facts.append({"kind": "cm_hint", "D": cm_d, "path": src.path})
    for n in ast.walk(src.tree):
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            mod = n.module if isinstance(n, ast.ImportFrom) else None
            for a in n.names:
                full = f"{mod}.{a.name}" if mod else a.name
                if re.search(r"Crypto|cryptography|hashlib|ecdsa|fastecdsa|secrets|random|gmpy|sympy|nacl|rsa", full):
                    facts.append({"kind": "crypto_import", "name": full, "line": n.lineno, "path": src.path})
    return facts


# Fallback for non-Python sources.
REGEX_RULES = [
    ("ecb_mode", "medium", "ECB mode in use", re.compile(r"MODE_ECB|\bECB\b|aes-\d+-ecb", re.I)),
    ("weak_prng", "medium", "Non-cryptographic random number generator", re.compile(r"Math\.random\(|\bsrand\s*\(\s*time|\brand\(\)")),
    ("hardcoded_key", "high", "Hard-coded key", re.compile(r"\b(?:key|secret|password)\s*[:=]\s*[\"'][^\"']{4,}[\"']", re.I)),
]


class ScriptInspect(Module):
    name = "script-inspect"
    version = "0.1"

    def accepts(self, a, ctx):
        if not a.is_text:
            return False, "binary content"
        if "source" in a.detected_type.lower() or "script" in a.detected_type.lower():
            return True, f"{a.detected_type}: static inspection"
        return False, f"{a.detected_type or 'unknown'}: not source code"

    def run(self, a, ctx):
        raw = self.read(a, MAX_PARSE_BYTES + 1)
        res = Result()
        if len(raw) > MAX_PARSE_BYTES:
            res.errors.append("source larger than parse limit")
            return res
        text = raw.decode("utf-8", "replace")
        if a.detected_type == "Python source" or a.detected_type == "Sage source":
            try:
                src = PySource(text, a.display_path)
            except (SyntaxError, ValueError, RecursionError, MemoryError) as e:
                res.errors.append(f"parse error: {e}")
                return self._regex(a, text, res)
            res.findings += rule_lcg_nonce(src)
            f, facts = rule_cipher_usage(src)
            res.findings += f
            res.facts += facts
            res.findings += rule_weak_prng(src)
            fam_findings, fams = rule_cipher_family(src)
            res.findings += fam_findings
            res.facts += [{"kind": "cipher_family", "family": x, "path": a.display_path} for x in fams]
            res.facts += source_facts(src)
            return res
        return self._regex(a, text, res)

    def _regex(self, a, text, res):
        lines = text.splitlines()
        for rule, sev, title, rx in REGEX_RULES:
            hits = [i for i, l in enumerate(lines, 1) if rx.search(l)]
            if hits:
                res.findings.append(Finding(rule=rule, title=title, severity=sev,
                                            description="Pattern match in non-Python source (lower confidence).",
                                            evidence=[Evidence(a.display_path, i, lines[i - 1].strip()[:200]) for i in hits[:3]],
                                            confidence=0.6))
        low = text.lower()
        for word, fam in FAMILY_WORDS.items():
            if word in low and fam != "XOR":
                res.facts.append({"kind": "cipher_family", "family": fam, "path": a.display_path})
        cm_d = detect_complex_prime(text)
        if cm_d is not None:
            res.facts.append({"kind": "cm_hint", "D": cm_d, "path": a.display_path})
        return res

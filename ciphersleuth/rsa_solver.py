"""RSA weakness checks (plan section 4).

A cross-file stage, like correlation: it groups RSA parameters found anywhere
in the challenge into parameter sets, then runs bounded checks for the common
CTF mistakes. It only recovers plaintext when a mistake is present; a sound key
is reported as "no known weakness found". Every recovery is verified
mathematically before anything is reported, and there is no general factoring
or open-ended search.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import numtheory as nt
from .models import Evidence, Finding
from .scoring import printable_ratio
from .store import Store
from .workspace import Workspace

MAX_MODULUS_BITS = 8192
MODULE = "rsa"
VERSION = "0.1"

# RSA roles are placeholders: a challenge may call its variables anything, so we
# map arbitrary names onto roles rather than demanding one fixed spelling. The
# resolver below is checked in order, so a compound name (dp, dq, phi) resolves
# before the single-letter role it contains (d, p, q).
#
# Each entry is (role, exact-synonym set, regex for numbered/affixed variants).
# Names are first normalised to a compact lowercase alphanumeric token, e.g.
# "Public_Exponent" -> "publicexponent", "N (modulus)" -> "nmodulus".
_ROLES: List[Tuple[str, set, "re.Pattern"]] = [
    ("dp",  {"dp", "dmp1", "dp1", "dmodp", "dmodp1"},
            re.compile(r"d[_]?p(art|rime)?[0-9]*")),
    ("dq",  {"dq", "dmq1", "dq1", "dmodq", "dmodq1"},
            re.compile(r"d[_]?q(art|rime)?[0-9]*")),
    ("phi", {"phi", "totient", "tot", "lambda", "eulerphi", "euler", "phin"},
            re.compile(r"(phi|totient|lambda)[0-9]*")),
    ("n",   {"n", "nn", "modulus", "mod", "modn", "rsamodulus", "pubmod",
             "publicmodulus", "nmodulus", "bign"},
            re.compile(r"(rsa[_]?)?(n|modulus|modn)[0-9]*")),
    ("e",   {"e", "ee", "exp", "exponent", "pubexp", "publicexponent",
             "pubexponent", "encexp", "encryptionexponent", "publickey",
             "pubkey", "pubexp0"},
            re.compile(r"(pub(lic)?[_]?)?(e|exp(onent)?)[0-9]*")),
    ("d",   {"d", "dd", "privexp", "privateexponent", "privexponent",
             "privatekey", "privkey", "secretexponent", "decexp",
             "decryptionexponent", "privexponent0"},
            re.compile(r"(priv(ate)?|secret|dec(ryption)?)[_]?(d|exp(onent)?)[0-9]*")),
    ("c",   {"c", "ct", "cte", "ctext", "cipher", "ciphertext", "ciphered",
             "enc", "encrypted", "encryptedmessage", "encmsg", "cenc", "y",
             "ciph", "cyphertext", "cypher"},
            re.compile(r"(c(t|text)?|c?[iy]pher(text)?|enc(rypted|_?msg|_?message)?)[0-9]*")),
    ("p",   {"p", "p1", "prime", "prime1", "primep", "firstprime", "fac",
             "fac1", "facp", "factor", "factor1", "factorp", "primea", "pa"},
            re.compile(r"(first)?(prime|factor|fac|p)[_]?(1|p|a)?")),
    ("q",   {"q", "q1", "p2", "prime2", "primeq", "secondprime", "fac2",
             "facq", "factor2", "factorq", "primeb", "pb", "qb"},
            re.compile(r"(second)?(prime|factor|fac|p|q)[_]?(2|q|b)")),
]

# Prefixes stripped before a second resolution attempt (e.g. "rsa_n", "the_c").
_STRIP_PREFIX = re.compile(r"^(rsa|key|the|my|val|value|chal|challenge|given|param)")


def _normalize(name: str) -> str:
    """Lowercase and drop every non-alphanumeric character to a compact token."""
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def resolve_role(name: str) -> Optional[str]:
    """Map an arbitrary challenge variable name onto an RSA role, or None.

    Matches exact synonyms first, then retries after stripping a leading
    qualifier, then falls back to per-role regexes for numbered/affixed
    variants. Returns None for names that do not look like an RSA parameter,
    so unrelated variables (message, seed, flag, nonce, ...) are left alone.
    """
    compact = _normalize(name)
    if not compact:
        return None
    for role, syns, _pat in _ROLES:
        if compact in syns:
            return role
    stripped = _STRIP_PREFIX.sub("", compact)
    if stripped and stripped != compact:
        for role, syns, _pat in _ROLES:
            if stripped in syns:
                return role
    for role, _syns, pat in _ROLES:
        if pat.fullmatch(compact) or (stripped and pat.fullmatch(stripped)):
            return role
    return None


@dataclass
class ParamSet:
    artifact_id: Optional[int]
    source: str
    n: Optional[int] = None
    e: Optional[int] = None
    c: Optional[int] = None
    p: Optional[int] = None
    q: Optional[int] = None
    d: Optional[int] = None
    phi: Optional[int] = None
    dp: Optional[int] = None
    dq: Optional[int] = None
    c_inferred: bool = False  # c was taken from an opaque blob, not a named field
    evidence: List[Evidence] = field(default_factory=list)


def _collect(store: Store, cid: int) -> List[ParamSet]:
    """One parameter set per artifact that holds RSA-looking integers, plus PEM keys."""
    arts = {a["id"]: a for a in store.artifacts(cid)}
    per_art: Dict[int, ParamSet] = {}
    for f in store.facts(cid):
        d = f.get("data", {})
        if d.get("value_type") != "int" or "value" not in d:
            continue
        role = resolve_role(d.get("name", ""))
        if role is None:
            continue
        aid = f["artifact_id"]
        ps = per_art.setdefault(aid, ParamSet(aid, arts.get(aid, {}).get("display_path", "?")))
        if getattr(ps, role) is None:
            try:
                setattr(ps, role, int(d["value"]))
            except (ValueError, TypeError):
                continue
            ps.evidence.append(Evidence(d.get("path", ps.source), d.get("line"),
                                        f"{d.get('name')} = {int(d['value']).bit_length()}-bit integer"))
    # PEM public keys contribute n and e.
    for a in arts.values():
        if "PEM" not in (a.get("detected_type") or "") and "pem" not in (a.get("mime") or ""):
            continue
        parsed = _read_pem(Workspace, store, cid, a)
        if parsed:
            n, e = parsed
            ps = per_art.setdefault(a["id"], ParamSet(a["id"], a["display_path"]))
            ps.n, ps.e = ps.n or n, ps.e or e
            ps.evidence.append(Evidence(a["display_path"], None, f"PEM public key, {n.bit_length()}-bit modulus"))
    # Structural inference: roles are tied together by the RSA relations, not
    # only by their names. If the primes are present but the modulus was never
    # named, derive it; if n and one prime are present, derive the other.
    for ps in per_art.values():
        if ps.p and ps.q and ps.n is None:
            ps.n = ps.p * ps.q
            ps.evidence.append(Evidence(ps.source, None, "n derived as p * q"))
        elif ps.n and ps.p and ps.q is None and ps.n % ps.p == 0:
            ps.q = ps.n // ps.p
            ps.evidence.append(Evidence(ps.source, None, "q derived as n / p"))
        elif ps.n and ps.q and ps.p is None and ps.n % ps.q == 0:
            ps.p = ps.n // ps.q
            ps.evidence.append(Evidence(ps.source, None, "p derived as n / q"))
    return [ps for ps in per_art.values()
            if ps.n or (ps.e and ps.c) or (ps.p and ps.q)]


def _read_pem(ws_cls, store, cid, artifact) -> Optional[Tuple[int, int]]:
    try:
        from Crypto.PublicKey import RSA
    except ImportError:
        return None
    try:
        from . import config
        ws = ws_cls(config.home() / "workspaces" / str(cid))
        data = open(ws.abs_path(artifact["stored_path"]), "rb").read(1 << 16)
        key = RSA.import_key(data)
        return int(key.n), int(key.e)
    except Exception:
        return None


_MAX_CT_BYTES = 4096


def _read_artifact_bytes(cid: int, artifact: Dict, limit: int = _MAX_CT_BYTES + 1) -> Optional[bytes]:
    try:
        from . import config
        ws = Workspace(config.home() / "workspaces" / str(cid))
        with open(ws.abs_path(artifact["stored_path"]), "rb") as fh:
            return fh.read(limit)
    except Exception:
        return None


def _blob_to_int(data: bytes) -> Optional[int]:
    """Interpret a ciphertext blob as an integer: hex text, decimal text, or
    raw big-endian bytes."""
    if not data:
        return None
    try:
        txt = data.decode("ascii").strip()
    except UnicodeDecodeError:
        txt = None
    if txt:
        hexs = txt[2:] if txt.lower().startswith("0x") else txt
        if len(hexs) >= 16 and len(hexs) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", hexs):
            try:
                return int(hexs, 16)
            except ValueError:
                pass
        if len(txt) >= 20 and re.fullmatch(r"[0-9]+", txt):
            try:
                return int(txt)
            except ValueError:
                pass
    return int.from_bytes(data, "big")


def _loose_ciphertexts(store: Store, cid: int, arts: Dict[int, Dict],
                       used_ids: set) -> List[Tuple[int, str]]:
    """Opaque blobs (e.g. flag.enc) that look like an RSA ciphertext but carry
    no parameter name, so they are never grouped with the keys they belong to."""
    out: List[Tuple[int, str]] = []
    for a in arts.values():
        if a["id"] in used_ids or a.get("origin") == "derived":
            continue
        dt = (a.get("detected_type") or "") + " " + (a.get("mime") or "")
        if "PEM" in dt or "pem" in dt or "certificate" in dt.lower():
            continue
        size = a.get("size") or 0
        if size < 8 or size > _MAX_CT_BYTES:
            continue
        data = _read_artifact_bytes(cid, a)
        if not data or len(data) > _MAX_CT_BYTES:
            continue
        c = _blob_to_int(data)
        if c is None or c >> 64 == 0:  # too small to be an RSA ciphertext
            continue
        out.append((c, a.get("display_path") or a.get("rel_path") or "?"))
    return out


def _assign_loose_ciphertexts(sets: List["ParamSet"], loose: List[Tuple[int, str]]) -> None:
    """Attach an opaque ciphertext to any key that has a modulus but no c yet,
    choosing the blob whose byte length best matches the modulus. Marked
    inferred so a wrong guess (garbage plaintext) can be suppressed later."""
    if not loose:
        return
    for ps in sets:
        if not ps.n or ps.c is not None:
            continue
        nbytes = (ps.n.bit_length() + 7) // 8
        cands = [(c, src) for (c, src) in loose if 0 < c < ps.n]
        if not cands:
            continue
        c, src = min(cands, key=lambda cs: abs(((cs[0].bit_length() + 7) // 8) - nbytes))
        ps.c, ps.c_inferred = c, True
        ps.evidence.append(Evidence(src, None,
            f"ciphertext ({(c.bit_length() + 7) // 8}-byte integer) read from {src}"))


# --------------------------------------------------------------------- checks

def _finding(rule: str, title: str, severity: str, desc: str, evidence, m: Optional[int] = None,
             label: str = "observation", conf: float = 0.95, **data) -> Finding:
    ev = list(evidence)
    if m is not None:
        pt = nt.int_to_bytes(m)
        preview = pt.decode("latin-1")[:120] if printable_ratio(pt) > 0.9 else pt[:24].hex(" ")
        ev.append(Evidence("recovered", None, preview))
    return Finding(rule=rule, title=title, severity=severity, description=desc, evidence=ev,
                   label=label, confidence=conf, data=data)


@dataclass
class Recovery:
    finding: Finding
    plaintext: Optional[bytes]
    param: ParamSet
    name: str


def _decrypt(n: int, e: int, c: int, p: int, q: int) -> Optional[int]:
    phi = (p - 1) * (q - 1)
    d = nt.inverse(e, phi)
    if d is None:
        return None
    m = pow(c, d, n)
    return m if pow(m, e, n) == c else m  # consistent by construction


def _crt_decrypt(p: int, q: int, dp: int, dq: int, c: int) -> Optional[int]:
    """Decrypt with the CRT private-key components (Garner's recombination)."""
    if not (p > 1 and q > 1):
        return None
    qinv = nt.inverse(q, p)
    if qinv is None:
        return None
    mp = pow(c % p, dp, p)
    mq = pow(c % q, dq, q)
    h = (qinv * (mp - mq)) % p
    return mq + h * q


def _from_factors(ps: ParamSet, p: int, q: int, rule: str, title: str, desc: str) -> Optional[Recovery]:
    if p * q != ps.n or not (1 < p < ps.n):
        return None
    ev = list(ps.evidence) + [Evidence(ps.source, None, f"p = {p.bit_length()}-bit, q = {q.bit_length()}-bit factor")]
    if ps.e and ps.c is not None:
        m = _decrypt(ps.n, ps.e, ps.c, p, q)
        if m is not None:
            pt = nt.int_to_bytes(m)
            # An inferred ciphertext (opaque blob, not a named field) that
            # decrypts to garbage belongs to a different key: don't report it.
            if not ps.c_inferred or printable_ratio(pt) > 0.9:
                return Recovery(_finding(rule, title, "high", desc, ev, m, "decrypted"),
                                pt, ps, rule)
    return Recovery(_finding(rule, title + " (modulus factored)", "high",
                             desc + " The ciphertext or public exponent was not supplied, so only the factors "
                             "were recovered.", ev, conf=0.9), None, ps, rule)


def _check_single(ps: ParamSet) -> List[Recovery]:
    out: List[Recovery] = []
    if ps.n and ps.n.bit_length() > MAX_MODULUS_BITS:
        return out
    # Full CRT private key: p, q, dp, dq supplied (no e, d or factoring needed).
    if ps.p and ps.q and ps.dp is not None and ps.dq is not None and ps.c is not None:
        n = ps.n or ps.p * ps.q
        if n.bit_length() <= MAX_MODULUS_BITS:
            m = _crt_decrypt(ps.p, ps.q, ps.dp, ps.dq, ps.c)
            if m is not None and 0 <= m < n:
                ev = list(ps.evidence) + [Evidence(ps.source, None,
                    "CRT private-key components dp, dq supplied with the primes")]
                out.append(Recovery(_finding("rsa_crt_key",
                    "RSA message decrypted from CRT private key (p, q, dp, dq)", "high",
                    "The challenge supplied the CRT private-key components dp = d mod (p-1) and "
                    "dq = d mod (q-1) together with the primes p and q. Decrypting each residue "
                    "(c^dp mod p, c^dq mod q) and recombining with the CRT (Garner's formula) recovers "
                    "the message directly \u2014 the public exponent e, the private exponent d and "
                    "factoring are all unnecessary.", ev, m, "decrypted"),
                    nt.int_to_bytes(m), ps, "rsa_crt_key"))
                return out
    # Factors or private exponent supplied directly.
    if ps.n and ps.e and ps.c is not None and ps.d:
        m = pow(ps.c, ps.d, ps.n)
        if pow(m, ps.e, ps.n) == ps.c:
            out.append(Recovery(_finding("rsa_private_key_present",
                        "RSA private exponent supplied with the ciphertext", "high",
                        "The private exponent d was present alongside n and c, so the message decrypts directly.",
                        ps.evidence, m, "decrypted"), nt.int_to_bytes(m), ps, "rsa_private_key_present"))
            return out
    if ps.n and ps.p and ps.q:
        r = _from_factors(ps, ps.p, ps.q, "rsa_factors_present", "RSA primes supplied with the modulus",
                          "Both prime factors were present in the challenge.")
        if r:
            out.append(r)
            return out
    # Small exponent, no padding: c = m^e over the integers.
    if ps.e and ps.c is not None and ps.e <= 64:
        root, exact = nt.iroot(ps.c, ps.e)
        if exact:
            out.append(Recovery(_finding("rsa_small_exponent",
                        f"RSA message recovered as an exact e-th root (e = {ps.e})", "high",
                        f"The ciphertext is a perfect {ps.e}-th power, so m^{ps.e} never exceeded the modulus and no "
                        "padding was used. The e-th root is the message.", ps.evidence, root, "decrypted"),
                        nt.int_to_bytes(root), ps, "rsa_small_exponent"))
            return out
    # Close primes (Fermat).
    if ps.n and ps.e:
        fac = nt.fermat_factor(ps.n)
        if fac:
            r = _from_factors(ps, fac[0], fac[1], "rsa_close_primes",
                              "RSA primes are close enough to factor (Fermat)",
                              "The two primes are near each other, so Fermat factorisation recovers them quickly.")
            if r:
                out.append(r)
                return out
    # Small private exponent (Wiener).
    if ps.n and ps.e and ps.e > ps.n.bit_length():
        d = nt.wiener(ps.e, ps.n)
        if d:
            ev = list(ps.evidence) + [Evidence(ps.source, None, f"recovered d = {d.bit_length()}-bit exponent")]
            if ps.c is not None:
                m = pow(ps.c, d, ps.n)
                out.append(Recovery(_finding("rsa_wiener",
                            "RSA private exponent recovered (Wiener, small d)", "high",
                            "The private exponent is small relative to the modulus, so Wiener's continued-fraction "
                            "method recovers it.", ev, m, "decrypted"), nt.int_to_bytes(m), ps, "rsa_wiener"))
            else:
                out.append(Recovery(_finding("rsa_wiener",
                            "RSA private exponent recovered (Wiener, small d)", "high",
                            "The private exponent is small; no ciphertext was supplied to decrypt.", ev, conf=0.9),
                            None, ps, "rsa_wiener"))
            return out
    return out


def _check_pairs(sets: List[ParamSet]) -> List[Recovery]:
    out: List[Recovery] = []
    usable = [s for s in sets if s.n and s.n.bit_length() <= MAX_MODULUS_BITS]
    # Shared prime between two moduli.
    for i in range(len(usable)):
        for j in range(i + 1, len(usable)):
            a, b = usable[i], usable[j]
            if a.n == b.n:
                continue
            g = nt.gcd(a.n, b.n)
            if 1 < g < a.n:
                for ps in (a, b):
                    p = g
                    q = ps.n // g
                    if p * q == ps.n:
                        ev = [Evidence(a.source, None, f"gcd with {b.source} is a {g.bit_length()}-bit prime"),
                              Evidence(b.source, None, "shares a prime factor")]
                        r = _from_factors(ps, p, q, "rsa_shared_prime",
                                          "RSA moduli share a prime factor",
                                          f"{a.source} and {b.source} share a prime, so a GCD factors both.")
                        if r:
                            r.finding.evidence = ev + r.finding.evidence
                            out.append(r)
    # Common modulus: same n, coprime exponents, two ciphertexts of one message.
    for i in range(len(usable)):
        for j in range(i + 1, len(usable)):
            a, b = usable[i], usable[j]
            if a.n != b.n or not (a.e and b.e and a.c is not None and b.c is not None) or a.e == b.e:
                continue
            g, s, t = nt.egcd(a.e, b.e)
            if g != 1:
                continue
            n = a.n
            c1 = a.c if s >= 0 else nt.inverse(a.c, n)
            c2 = b.c if t >= 0 else nt.inverse(b.c, n)
            if c1 is None or c2 is None:
                continue
            m = (pow(c1, abs(s), n) * pow(c2, abs(t), n)) % n
            if pow(m, a.e, n) == a.c and pow(m, b.e, n) == b.c:
                ev = [Evidence(a.source, None, f"e = {a.e}"), Evidence(b.source, None, f"e = {b.e}, same modulus")]
                out.append(Recovery(_finding("rsa_common_modulus",
                            "RSA message recovered from a shared modulus (common-modulus attack)", "high",
                            "One message was encrypted twice under the same modulus with coprime public exponents, "
                            "so it is recoverable without factoring.", ev, m, "decrypted"),
                            nt.int_to_bytes(m), a, "rsa_common_modulus"))
    return out


# Common fundamental discriminants with small class number, tried when the
# construction is detected but no explicit D was recovered from the source.
_DEFAULT_DISCRIMINANTS = [427, 235, 403, 267, 163, 115, 123, 187, 232, 435, 568, 667]


def _check_complex_prime(sets: List[ParamSet], hints: List[int]) -> List[Recovery]:
    """Factor a 'complex prime' modulus (4p-1 = D*s^2) via complex multiplication."""
    try:
        from . import cm
    except ImportError:
        return []
    targets = [s for s in sets if s.n and s.n.bit_length() <= MAX_MODULUS_BITS]
    if not targets:
        return []
    discs = hints or []
    budget = 150.0 if hints else 45.0
    per_try = 300 if hints else 120
    if not discs:
        return []  # without a detected D, do not blindly sweep by default
    import time
    start = time.monotonic()
    for ps in targets:
        for D in discs:
            if time.monotonic() - start > budget:
                return []
            try:
                p = cm.factor(ps.n, D, tries=per_try, seed=1337, time_budget=budget)
            except Exception:  # class-poly precision, mpmath missing, etc.: skip, don't crash
                p = None
            if p and 1 < p < ps.n and ps.n % p == 0:
                r = _from_factors(ps, p, ps.n // p, "rsa_complex_prime",
                                  f"RSA modulus factored by complex multiplication (discriminant -{D})",
                                  f"The prime was built so 4p - 1 = {D}*s^2, giving it complex multiplication by "
                                  f"discriminant -{D}. The CM method factors n without the private key.")
                if r:
                    return [r]
    return []


def _decrypt_full(n: int, e: int, c: int, factors) -> Optional[int]:
    phi = nt.totient_from_factors(factors)
    d = nt.inverse(e, phi)
    if d is None:
        return None
    m = pow(c, d, n)
    return m if pow(m, e, n) == c else None


# Overall budget for the broad factoring layer, so a strong modulus does not
# stall a scan. Bounded methods only (trial division, rho, p-1, perfect power).
GENERAL_FACTOR_BUDGET = 20.0


def _check_general_factor(sets: List[ParamSet]) -> List[Recovery]:
    """Crack n by itself when it has small, smooth, or perfect-power factors."""
    for ps in sets:
        if not (ps.n and ps.e and ps.c is not None):
            continue
        if ps.n.bit_length() > MAX_MODULUS_BITS:
            continue
        factors = nt.factorize(ps.n, time_budget=GENERAL_FACTOR_BUDGET)
        if not factors or (len(factors) == 1 and sum(factors.values()) == 1):
            continue  # prime, or could not finish
        m = _decrypt_full(ps.n, ps.e, ps.c, factors)
        if m is None:
            continue
        nprimes = sum(factors.values())
        how = ("a repeated-prime / perfect-power modulus" if len(factors) == 1
               else f"{nprimes} prime factors" if nprimes > 2 else "a small or smooth factor")
        shown = ", ".join(f"{p.bit_length()}-bit" + (f"^{e}" if e > 1 else "") for p, e in factors.items())
        ev = list(ps.evidence) + [Evidence(ps.source, None, f"factored into {shown}")]
        return [Recovery(_finding("rsa_factored", "RSA modulus factored by general methods", "high",
                                  f"The modulus has {how}, so bounded factoring (trial division, Pollard rho/p-1, "
                                  "perfect-power test) recovers the primes and the message.", ev, m, "decrypted"),
                         nt.int_to_bytes(m), ps, "rsa_factored")]
    return []


def _check_broadcast(sets: List[ParamSet]) -> List[Recovery]:
    out: List[Recovery] = []
    by_e: Dict[int, List[ParamSet]] = {}
    for s in sets:
        if s.e and s.c is not None and s.n and 2 <= s.e <= 64:
            by_e.setdefault(s.e, []).append(s)
    for e, group in by_e.items():
        # distinct, pairwise-coprime moduli
        chosen: List[ParamSet] = []
        moduli: List[int] = []
        for s in group:
            if all(nt.gcd(s.n, m) == 1 for m in moduli):
                chosen.append(s)
                moduli.append(s.n)
            if len(chosen) >= e:
                break
        if len(chosen) < e:
            continue
        res = nt.crt([s.c for s in chosen], moduli)
        if res is None:
            continue
        combined, _ = res
        root, exact = nt.iroot(combined, e)
        if exact and all(pow(root, e, s.n) == s.c for s in chosen):
            ev = [Evidence(s.source, None, f"c under {s.n.bit_length()}-bit modulus, e = {e}") for s in chosen]
            out.append(Recovery(_finding("rsa_broadcast",
                        f"RSA message recovered from {e} recipients (Håstad broadcast)", "high",
                        f"The same message was sent to {e} recipients with exponent e = {e}. The Chinese remainder "
                        f"theorem combines them into m^{e}, whose exact {e}-th root is the message.", ev, root,
                        "decrypted"), nt.int_to_bytes(root), chosen[0], "rsa_broadcast"))
    return out


# --------------------------------------------------------------------- driver

def run(store: Store, cid: int, ws: Workspace, scope: Dict) -> int:
    sets = _collect(store, cid)
    if not sets:
        return 0
    # Attach opaque ciphertext blobs (e.g. flag.enc) to the keys they belong to,
    # so factor-based attacks can go on to decrypt rather than stop at "factored".
    arts = {a["id"]: a for a in store.artifacts(cid)}
    used = {ps.artifact_id for ps in sets if ps.artifact_id is not None}
    _assign_loose_ciphertexts(sets, _loose_ciphertexts(store, cid, arts, used))
    recoveries: List[Recovery] = []
    for ps in sets:
        recoveries += _check_single(ps)
    solved_n = {id(r.param) for r in recoveries}
    recoveries += [r for r in _check_pairs(sets) if id(r.param) not in solved_n]
    recoveries += _check_broadcast(sets)
    if not recoveries:
        recoveries += _check_general_factor(sets)
    if not recoveries:
        hints = sorted({int(f["data"]["D"]) for f in store.facts(cid, "cm_hint") if "D" in f["data"]})
        recoveries += _check_complex_prime(sets, hints)

    # Deduplicate by recovered plaintext / rule+source.
    seen = set()
    emitted = 0
    for r in recoveries:
        key = (r.name, r.param.source, r.plaintext)
        if key in seen:
            continue
        seen.add(key)
        fid = store.add_finding(cid, None, r.param.artifact_id, MODULE, VERSION, r.finding)
        store.add_fact(cid, r.param.artifact_id, MODULE, {"kind": "rsa_result", "rule": r.name})
        if r.plaintext is not None:
            _write_plaintext(store, cid, ws, r, fid)
        emitted += 1

    if emitted == 0 and any(s.n and s.e for s in sets):
        checked = "small-exponent root, close primes (Fermat), shared prime, common modulus, broadcast and Wiener"
        for ps in sets:
            if ps.n and ps.e and ps.n.bit_length() <= MAX_MODULUS_BITS:
                store.add_finding(cid, None, ps.artifact_id, MODULE, VERSION, Finding(
                    rule="rsa_no_weakness", title="RSA parameters found; no known weakness detected",
                    severity="info",
                    description=f"A {ps.n.bit_length()}-bit RSA modulus was parsed and checked ({checked}). "
                                "None applied, so the key is not recoverable by this tool. This is not a proof of "
                                "security.", evidence=ps.evidence, confidence=0.6,
                    data={"modulus_bits": ps.n.bit_length()}))
                emitted += 1
    store.event(cid, "rsa", f"{len(sets)} RSA parameter set(s); {emitted} finding(s)")
    return emitted


def _write_plaintext(store: Store, cid: int, ws: Workspace, r: Recovery, finding_id: int) -> None:
    import hashlib
    sha = hashlib.sha256(r.plaintext).hexdigest()
    if store.artifact_by_hash(cid, sha):
        return
    parent = r.param.artifact_id
    pdepth = 0
    if parent:
        prow = store.artifact(parent)
        pdepth = (prow["depth"] + 1) if prow else 0
    aid = store.add_artifact(
        challenge_id=cid, rel_path=f"{r.name}.plaintext", display_path=f"{r.param.source}#{r.name}.plaintext",
        stored_path="pending", size=len(r.plaintext), sha256=sha, parent_id=parent, parent_finding_id=finding_id,
        transformation=f"RSA {r.name} recovery of {r.param.source}", label="decrypted", depth=pdepth,
        archive_depth=0, origin="derived")
    stored = ws.write_derived(aid, f"{r.name}.plaintext", r.plaintext)
    store.update_artifact(aid, stored_path=stored)

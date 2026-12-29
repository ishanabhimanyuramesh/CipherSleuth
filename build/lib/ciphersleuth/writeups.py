"""12. Automatic write-ups for a solved investigation.

Whenever CipherSleuth recovers plaintext, it produces two self-contained HTML
documents from the same evidence the JSON/Markdown report is built from:

  * a *walkthrough* -- a plain-language account of how the plaintext was found,
    written for a reader with little background in cryptography; and
  * a *technical report* -- the attack, its parameters, the reasoning behind it
    and the steps to reproduce it, with diagrams.

Both files are standalone HTML with inline styles and inline SVG, so they open
in any browser and carry the same strict content-security policy as the main
report (no scripts, no network).

The prose for each recognised attack lives in KNOWLEDGE, keyed by the finding
rule. Any rule that is not listed falls back to the finding's own description,
so a write-up is still produced for attacks added later.
"""
from __future__ import annotations

import html
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import __version__

# Labels that mark a genuine recovery (the orchestrator uses the same set).
SOLVE_LABELS = ("decrypted", "candidate_plaintext")

TEAL = "#0f766e"
INDIGO = "#4338ca"


# --------------------------------------------------------------------------- #
# Per-attack knowledge: how to explain and how to reproduce each result.
# Each entry: name, plain (beginner analogy), how (why it works),
# steps (replication), refs (academic references).
# --------------------------------------------------------------------------- #
KNOWLEDGE: Dict[str, Dict] = {
    "rsa_small_exponent": {
        "name": "Small-exponent (low public exponent) recovery",
        "plain": (
            "The message was locked with a very small public exponent, so encrypting it "
            "barely changed its size -- rather like writing a secret in pencil and pressing "
            "so lightly that the words still show through. Undoing the lock is then just a "
            "matter of taking a root of the number, which a computer does instantly."),
        "how": (
            "With a small public exponent e (classically e = 3) and a plaintext m small "
            "enough that m^e < n, the modular reduction never happens: c = m^e exactly over "
            "the integers. Recovering m is therefore an exact integer e-th root of c, with no "
            "need for the private key or for factoring n."),
        "steps": [
            "Read the public exponent e and ciphertext c from the inputs.",
            "Compute the exact integer e-th root of c (integer_nthroot / iroot).",
            "If the root r satisfies r^e == c, then m = r; decode m to bytes.",
            "If m^e wrapped the modulus, retry roots of c + k*n for small k.",
        ],
        "refs": ["D. Boneh, \"Twenty Years of Attacks on the RSA Cryptosystem,\" "
                 "Notices of the AMS, 46(2):203-213, 1999."],
    },
    "rsa_close_primes": {
        "name": "Fermat factorisation (primes too close together)",
        "plain": (
            "An RSA lock is built by multiplying two secret prime numbers. Here those two "
            "primes were chosen almost the same size, which is like cutting two keys to nearly "
            "identical shapes. Searching right around the square root of the public number "
            "finds them in a handful of steps, and once you know the primes the lock is open."),
        "how": (
            "Fermat's method writes n = a^2 - b^2 = (a-b)(a+b). When the primes p and q are "
            "close, their average a is just above sqrt(n) and b is tiny, so a short scan of a "
            "from ceil(sqrt(n)) upward quickly makes a^2 - n a perfect square, revealing "
            "p = a-b and q = a+b."),
        "steps": [
            "Set a = isqrt(n) + 1.",
            "Test whether a*a - n is a perfect square; if not, increment a and repeat.",
            "On success, b = isqrt(a*a - n); then p = a - b and q = a + b.",
            "Compute d = e^-1 mod (p-1)(q-1) and decrypt c.",
        ],
        "refs": ["B. de Weger, \"Cryptanalysis of RSA with Small Prime Difference,\" "
                 "AAECC 13:17-28, 2002."],
    },
    "rsa_wiener": {
        "name": "Wiener's attack (private exponent too small)",
        "plain": (
            "To make decryption faster, the secret key was made too small. That shortcut "
            "backfires: a classic piece of school-level mathematics (continued fractions) "
            "reconstructs the short secret from nothing but the public numbers."),
        "how": (
            "When the private exponent d is small (roughly d < n^0.25), the fraction e/n is an "
            "extremely good approximation of k/d for the correct k. The convergents of the "
            "continued-fraction expansion of e/n therefore enumerate candidate (k, d) pairs; "
            "the right one recovers phi(n) and factors n."),
        "steps": [
            "Expand e/n as a continued fraction and list its convergents k/d.",
            "For each convergent, compute phi = (e*d - 1)/k and solve for p, q.",
            "Accept the convergent whose p, q multiply back to n.",
            "Use the recovered d to decrypt c directly.",
        ],
        "refs": ["M. J. Wiener, \"Cryptanalysis of Short RSA Secret Exponents,\" "
                 "IEEE Trans. Information Theory, 36(3):553-558, 1990."],
    },
    "rsa_shared_prime": {
        "name": "Shared-prime recovery (common factor)",
        "plain": (
            "Two different locks turned out to share one of the same secret prime ingredients. "
            "Comparing the two public numbers for a common factor instantly reveals that shared "
            "ingredient -- and that is enough to open both locks."),
        "how": (
            "If two moduli n1 and n2 reuse a prime, then gcd(n1, n2) returns that prime in "
            "near-linear time. Dividing each modulus by the shared prime yields the other "
            "factor, so both keys are fully recovered without factoring anything from scratch."),
        "steps": [
            "Compute g = gcd(n1, n2) for every pair of moduli in the inputs.",
            "Where g is a non-trivial factor, set p = g and q = n / g.",
            "Rebuild each private exponent d = e^-1 mod (p-1)(q-1).",
            "Decrypt the affected ciphertexts.",
        ],
        "refs": ["A. K. Lenstra et al., \"Ron was wrong, Whit is right,\" IACR ePrint 2012/064.",
                 "N. Heninger et al., \"Mining Your Ps and Qs,\" USENIX Security 2012."],
    },
    "rsa_common_modulus": {
        "name": "Common-modulus attack",
        "plain": (
            "The same message was encrypted twice under the same lock but with two different "
            "public exponents. Mixing the two scrambled versions together cancels the lock out "
            "completely, leaving the original message."),
        "how": (
            "Given c1 = m^e1 and c2 = m^e2 mod n with gcd(e1, e2) = 1, Bezout gives integers "
            "a, b with a*e1 + b*e2 = 1. Then c1^a * c2^b = m^(a*e1 + b*e2) = m mod n (using a "
            "modular inverse for the negative exponent). No factoring of n is required."),
        "steps": [
            "Find two ciphertexts of the same plaintext under coprime exponents e1, e2.",
            "Compute Bezout coefficients a, b with a*e1 + b*e2 = 1.",
            "Evaluate m = c1^a * c2^b mod n (invert the base for a negative exponent).",
            "Decode m to bytes.",
        ],
        "refs": ["G. J. Simmons, \"A 'Weak' Privacy Protocol Using the RSA Crypto Algorithm,\" "
                 "Cryptologia, 7(2):180-182, 1983."],
    },
    "rsa_broadcast": {
        "name": "Hastad broadcast attack",
        "plain": (
            "The same message was sent to several people, each with a small-exponent lock. "
            "Collecting enough of those scrambled copies and stitching them back together (with "
            "a remainder-matching theorem) rebuilds the original number, and a plain root then "
            "reveals the message."),
        "how": (
            "For e recipients with pairwise-coprime moduli, the Chinese Remainder Theorem "
            "combines c_i = m^e mod n_i into C = m^e mod (prod n_i). Because m^e < prod n_i, C "
            "equals m^e over the integers, so an exact integer e-th root recovers m."),
        "steps": [
            "Gather e ciphertexts of the same plaintext under distinct moduli n_i.",
            "Combine them with the CRT into C modulo the product of the moduli.",
            "Take the exact integer e-th root of C to obtain m.",
            "Decode m to bytes.",
        ],
        "refs": ["J. Hastad, \"Solving Simultaneous Modular Equations of Low Degree,\" "
                 "SIAM J. Computing, 17(2):336-341, 1988.",
                 "D. Coppersmith, \"Finding a Small Root of a Univariate Modular Equation,\" "
                 "EUROCRYPT 1996."],
    },
    "rsa_complex_prime": {
        "name": "Complex-multiplication prime recovery",
        "plain": (
            "The secret primes were not random -- they were produced by a special mathematical "
            "recipe (complex multiplication). Recognising the recipe lets CipherSleuth run it "
            "forwards and regenerate the very same primes."),
        "how": (
            "When the primes derive from an order of imaginary quadratic discriminant -D, the "
            "Hilbert class polynomial H_D has a root modulo the prime. Factoring H_D (or using "
            "its small-degree structure) yields a j-invariant that reconstructs p and q "
            "directly, factoring n without a general-purpose search."),
        "steps": [
            "Detect the discriminant -D implied by the modulus structure.",
            "Compute the Hilbert class polynomial H_D and find its roots.",
            "Recover the primes p, q from the corresponding curve parameters.",
            "Form d and decrypt as usual.",
        ],
        "refs": ["A. O. L. Atkin and F. Morain, \"Elliptic Curves and Primality Proving,\" "
                 "Math. Comp. 61:29-68, 1993."],
    },
    "rsa_factored": {
        "name": "General factorisation of the modulus",
        "plain": (
            "The lock's big number was not as strong as it looked: ordinary factoring tools "
            "split it back into its prime pieces. Once the pieces are known, the private key "
            "follows automatically."),
        "how": (
            "A budgeted cascade of classical methods -- trial division for small factors, "
            "Pollard's rho (Brent's variant) for medium ones, Pollard's p-1 for primes with "
            "smooth p-1, and a perfect-power test -- fully factors moduli that were built from "
            "small or structurally weak primes."),
        "steps": [
            "Run trial division, then Pollard rho / Brent, then Pollard p-1, then a power test.",
            "Collect the complete prime factorisation of n.",
            "Compute phi(n) = prod (p_i - 1) and d = e^-1 mod phi(n).",
            "Decrypt c with d.",
        ],
        "refs": ["R. P. Brent, \"An Improved Monte Carlo Factorization Algorithm,\" "
                 "BIT 20:176-184, 1980.",
                 "J. M. Pollard, \"Theorems on Factorization and Primality Testing,\" "
                 "Proc. Cambridge Phil. Soc. 76:521-528, 1974."],
    },
    "rsa_private_key_present": {
        "name": "Private key supplied in the inputs",
        "plain": (
            "The private key itself was sitting among the files. Decrypting was simply a matter "
            "of using it -- no attack required."),
        "how": (
            "A private key (or the full set p, q, d) was parsed directly from the inputs. "
            "CipherSleuth loads it and performs the standard RSA decryption c^d mod n."),
        "steps": [
            "Parse the private key material from the inputs.",
            "Apply m = c^d mod n.",
            "Decode m to bytes.",
        ],
        "refs": [],
    },
    "rsa_factors_present": {
        "name": "Prime factors supplied in the inputs",
        "plain": (
            "The secret prime factors were left among the files. That is all that is needed to "
            "rebuild the private key and open the lock."),
        "how": (
            "The prime factors p, q were read from the inputs, giving phi(n) and the private "
            "exponent d = e^-1 mod phi(n) immediately."),
        "steps": [
            "Read the prime factors from the inputs.",
            "Compute phi(n) and d = e^-1 mod phi(n).",
            "Decrypt c with d.",
        ],
        "refs": [],
    },
    "pkcs1_bleichenbacher": {
        "name": "PKCS#1 v1.5 padding-oracle recovery (lattice)",
        "plain": (
            "The lock leaks a tiny yes/no hint about whether a guessed value is \"shaped "
            "correctly\" inside. A whole collection of those hints had already been gathered. "
            "Stacking them up geometrically -- like finding the one point where many walls "
            "meet -- pins down the single message that fits every hint at once."),
        "how": (
            "Each supplied multiplier r is one for which r^e * c is PKCS#1 v1.5 conforming, so "
            "r*m mod n lies in the narrow interval [2B, 3B) with B = 2^(8(k-2)). The unknown m "
            "is thus a hidden number constrained by many modular inequalities -- an instance of "
            "the Hidden Number Problem. A Boneh-Venkatesan lattice with a Kannan embedding turns "
            "the constraints into a short-vector problem, and LLL reduction recovers m; stripping "
            "the 00 02 .. 00 padding yields the message."),
        "steps": [
            "Parse the public key (n, e), the ciphertext c, and the multiplier set R.",
            "Set B = 2^(8*(k-2)); each r in R forces r*m mod n into [2B, 3B).",
            "Build the Boneh-Venkatesan lattice and append a Kannan embedding row.",
            "Reduce the basis with LLL; read m from the resulting short vector.",
            "Strip the PKCS#1 v1.5 padding (00 02 .. 00) to reveal the message.",
        ],
        "refs": ["D. Bleichenbacher, \"Chosen Ciphertext Attacks Against Protocols Based on "
                 "the RSA Encryption Standard PKCS #1,\" CRYPTO 1998.",
                 "D. Boneh and R. Venkatesan, \"Hardness of Computing the Most Significant Bits "
                 "of Secret Keys in Diffie-Hellman...,\" CRYPTO 1996.",
                 "A. K. Lenstra, H. W. Lenstra, L. Lovasz, \"Factoring Polynomials with Rational "
                 "Coefficients,\" Math. Ann. 261:515-534, 1982.",
                 "https://eprint.iacr.org/2023/032"],
    },
    "forgeable_signature": {
        "name": "Low-exponent signature forgery",
        "plain": (
            "A digital-signature scheme used a tiny exponent and did not check its padding "
            "carefully. That lets a convincing fake signature be constructed from scratch, "
            "without ever knowing the private key."),
        "how": (
            "With e = 3 and lax PKCS#1 v1.5 signature verification (Bleichenbacher's attack), a "
            "forger places the target hash in the low bytes of a block and fills the high bytes "
            "so that the whole number is a perfect cube. The integer cube root is then a valid "
            "signature under the loose verifier."),
        "steps": [
            "Build a PKCS#1 v1.5 signature block ending in the DigestInfo and target hash.",
            "Pad the remaining high bytes so the block is (close to) a perfect cube.",
            "Take the integer cube root (Hensel-lift mod 2^k as needed).",
            "Submit the root as the signature.",
        ],
        "refs": ["D. Bleichenbacher, \"Forging some RSA signatures with pencil and paper,\" "
                 "CRYPTO 2006 rump session."],
    },
    "forgeable_signature_no_key": {
        "name": "Low-exponent signature forgery (no key needed)",
        "plain": (
            "The signature check was loose enough that a fake could be forged with no private "
            "key at all -- just arithmetic on the public numbers."),
        "how": (
            "As with the low-exponent forgery, a small verification exponent and unchecked "
            "padding let the attacker solve for a block that is a perfect e-th power containing "
            "the target digest, then take its integer e-th root."),
        "steps": [
            "Construct the signature block around the target DigestInfo.",
            "Adjust the free bytes so the block is a perfect e-th power.",
            "Take the integer e-th root as the forged signature.",
        ],
        "refs": ["D. Bleichenbacher, \"Forging some RSA signatures with pencil and paper,\" "
                 "CRYPTO 2006 rump session."],
    },
    "aes_decrypt": {
        "name": "Symmetric decryption with a recovered key",
        "plain": (
            "A secret key was found sitting in the files. Applying it with the matching cipher "
            "settings unlocked the data directly."),
        "how": (
            "A symmetric key (and, where needed, IV/mode) was recovered from the inputs or "
            "static analysis, and the ciphertext was decrypted with the corresponding block "
            "cipher."),
        "steps": [
            "Recover the key and cipher parameters (mode, IV) from the inputs.",
            "Decrypt the ciphertext with the matching block cipher.",
            "Remove padding and decode the plaintext.",
        ],
        "refs": [],
    },
}

# References that apply to the engine itself, always cited in the technical report.
ENGINE_REFS = [
    "A. K. Lenstra, H. W. Lenstra, L. Lovasz, \"Factoring Polynomials with Rational "
    "Coefficients,\" Math. Ann. 261:515-534, 1982.",
]


# --------------------------------------------------------------------------- #
# Helpers over the report dict.
# --------------------------------------------------------------------------- #
def is_solved(rep: Dict) -> bool:
    """True when the investigation actually recovered plaintext."""
    if any(c.get("state") in ("verified", "candidate") for c in rep.get("candidates", [])):
        return True
    return any(f.get("label") in SOLVE_LABELS for f in rep.get("findings", []))


def _solve_findings(rep: Dict) -> List[Dict]:
    """Findings that represent a recovery, most confident first."""
    solves = [f for f in rep.get("findings", []) if f.get("label") in SOLVE_LABELS]
    solves.sort(key=lambda f: -float(f.get("confidence", 0)))
    return solves


def _knowledge(f: Dict) -> Dict:
    """The explanation for a finding: a registry entry or a generic fallback."""
    entry = KNOWLEDGE.get(f.get("rule", ""))
    if entry:
        return entry
    desc = f.get("description", "") or f.get("title", "")
    return {
        "name": f.get("title", "Recovery"),
        "plain": desc,
        "how": desc,
        "steps": ["Re-run CipherSleuth on the same inputs to reproduce this result."],
        "refs": [],
    }


def _recovered_values(rep: Dict) -> List[Tuple[str, str]]:
    """(state, value) pairs for recovered strings, verified first."""
    order = {"verified": 0, "candidate": 1, "rejected": 2}
    cands = sorted(rep.get("candidates", []), key=lambda c: order.get(c.get("state"), 9))
    return [(c.get("state", "candidate"), c.get("value", "")) for c in cands]


def _esc(s) -> str:
    return html.escape(str(s if s is not None else ""))


# --------------------------------------------------------------------------- #
# Inline SVG building blocks.
# --------------------------------------------------------------------------- #
def _svg_pipeline(stages: List[Tuple[str, str]], accent: str) -> str:
    """A horizontal flow of labelled rounded boxes joined by arrows."""
    bw, bh, gap, pad = 168, 76, 48, 14
    n = len(stages)
    width = pad * 2 + n * bw + (n - 1) * gap
    height = bh + 44
    cy = 30 + bh / 2
    parts = [f'<svg viewBox="0 0 {width} {height}" width="100%" '
             f'role="img" xmlns="http://www.w3.org/2000/svg" font-family="inherit">',
             '<defs><marker id="ah" markerWidth="9" markerHeight="9" refX="7" refY="3" '
             'orient="auto"><path d="M0,0 L7,3 L0,6 Z" fill="#94a3b8"/></marker></defs>']
    for i, (label, sub) in enumerate(stages):
        x = pad + i * (bw + gap)
        last = i == n - 1
        fill = accent if last else "#ffffff"
        stroke = accent if last else "#cbd5e1"
        tcol = "#ffffff" if last else "#0f172a"
        scol = "#d1fae5" if last else "#64748b"
        parts.append(f'<rect x="{x}" y="30" width="{bw}" height="{bh}" rx="12" '
                     f'fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>')
        parts.append(f'<text x="{x + bw/2:.0f}" y="{cy - 6:.0f}" text-anchor="middle" '
                     f'font-size="14" font-weight="700" fill="{tcol}">{_esc(label)}</text>')
        parts.append(f'<text x="{x + bw/2:.0f}" y="{cy + 14:.0f}" text-anchor="middle" '
                     f'font-size="11" fill="{scol}">{_esc(sub)}</text>')
        if not last:
            ax = x + bw + 6
            parts.append(f'<line x1="{ax}" y1="{cy:.0f}" x2="{ax + gap - 14}" y2="{cy:.0f}" '
                         f'stroke="#94a3b8" stroke-width="2" marker-end="url(#ah)"/>')
    parts.append("</svg>")
    return "".join(parts)


def _svg_chain(steps: List[str], accent: str) -> str:
    """A vertical provenance chain: original file at the top, plaintext at the bottom."""
    rh, gap, pad, bw = 46, 22, 16, 440
    n = len(steps)
    height = pad * 2 + n * rh + (n - 1) * gap
    width = bw + pad * 2
    parts = [f'<svg viewBox="0 0 {width} {height}" width="100%" '
             f'xmlns="http://www.w3.org/2000/svg" role="img" font-family="inherit">']
    for i, label in enumerate(steps):
        y = pad + i * (rh + gap)
        last = i == n - 1
        fill = accent if last else "#f8fafc"
        stroke = accent if last else "#cbd5e1"
        tcol = "#ffffff" if last else "#0f172a"
        parts.append(f'<rect x="{pad}" y="{y}" width="{bw}" height="{rh}" rx="10" '
                     f'fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>')
        parts.append(f'<text x="{pad + 16}" y="{y + rh/2 + 5:.0f}" font-size="13" '
                     f'fill="{tcol}">{_esc(label)}</text>')
        if not last:
            ax = pad + bw / 2
            parts.append(f'<line x1="{ax}" y1="{y + rh}" x2="{ax}" y2="{y + rh + gap}" '
                         f'stroke="#94a3b8" stroke-width="2"/>')
            parts.append(f'<path d="M{ax - 5},{y + rh + gap - 6} L{ax},{y + rh + gap} '
                         f'L{ax + 5},{y + rh + gap - 6}" fill="#94a3b8"/>')
    parts.append("</svg>")
    return "".join(parts)


def _svg_pkcs1_interval(accent: str) -> str:
    """A small schematic of many conforming constraints pinning one value."""
    w, h = 460, 150
    parts = [f'<svg viewBox="0 0 {w} {h}" width="100%" xmlns="http://www.w3.org/2000/svg" '
             f'role="img" font-family="inherit">']
    # number line 0 .. n with the conforming band [2B,3B)
    y = 70
    parts.append(f'<line x1="20" y1="{y}" x2="{w-20}" y2="{y}" stroke="#cbd5e1" stroke-width="2"/>')
    parts.append(f'<text x="20" y="{y+26}" font-size="11" fill="#64748b">0</text>')
    parts.append(f'<text x="{w-28}" y="{y+26}" font-size="11" fill="#64748b">n</text>')
    bx1, bx2 = 180, 250
    parts.append(f'<rect x="{bx1}" y="{y-16}" width="{bx2-bx1}" height="32" rx="4" '
                 f'fill="{accent}" opacity="0.18" stroke="{accent}"/>')
    parts.append(f'<text x="{(bx1+bx2)//2}" y="{y-24}" text-anchor="middle" font-size="11" '
                 f'fill="{accent}">[2B, 3B)</text>')
    # several "constraints" (ticks) all landing in the band -> one dashed value
    for dx in (195, 210, 222, 235):
        parts.append(f'<line x1="{dx}" y1="{y-16}" x2="{dx}" y2="{y+16}" stroke="{accent}" '
                     f'stroke-width="1" opacity="0.5"/>')
    parts.append(f'<line x1="215" y1="{y-40}" x2="215" y2="{y+40}" stroke="{accent}" '
                 f'stroke-width="2" stroke-dasharray="4 3"/>')
    parts.append(f'<text x="215" y="{y+56}" text-anchor="middle" font-size="12" '
                 f'font-weight="700" fill="{accent}">r &#183; m mod n</text>')
    parts.append(f'<text x="{w//2}" y="22" text-anchor="middle" font-size="12" fill="#475569">'
                 f'every multiplier forces r&#183;m into the same narrow band</text>')
    parts.append("</svg>")
    return "".join(parts)


# --------------------------------------------------------------------------- #
# Shared page shell.
# --------------------------------------------------------------------------- #
_CSP = ("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
        "style-src 'unsafe-inline'; img-src data:\">")


def _shell(title: str, kicker: str, subtitle: str, accent: str, body: str) -> str:
    return (
        "<!DOCTYPE html><html lang=en><head><meta charset=utf-8>"
        "<meta name=viewport content=\"width=device-width, initial-scale=1\">"
        f"{_CSP}<title>{_esc(title)}</title><style>"
        ":root{--accent:" + accent + "}"
        "*{box-sizing:border-box}"
        "body{font:16px/1.65 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;"
        "color:#1e293b;margin:0;background:#f1f5f9}"
        ".wrap{max-width:860px;margin:0 auto;background:#fff;box-shadow:0 1px 40px rgba(15,23,42,.08)}"
        ".hero{padding:44px 48px 40px;color:#fff;background:linear-gradient(135deg,var(--accent),#0b1020)}"
        ".hero .kick{text-transform:uppercase;letter-spacing:.14em;font-size:12px;font-weight:700;opacity:.8;margin:0}"
        ".hero h1{font-size:30px;line-height:1.2;margin:10px 0 8px}"
        ".hero p{margin:0;font-size:16px;opacity:.9;max-width:62ch}"
        "main{padding:8px 48px 56px}"
        "section{padding:22px 0;border-bottom:1px solid #eef2f7}section:last-child{border-bottom:0}"
        "h2{font-size:21px;margin:18px 0 10px;color:#0f172a}"
        "h3{font-size:16px;margin:20px 0 6px;color:#0f172a}"
        "p{margin:10px 0}"
        ".lead{font-size:17px;color:#334155}"
        ".fig{margin:18px 0;padding:16px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px}"
        ".cap{font-size:13px;color:#64748b;margin:8px 2px 0;text-align:center}"
        ".step{display:flex;gap:14px;align-items:flex-start;margin:14px 0}"
        ".num{flex:0 0 30px;height:30px;border-radius:50%;background:var(--accent);color:#fff;"
        "font-weight:700;display:flex;align-items:center;justify-content:center;font-size:14px}"
        ".step .bd{flex:1}.step h3{margin:2px 0 4px}"
        ".big{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:19px;font-weight:700;"
        "color:#065f46;background:#ecfdf5;border:1px solid #6ee7b7;border-radius:10px;"
        "padding:14px 18px;margin:10px 0;word-break:break-all}"
        ".big.cand{color:#92400e;background:#fffbeb;border-color:#fcd34d}"
        ".pill{display:inline-block;font-size:11px;font-weight:700;text-transform:uppercase;"
        "letter-spacing:.06em;padding:3px 9px;border-radius:999px;margin-right:6px;vertical-align:middle}"
        ".pill.v{background:#dcfce7;color:#166534}.pill.c{background:#fef9c3;color:#854d0e}"
        ".badges{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0}"
        ".badge{background:#eef2ff;color:#3730a3;border-radius:8px;padding:6px 12px;font-size:13px;font-weight:600}"
        "ol{margin:8px 0 8px 2px;padding-left:22px}ol li{margin:6px 0}"
        "table{border-collapse:collapse;width:100%;font-size:13px;margin:12px 0}"
        "th,td{border:1px solid #e2e8f0;padding:7px 9px;text-align:left;vertical-align:top}"
        "th{background:#f8fafc;font-weight:700}"
        "code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}"
        "pre{background:#0f172a;color:#e2e8f0;padding:14px 16px;border-radius:10px;overflow-x:auto;font-size:13px}"
        "code{background:#f1f5f9;padding:1px 5px;border-radius:4px;font-size:.92em}"
        ".callout{background:#f0f9ff;border-left:4px solid var(--accent);padding:12px 16px;"
        "border-radius:0 8px 8px 0;margin:14px 0;font-size:15px}"
        ".gloss dt{font-weight:700;margin-top:10px}.gloss dd{margin:2px 0 0 0;color:#475569}"
        ".refs{font-size:13.5px;color:#334155}.refs li{margin:7px 0}"
        "footer{padding:20px 48px 34px;color:#94a3b8;font-size:12.5px}"
        "@media print{body{background:#fff}.wrap{box-shadow:none}}"
        "</style></head><body><div class=wrap>"
        f"<header class=hero><p class=kick>{_esc(kicker)}</p><h1>{_esc(title)}</h1>"
        f"<p>{_esc(subtitle)}</p></header><main>{body}</main>"
        f"<footer>Generated by CipherSleuth v{_esc(__version__)}. "
        "Confidence values are fixed per-rule scores, not measured probabilities. "
        "This document contains no scripts and makes no network requests.</footer>"
        "</div></body></html>")


def _fig(svg: str, caption: str) -> str:
    return f'<div class=fig>{svg}<div class=cap>{_esc(caption)}</div></div>'


# --------------------------------------------------------------------------- #
# Beginner walkthrough.
# --------------------------------------------------------------------------- #
GLOSSARY = {
    "rsa": ("RSA", "A widely used public-key lock. A public number encrypts; a secret number, "
            "derived from two hidden prime factors, decrypts."),
    "modulus": ("Modulus (n)", "The big public number in an RSA key, made by multiplying two "
                "secret prime numbers together."),
    "prime": ("Prime number", "A whole number divisible only by 1 and itself. RSA's security "
              "rests on how hard it is to split a large number back into its primes."),
    "exponent": ("Exponent (e, d)", "The powers used to encrypt (e) and decrypt (d). A badly "
                 "chosen exponent can make the lock easy to pick."),
    "padding": ("Padding", "Extra bytes wrapped around a message before encryption to give it a "
                "fixed, recognisable shape. Mistakes in checking it can leak information."),
    "lattice": ("Lattice / LLL", "A regular grid of points in many dimensions. Reducing a "
                "lattice (the LLL algorithm) finds its shortest vectors, which here pins down "
                "the one hidden message consistent with every clue."),
    "oracle": ("Padding oracle", "A system that unintentionally answers yes/no questions about a "
               "secret -- here, whether a guess has valid padding. Enough answers reveal the secret."),
    "ciphertext": ("Ciphertext", "The scrambled, encrypted form of a message."),
    "plaintext": ("Plaintext", "The original, readable message before encryption (or after it is "
                  "recovered)."),
}

_TERM_TRIGGERS = {
    "rsa": "rsa", "modulus": "modulus", "prime": "prime", "exponent": "exponent",
    "padding": "padding", "lattice": "lattice", "oracle": "oracle",
    "ciphertext": "ciphertext", "plaintext": "plaintext", "pkcs": "padding",
}


def _relevant_glossary(text: str) -> List[Tuple[str, str]]:
    low = text.lower()
    keys: List[str] = []
    for trigger, key in _TERM_TRIGGERS.items():
        if trigger in low and key not in keys:
            keys.append(key)
    return [GLOSSARY[k] for k in keys]


def beginner_html(rep: Dict) -> str:
    ch = rep["challenge"]
    s = ch.get("summary") or {}
    solves = _solve_findings(rep)
    values = _recovered_values(rep)
    accent = TEAL

    # Hero pipeline: files -> clue -> technique -> plaintext
    technique = _knowledge(solves[0])["name"] if solves else "Analysis"
    stages = [("Input files", f"{s.get('files', 0)} file(s)"),
              ("Clue spotted", "weakness found"),
              ("Technique", technique.split("(")[0].strip()[:22]),
              ("Plaintext", "recovered")]
    body = [f'<section><p class=lead>You handed CipherSleuth a set of encrypted files. '
            f'This page tells the story of how it read the hidden message back out -- in plain '
            f'language, step by step, assuming no background in cryptography.</p>'
            f'{_fig(_svg_pipeline(stages, accent), "The journey from encrypted files to readable text.")}'
            f'</section>']

    # What you handed in
    originals = [a for a in rep["artifacts"] if a.get("origin") == "original"]
    names = ", ".join(_esc(a["display_path"]) for a in originals[:6]) or "the submitted files"
    more = "" if len(originals) <= 6 else f" and {len(originals) - 6} more"
    body.append(
        f'<section><h2>1. What you handed in</h2>'
        f'<p>The investigation started with <strong>{s.get("files", 0)} file(s)</strong> '
        f'({s.get("bytes", 0):,} bytes): {names}{more}. CipherSleuth copied them into a '
        f'read-only workspace so the originals could never be changed, then looked for clues.</p>'
        f'</section>')

    # How it was solved -- numbered, plain language
    body.append('<section><h2>2. How the message was uncovered</h2>')
    if solves:
        for i, f in enumerate(solves, 1):
            k = _knowledge(f)
            body.append(
                f'<div class=step><div class=num>{i}</div><div class=bd>'
                f'<h3>{_esc(k["name"])}</h3><p>{_esc(k["plain"])}</p></div></div>')
    else:
        body.append('<div class=step><div class=num>1</div><div class=bd>'
                     '<h3>A readable message surfaced</h3>'
                     '<p>While transforming and decoding the files, CipherSleuth found text that '
                     'matches the shape of the answer you were looking for.</p></div></div>')
    body.append('</section>')

    # The recovered text
    body.append('<section><h2>3. The recovered text</h2>')
    if values:
        for state, val in values:
            cls = "big" if state == "verified" else "big cand"
            pill = ('<span class="pill v">verified</span>' if state == "verified"
                    else '<span class="pill c">candidate</span>')
            body.append(f'<p>{pill}</p><div class="{cls}">{_esc(val)}</div>')
        if any(st == "verified" for st, _ in values):
            body.append('<p class=callout>A <strong>verified</strong> result means its fingerprint '
                         '(a SHA-256 hash) exactly matches the one you supplied -- this is the real '
                         'answer, not just a look-alike.</p>')
        else:
            body.append('<p class=callout>This is a <strong>candidate</strong>: it matches the '
                         'expected shape of the answer. Supply the expected hash to have CipherSleuth '
                         'confirm it automatically.</p>')
    else:
        body.append('<p>The plaintext was recovered and written into the workspace as a derived '
                    'file; see the technical report for its exact provenance.</p>')
    body.append('</section>')

    # In a nutshell
    nutshell = (_knowledge(solves[0])["plain"] if solves
                else "CipherSleuth decoded and transformed the inputs until a readable message appeared.")
    body.append(f'<section><h2>4. In a nutshell</h2><p>{_esc(nutshell)}</p></section>')

    # Glossary of just the relevant terms
    gloss_src = " ".join(_knowledge(f)["name"] + " " + _knowledge(f)["plain"] for f in solves)
    terms = _relevant_glossary(gloss_src + " " + technique)
    if terms:
        body.append('<section><h2>5. A few words explained</h2><dl class=gloss>')
        for term, definition in terms:
            body.append(f'<dt>{_esc(term)}</dt><dd>{_esc(definition)}</dd>')
        body.append('</dl></section>')

    return _shell(
        title="How the plaintext was recovered",
        kicker="A plain-language walkthrough",
        subtitle=f"Investigation \u201c{ch['name']}\u201d \u00b7 for readers new to cryptography",
        accent=accent, body="".join(body))


# --------------------------------------------------------------------------- #
# Technical report.
# --------------------------------------------------------------------------- #
def technical_html(rep: Dict) -> str:
    ch = rep["challenge"]
    s = ch.get("summary") or {}
    solves = _solve_findings(rep)
    values = _recovered_values(rep)
    accent = INDIGO
    tool = rep.get("tool", {})

    body = []

    # Executive summary + badges
    primary = _knowledge(solves[0])["name"] if solves else "analysis pipeline"
    body.append(
        f'<section><h2>Executive summary</h2>'
        f'<p class=lead>CipherSleuth recovered plaintext from the inputs of investigation '
        f'<strong>{_esc(ch["name"])}</strong> using <strong>{_esc(primary)}</strong>'
        f'{" and " + str(len(solves) - 1) + " further step(s)" if len(solves) > 1 else ""}. '
        f'This report records the attack, its parameters, the reasoning behind it, and the '
        f'exact steps to reproduce the result.</p>'
        f'<div class=badges>'
        f'<span class=badge>{s.get("files", 0)} input file(s)</span>'
        f'<span class=badge>{s.get("derived", 0)} derived artifact(s)</span>'
        f'<span class=badge>{s.get("modules_complete", 0)}/{len(s.get("modules", []))} modules</span>'
        f'<span class=badge>{s.get("elapsed_s", 0)} s</span>'
        f'<span class=badge>CipherSleuth v{_esc(tool.get("version", __version__))}</span>'
        f'</div></section>')

    # Attack chain diagram
    stages = [("Ingest", "hash & confine")]
    for f in solves[:3]:
        stages.append((_knowledge(f)["name"].split("(")[0].strip()[:18], f.get("rule", "")))
    stages.append(("Plaintext", "verified" if any(st == "verified" for st, _ in values) else "recovered"))
    body.append(f'<section><h2>Attack chain</h2>'
                f'{_fig(_svg_pipeline(stages, accent), "Stages from ingestion to recovered plaintext.")}'
                f'</section>')

    # Per-attack detail
    body.append('<section><h2>Recovery, step by step</h2>')
    if not solves:
        body.append('<p>Plaintext was produced by the decoding/transform pipeline rather than a '
                    'single named attack; the provenance chain below shows each transformation.</p>')
    for i, f in enumerate(solves, 1):
        k = _knowledge(f)
        body.append(f'<h3>{i}. {_esc(k["name"])}</h3>')
        body.append(f'<p><strong>What was detected.</strong> {_esc(f.get("description", ""))}</p>')
        body.append(f'<p><strong>Why it works.</strong> {_esc(k["how"])}</p>')
        # parameters from finding.data
        data = f.get("data") or {}
        if data:
            rows = "".join(f'<tr><td><code>{_esc(key)}</code></td><td>{_esc(val)}</td></tr>'
                           for key, val in data.items())
            body.append(f'<table><tr><th>Parameter</th><th>Value</th></tr>{rows}</table>')
        # evidence
        ev = f.get("evidence") or []
        if ev:
            rows = "".join(
                f'<tr><td>{_esc(e.get("path", ""))}'
                f'{":" + str(e["line"]) if e.get("line") else ""}</td>'
                f'<td><code>{_esc(e.get("excerpt", ""))}</code></td></tr>' for e in ev)
            body.append(f'<table><tr><th>Evidence</th><th>Detail</th></tr>{rows}</table>')
        # replication
        steps = "".join(f'<li>{_esc(step)}</li>' for step in k["steps"])
        body.append(f'<p><strong>How to reproduce.</strong></p><ol>{steps}</ol>')
        body.append(f'<p style="font-size:13px;color:#64748b">'
                    f'{_esc(f.get("module", ""))} v{_esc(f.get("module_version", ""))} '
                    f'\u00b7 rule <code>{_esc(f.get("rule", ""))}</code> '
                    f'\u00b7 severity {_esc(f.get("severity", ""))} '
                    f'\u00b7 confidence {float(f.get("confidence", 0)):.2f}</p>')
        if f.get("rule") == "pkcs1_bleichenbacher":
            body.append(_fig(_svg_pkcs1_interval(accent),
                             "Each conforming multiplier constrains r\u00b7m mod n to [2B, 3B); "
                             "together they fix a single plaintext."))
    body.append('</section>')

    # Recovered values + provenance chain
    body.append('<section><h2>Recovered plaintext &amp; provenance</h2>')
    for state, val in values:
        pill = ('<span class="pill v">verified</span>' if state == "verified"
                else '<span class="pill c">candidate</span>')
        cls = "big" if state == "verified" else "big cand"
        body.append(f'<p>{pill}</p><div class="{cls}">{_esc(val)}</div>')
    chains = [c for c in rep.get("candidates", []) if c.get("chain")]
    if chains:
        steps = []
        for step in chains[0]["chain"]:
            via = ""
            if step.get("finding"):
                via = f'  [{step["finding"]["module"]} / {step["finding"]["rule"]}]'
            label = f'{step["artifact"]} \u2014 {step.get("transformation") or "original file"}{via}'
            steps.append(label if len(label) <= 62 else label[:59] + "\u2026")
        body.append(_fig(_svg_chain(steps, accent),
                         "Provenance: each artifact back to the original input it came from."))
    body.append('</section>')

    # Reproduce with the tool
    src = ch.get("source_path", "<inputs>")
    body.append(
        f'<section><h2>Reproduce with CipherSleuth</h2>'
        f'<p>The entire investigation is deterministic and offline. Re-run it with:</p>'
        f'<pre>ciphersleuth scan {_esc(src)}</pre>'
        f'<p>Append <code>--flag-sha256 &lt;hash&gt;</code> to have the recovered value verified '
        f'against a known answer, or <code>--format md</code> / <code>--format json</code> for the '
        f'machine-readable report. These two write-ups are regenerated automatically on every run '
        f'that recovers plaintext.</p></section>')

    # Findings and artifacts tables (full record)
    frows = "".join(
        f'<tr><td>{_esc(f.get("severity"))}</td><td>{_esc(f.get("title"))}</td>'
        f'<td><code>{_esc(f.get("rule"))}</code></td><td>{_esc(f.get("label"))}</td>'
        f'<td>{float(f.get("confidence", 0)):.2f}</td></tr>' for f in rep.get("findings", []))
    body.append(f'<section><h2>All findings</h2><table>'
                f'<tr><th>Severity</th><th>Finding</th><th>Rule</th><th>Label</th><th>Conf.</th></tr>'
                f'{frows}</table></section>')

    arows = "".join(
        f'<tr><td>{_esc(a.get("display_path"))}</td><td>{_esc(a.get("detected_type"))}</td>'
        f'<td>{a.get("size", 0)}</td><td><code>{_esc((a.get("sha256") or "")[:16])}&#8230;</code></td>'
        f'<td>{_esc(a.get("transformation") or "original")}</td></tr>' for a in rep.get("artifacts", []))
    body.append(f'<section><h2>Artifacts</h2><table>'
                f'<tr><th>Path</th><th>Type</th><th>Size</th><th>SHA-256</th><th>Origin</th></tr>'
                f'{arows}</table></section>')

    # References
    refs: List[str] = []
    for f in solves:
        for r in _knowledge(f).get("refs", []):
            if r not in refs:
                refs.append(r)
    for r in ENGINE_REFS:
        if r not in refs:
            refs.append(r)
    if refs:
        items = "".join(f'<li>{_esc(r)}</li>' for r in refs)
        body.append(f'<section><h2>References</h2><ol class=refs>{items}</ol></section>')

    ext = tool.get("external_tools") or {}
    env = ", ".join(f"{k} {v}" for k, v in ext.items()) or "none"
    body.append(f'<section><h2>Reproduction environment</h2>'
                f'<p>CipherSleuth v{_esc(tool.get("version", __version__))}; external tools: '
                f'{_esc(env)}. Originals left unchanged: '
                f'{"yes" if s.get("originals_unchanged") else "NO"}.</p></section>')

    return _shell(
        title=f"Technical report: {ch['name']}",
        kicker="Technical report & replication guide",
        subtitle="Attack, parameters, reasoning and reproduction steps.",
        accent=accent, body="".join(body))


# --------------------------------------------------------------------------- #
# File output.
# --------------------------------------------------------------------------- #
def write_pair(rep: Dict, out_dir, stem: str) -> List[Path]:
    """Write both write-ups into out_dir as <stem>-walkthrough.html and
    <stem>-technical.html. Returns the two paths."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    p1 = out / f"{stem}-walkthrough.html"
    p2 = out / f"{stem}-technical.html"
    p1.write_text(beginner_html(rep), encoding="utf-8")
    p2.write_text(technical_html(rep), encoding="utf-8")
    return [p1, p2]


def generate(store, cid: int, ws) -> List[str]:
    """If the investigation recovered plaintext, write the two write-ups into the
    workspace's reports/ folder. Returns workspace-relative paths (empty if unsolved)."""
    from . import report
    rep = report.build(store, cid)
    if not is_solved(rep):
        return []
    (ws.root / "reports").mkdir(parents=True, exist_ok=True)
    (ws.root / "reports" / "walkthrough.html").write_text(beginner_html(rep), encoding="utf-8")
    (ws.root / "reports" / "technical.html").write_text(technical_html(rep), encoding="utf-8")
    return ["reports/walkthrough.html", "reports/technical.html"]

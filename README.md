# CipherSleuth

Automated cryptanalysis and CTF investigation framework (version 0.1.0, the first release from the proposal).

You give CipherSleuth a challenge folder or archive. It works on a copy, never runs the challenge's code, and reports what it found. Every finding points back to the exact files and lines it came from.

## Quick start

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# Command line
.venv/bin/ciphersleuth scan samples/ecdsa-lcg
.venv/bin/ciphersleuth scan samples/demo-vigenere --format md

# Web interface on http://127.0.0.1:8765/
.venv/bin/ciphersleuth serve
```

The web interface can browse and submit only folders under the directory it was started from. Set `CIPHERSLEUTH_ROOT` to change this. Databases and workspace copies go in `.ciphersleuth/`, or `CIPHERSLEUTH_HOME` if set.

## What it does

| Module | What it does |
|---|---|
| inventory | Copies the challenge, records sizes, permissions and SHA-256 hashes, and re-checks the originals afterwards |
| identify | Detects real file types from magic bytes, flags extension mismatches and measures entropy |
| strings | Extracts printable strings, Python-literal output files (`name = value`) and `key: value` leads |
| encoding | Decodes Base64, Base32, hex, binary, decimal, URL, ASCII85 and escape sequences, keeping only output that makes sense |
| classical | Tries Caesar/ROT, ROT47, Atbash and Vigenère, with or without a key found elsewhere |
| xor | Tries single-byte keys, known flag prefixes, bounded repeating keys, and keys found elsewhere |
| script-inspect | Reads source code for weak nonce generation, keys derived from secrets, hard-coded keys, ECB mode, fixed IVs, predictable seeds and cipher families |
| archive | Extracts zip, tar, gzip, bzip2 and xz within limits (200 files, 50 MB, depth 3), and opens encrypted zips with passwords found in the challenge |
| decrypt | Decrypts AES (ECB, CBC or CTR), but only with a key found in the challenge. It never searches for keys |

After the modules run, CipherSleuth links related files, runs its RSA weakness checks, and searches every original and derived file for flags.

### RSA weakness checks

A cross-file stage (like correlation) groups RSA parameters — `n`, `e`, `c`, and sometimes `p`, `q`, `d` — from any file, including PEM public keys, into parameter sets, then runs bounded checks for the common CTF mistakes:

| Check | Fires when |
|---|---|
| Small exponent, no padding | The ciphertext is a perfect e-th power, so m^e never wrapped the modulus |
| Close primes (Fermat) | The two primes are near each other |
| Shared prime | Two moduli share a factor (recovered by GCD) |
| Common modulus | One message encrypted twice under the same modulus with coprime exponents |
| Broadcast (Håstad) | The same message sent to e recipients under exponent e |
| Small private exponent (Wiener) | d is small relative to the modulus |
| Complex prime (CM) | A prime built so `4p − 1 = D·s²`, factored by complex multiplication (needs `mpmath`) |
| General factoring | `n` has small, smooth, repeated or perfect-power factors that bounded methods recover |

The complex-prime check detects the construction statically (a prime of the form `(D·s² + 1)/4`), builds the Hilbert class polynomial for discriminant −D, and factors `n` with the CM method (bounded to small class numbers and a time budget). This solves CryptoHack's "Complex Primes" (`samples/complex-primes/`) to `crypto{I_want_to_Break_Square-free_4p-1}`.

When no specific weakness fires, CipherSleuth attempts to factor the modulus directly with **bounded general methods**: trial division, a perfect-power test, and Pollard's rho (Brent) and *p* − 1. This recovers keys whose primes are small, close to smooth, or repeated — multi-prime moduli, small-factor products, prime powers — without any single-key weakness. The whole layer runs under one time budget (`GENERAL_FACTOR_BUDGET`, 20 s) so a genuinely strong modulus is left untouched for a more specific attack rather than stalling the scan.

Each check is bounded in time and iterations — there is no unbounded or sub-exponential factoring and no open-ended search. Every recovery is verified mathematically (the factors multiply to `n`, or re-encrypting the message reproduces the ciphertext) before anything is reported. A correctly generated key is reported as "no known weakness found", which is **not** a proof of security. It then writes JSON, Markdown or HTML reports.

### Lattice attacks: PKCS#1 v1.5 padding oracle (static Bleichenbacher)

CipherSleuth ships its own LLL (`ciphersleuth/lattice.py`) — the classic algorithm with a floating Gram–Schmidt (via `mpmath`) and incremental swap updates, so it needs neither Sage nor fpylll. On top of it sits a Hidden Number Problem solver: given many samples of the form "`a·x mod n` lies in a known short interval", it embeds the constraints in a Boneh–Venkatesan lattice (with a Kannan embedding for the target) whose shortest vector reveals `x`.

That is exactly the information a **PKCS#1 v1.5 padding oracle** leaks. A conforming block `00 02 || PS || 00 || M` is an integer in `[2B, 3B)` with `B = 2^(8·(k−2))`, so each multiplier `r` for which `r^e·c` pad-conforms tells you `r·m mod n ∈ [2B, 3B)`. The `pkcs1-oracle` cross-file stage finds an RSA public key, a ciphertext, and such a multiplier set anywhere in the challenge, recovers `m` with one lattice reduction, strips the padding, and writes out the message. It solves a real 1024-bit HTB challenge (a ~250 s reduction over 78 multipliers); the bundled `samples/pkcs1-oracle/` is the same attack at 256 bits (~1 s). The stage refuses moduli whose multiplier count would push the lattice past `MAX_LLL_DIM`.

**Labels.** Findings are labelled *decoded*, *candidate plaintext* or *decrypted*. A flag that matches the pattern is a *candidate*. It becomes *verified* only if it matches a SHA-256 you supply (`--flag-sha256`).

**Confidence values** are fixed per rule or heuristic scores. They are not measured probabilities.

## Samples

- `samples/ecdsa-lcg`: the supplied ECDSA challenge. CipherSleuth reports the weak nonce generator, the AES key derived from the signing key, and the parsed output. It finds no flag, because recovering this one needs an attack 1.0 does not include.
- `samples/demo-vigenere`: the proposal's demonstration bundle, rebuilt by `python samples/build_demo.py`. CipherSleuth decodes the clue, opens the nested archive, finds the key and decrypts the Vigenère ciphertext. It then reports the flag with its evidence chain.
- `samples/rsa/*`: one bundle per RSA weakness, plus a `sound` key that must not be solved. Rebuilt by `python samples/build_rsa.py`. The weakness bundles each recover `flag{rsa_weaknesses_are_fun}`; `general-factor` is a multi-prime modulus with no single-key weakness, cracked only by the general-factoring layer to `crypto{sm00th_factors}`; `sound` reports no weakness.
- `samples/pkcs1-oracle`: a static PKCS#1 v1.5 padding-oracle bundle (public key, ciphertext, and a conforming multiplier set), rebuilt by `python samples/build_pkcs1.py`. CipherSleuth recovers the plaintext by lattice reduction and reports `HTB{p4dd1ng_0racle}`. A 256-bit instance of the 1024-bit HTB challenge.

### Interactive solving (opt-in)

Some challenges hand out the flag only from a live server. CipherSleuth can detect a forgeable small-exponent signature check (a verifier that computes `pow(sig, e, N)` and strips NUL bytes before comparing), forge the input that defeats it, and — **only when you opt in** — submit it and capture the flag.

```bash
# Offline: detect the weakness and print the forged input, no network
ciphersleuth scan samples/vote-pedro --flag-pattern 'crypto\{[^}]+\}'

# Opt in to solve it against the live server
ciphersleuth scan samples/vote-pedro --flag-pattern 'crypto\{[^}]+\}' \
  --allow-network --solve-target socket.cryptohack.org:13375
```

The engine opens a network connection **only** when both `--allow-network` and `--solve-target` are given; every other scan, and the whole web UI, stays offline. `samples/vote-pedro/` is the CryptoHack "Vote for Pedro" challenge (`e = 3`), which solves to `crypto{y0ur_v0t3_i5_my_v0t3}`.

## Safety

- Supplied scripts and binaries are never executed. The "Run supplied scripts" option is disabled in 1.0.
- The originals are never modified. They are copied read-only and re-hashed after the run.
- Archive extraction blocks path traversal, absolute paths, links and device files, and enforces file-count, size, ratio and depth limits.
- Each module job runs in its own process with CPU and file-size limits (plus memory limits on Linux). It is killed at its time limit, and a failed job never stops the investigation.
- External tools such as `file` are called only through `ciphersleuth/tools.py`. That wrapper uses an allowlist, argument arrays, timeouts and an empty environment.
- The web server listens only on 127.0.0.1. It checks the Host and Origin headers, requires a per-session token and sends a strict Content Security Policy. Challenge content is always displayed as text, never as HTML.
- **Network:** modules make no network requests. CipherSleuth enforces network isolation only when the OS shows no network interface besides loopback. For untrusted challenges, run it in Docker with `--network none`:

```bash
docker build -t ciphersleuth .
docker run --rm --network none --read-only --tmpfs /tmp \
  -v "$PWD/samples/ecdsa-lcg:/challenge:ro" ciphersleuth scan /challenge
```

## Tests

```bash
.venv/bin/python -m pytest
```

The suite covers both sample bundles, known test cases for every transform, script-rule variants, false-positive checks on random and compressed data, and hostile inputs. Hostile inputs include traversal, links, zip bombs, deep nesting, truncated archives, odd filenames, and modules that hang or crash. It also covers the web API's access controls.

## Not in 1.0

The substitution-cipher solver, Diffie-Hellman checks, elliptic-curve key recovery, lattice attacks (including the one the ECDSA sample needs, and Coppersmith-style RSA attacks such as partial-key or stereotyped-message recovery), running scripts in a sandbox, steganography, and packet-capture or binary analysis. See [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).

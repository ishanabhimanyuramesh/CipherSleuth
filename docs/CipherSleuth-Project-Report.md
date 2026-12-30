# CipherSleuth — Project Report

**A basic RSA solver, with a supporting cryptanalysis and plaintext-recovery pipeline**

| | |
|---|---|
| Project | CipherSleuth |
| Version | 0.1.0 |
| Language / runtime | Python ≥ 3.9 |
| Report revision | r5 — 2026-12-30 |
| Status | Living document; updated as the project evolves |

---

## Document revision history

| Rev | Date | Changes |
|---|---|---|
| r1 | 2026-12-27 | Initial report, through the addition of the lattice toolkit and the static PKCS#1 v1.5 padding-oracle attack. |
| r2 | 2026-12-27 | Repositioned as a general cryptographic file-decryption tool; generalised terminology and results; plain (non-italic) styling. |
| r3 | 2026-12-27 | Added automatic dual-audience write-ups (a beginner walkthrough and a technical replication report) generated on every successful recovery. |
| r4 | 2026-12-29 | Added the interactive attack library (recognition plus five automated playbooks) and the Phase 4 strategy loop; repositioned from "RSA solver" to an honest CTF cryptographic weakness scanner and solver. |
| r5 | 2026-12-30 | Repositioned as **primarily a basic RSA solver** with a supporting cryptanalysis pipeline. Strengthened the RSA core: placeholder variable-name resolution (arbitrary challenge names mapped onto RSA roles), CRT private-key decryption (`p, q, dₚ, d_q` with no `e`/`n`), and wiring of opaque binary ciphertext files (e.g. `flag.enc`) in as the ciphertext so factor-based attacks decrypt end to end. The browser app now displays recovered plaintext even when it is not a `flag{…}` match. |

> This report is maintained alongside the codebase. When a capability is added or changed, the relevant section and this history are updated.

---

## 1. Abstract

CipherSleuth is **primarily a basic RSA solver**. Given the artifacts of an RSA challenge — a modulus, a public exponent, a ciphertext, and whatever partial private data is supplied (factors, CRT components, a leaked or small private exponent) — it recognises the common parameter and implementation mistakes and recovers the plaintext. Its RSA core covers small-exponent (e-th root), close primes (Fermat), shared and common moduli, Håstad broadcast, Wiener small-`d`, complex-prime (CM) factoring, full CRT private keys, and the correlation of keys with opaque ciphertext files such as `flag.enc`. Around this core it adds a **breadth-first triage pipeline** (file identification, encoding and classical-cipher detection, archive extraction, static source inspection), a **lattice toolkit**, and an **interactive attack library** for oracle-style challenges, so that the same workflow extends beyond RSA when a challenge calls for it. Every recovery is verified mathematically before it is reported, every module runs under explicit resource limits, and supplied scripts are **never executed**. The tool is deliberately *basic* in the sense that it exploits structural weaknesses rather than attempting general factoring: a hardened random modulus is reported as unsolved rather than attacked indefinitely. This report describes the problem the tool addresses, the mathematics and cryptographic algorithms it implements, its architecture and implementation, its security posture, and its measured results — including the end-to-end recovery of plaintext from independently sourced encrypted inputs. On every successful recovery it additionally emits two self-contained HTML write-ups — a plain-language walkthrough and a technical replication report — so a result is legible both to a newcomer and to a practitioner who wants to reproduce it.

---

## 2. Problem statement and objectives

### 2.1 Problem statement

Deployed cryptographic schemes and the encrypted files they produce sometimes contain exploitable weaknesses: weak or malformed parameters, poor padding handling, reused or structured primes, or non-cryptographic randomness. Recovering the plaintext in such cases requires two things: (a) recognising which cryptographic construction and which implementation mistake are present, and (b) executing the corresponding attack correctly. Both steps are error-prone and time-consuming when done by hand, and the attacks draw on number theory and lattice reduction that are easy to get subtly wrong.

The problem CipherSleuth addresses: **given an untrusted, unstructured set of files from a cryptographic deployment — ciphertext, keys, parameters, and optionally the source that produced them — automatically triage their content, identify known cryptographic weaknesses, execute bounded and verifiable attacks, and report any recovered plaintext together with its evidence — without ever running the untrusted code and without unbounded computation.**

### 2.2 Objectives

1. **Automated triage.** Identify file types, decode common encodings, detect classical ciphers, and safely expand archives, producing a tree of derived artifacts linked to their origins.
2. **Static analysis of untrusted code.** Inspect supplied scripts without executing them, to recognise constructions, hard-coded keys, weak randomness and parameter definitions.
3. **Sound cryptanalysis.** Implement the common RSA weaknesses and selected lattice attacks, each **bounded in time and iterations** and each producing a result that is **verified mathematically** before being reported.
4. **Safety by construction.** Confine all file access to a per-investigation workspace, preserve originals read-only, bound every resource, and expose the local interface only to the host machine behind a session token.
5. **Explainability.** For each finding, record an evidence chain from the recovered value back to the original file, and distinguish decoded, candidate and verified results honestly.
6. **Extensibility.** Make new analysis modules and attacks easy to add behind a uniform module contract.

### 2.3 Non-goals (version 1.0)

CipherSleuth runs the attacks that are implemented; it does not perform open-ended, novel cryptanalytic reasoning, and it does not attempt general sub-exponential factoring or brute force. A correctly generated key is reported as "no known weakness found", which is explicitly **not** a proof of security.

---

## 3. Mathematical foundations

The solvers rest on classical number theory and lattice geometry. This section states the facts the implementation relies on.

### 3.1 Modular arithmetic and ℤ/nℤ

- **GCD and Bézout.** The extended Euclidean algorithm gives `x, y` with `ax + by = gcd(a,b)`, hence modular inverses `a⁻¹ mod n` when `gcd(a,n) = 1`.
- **Euler's theorem / totient.** For `n = pq`, `φ(n) = (p−1)(q−1)`; the private exponent is `d ≡ e⁻¹ (mod φ(n))` and `m ≡ cᵈ (mod n)`. For `n = ∏ pᵢ^eᵢ`, `φ(n) = ∏ pᵢ^(eᵢ−1)(pᵢ−1)`.
- **Chinese Remainder Theorem.** Congruences with pairwise-coprime moduli have a unique joint solution modulo their product — used for decryption speed-ups and, centrally, for Håstad's broadcast attack.
- **Integer k-th roots.** An exact integer root (bounded Newton/bisection) decides perfect powers and recovers the base — used by the small-exponent and broadcast attacks and the perfect-power factoring test.

### 3.2 Primality and factorisation

- **Miller–Rabin** probabilistic primality gates factoring and prime generation.
- **Fermat factorisation:** `n = a²−b² = (a−b)(a+b)`, fast exactly when the primes are close.
- **Pollard's ρ (Brent):** a factor in expected `O(p^¼)` for the smallest prime `p`; **Pollard's p−1** for smooth `p−1`. Both time-budgeted.
- **Perfect-power detection** handles repeated-prime moduli `n = pᵏ`.

### 3.3 Continued fractions (Wiener)

If `d < n^¼/3`, then `e/n ≈ k/d` and `k/d` is one of the convergents of the continued-fraction expansion of `e/n`; testing each convergent recovers `d`.

### 3.4 Complex multiplication and the Hilbert class polynomial

Some schemes build a prime `p` with `4p − 1 = D·s²` for a known square-free `D`. The **CM method** then factors `n`: the Hilbert class polynomial `H_D(x)` for discriminant `−D` has roots equal to the `j`-invariants of elliptic curves with CM by that order. Working in `(ℤ/nℤ)[x]/(H_D(x))` and using curve arithmetic yields a factor via a GCD. The implementation builds `H_D` from `j = 1728·kleinj(τ)` over reduced binary quadratic forms, bounded to small class numbers.

### 3.5 Lattices, LLL and the Hidden Number Problem

- **Lattice:** integer combinations of basis vectors `b₁…b_d`. The shortest- (SVP) and closest-vector (CVP) problems are hard in general but tractable in low dimension or when a very short vector exists.
- **LLL** returns, in polynomial time, a basis whose first vector is within an exponential-in-`d` factor of the shortest; in the dimensions here it finds the shortest vector in practice.
- **CVP via Kannan embedding:** append the target `t` as an extra basis row with a weight in a new coordinate; the shortest vector of the enlarged lattice encodes `t − v` for the closest lattice point `v`.
- **Hidden Number Problem:** given many `(aᵢ, tᵢ)` with `aᵢ·x mod n` in a short known interval around `tᵢ`, build a Boneh–Venkatesan lattice and reduce it; once samples over-determine `x`, it appears as (part of) a short vector.

### 3.6 PKCS#1 v1.5 padding structure

A type-2 block for a `k`-byte modulus is `00 02 ‖ PS ‖ 00 ‖ M` with `PS` of at least eight non-zero bytes. As an integer a conforming block lies in `[2B, 3B)` with `B = 2^(8(k−2))`, because the leading `00 02` fixes the top two bytes. That interval membership is exactly what a padding oracle leaks — connecting the format to the HNP of §3.5.

---

## 4. Cryptographic algorithms implemented

### 4.1 Encodings and classical ciphers

Base16/32/64 (and variants), hexadecimal, and URL/escape forms are detected and decoded. Classical ciphers are attacked by English-language scoring: Caesar/ROT, Vigenère (with key recovery), Atbash, Affine, and single/multi-byte XOR. Supplied scripts implementing a classical cipher are recognised by both function name and arithmetic shape (e.g. `% 26` indexed by a repeating key ⇒ Vigenère).

### 4.2 RSA weakness checks

A cross-file stage groups RSA parameters (`n, e, c` and sometimes `p, q, d`) from any file — including PEM public keys — into parameter sets and runs bounded checks:

| Attack | Fires when | Mathematics |
|---|---|---|
| Small exponent, no padding | `cᵉ` never wrapped the modulus | exact integer `e`-th root |
| Close primes (Fermat) | the two primes are near each other | Fermat factorisation |
| Shared prime | two moduli share a factor | `gcd(n₁, n₂)` |
| Common modulus | one message, one `n`, coprime `e₁, e₂` | Bézout combination |
| Broadcast (Håstad) | same `m` to `e` recipients, exponent `e` | CRT + integer `e`-th root |
| Small private exponent (Wiener) | `d` small relative to `n` | continued fractions |
| Complex prime (CM) | a prime of form `(D·s²+1)/4` | Hilbert class polynomial |
| General factoring | `n` has small / smooth / repeated factors | trial division, Pollard ρ and p−1, perfect power |

The general-factoring layer runs only when no specific weakness applies, under a single time budget (`GENERAL_FACTOR_BUDGET = 20 s`), so a genuinely strong modulus is left untouched rather than stalling the scan.

### 4.3 RSA signature forgery (PKCS#1 v1.5, e = 3)

Against a naïve verifier that strips NUL bytes before checking the padded hash, a valid-looking signature can be **forged without the private key**: construct a perfect cube whose top bytes match the expected padded structure and take its integer cube root, lifting a cube root modulo `2ᵏ` by Hensel lifting. The vulnerable pattern is detected statically; with explicit authorisation the forged signature can be submitted to an interactive endpoint (opt-in; §7).

### 4.4 Self-contained lattice reduction

Because the tool cannot assume Sage or `fpylll`, it ships its own LLL (`ciphersleuth/lattice.py`): the classic algorithm with a floating Gram–Schmidt computed at high precision via `mpmath`, and `O(d)` incremental `μ`/`‖b*‖²` updates on each swap (Cohen, Alg. 2.6.3). Lattice vectors stay exact Python integers; only the orthogonalisation coefficients are floating point, at a precision tied to the entry size so every rounding decision is exact. On top sits a general Hidden Number Problem solver using a Boneh–Venkatesan lattice with a Kannan embedding.

### 4.5 Static PKCS#1 v1.5 padding-oracle recovery (Bleichenbacher)

The principal lattice attack. Given a public key, a PKCS#1 v1.5 ciphertext `c`, and a set `R` of multipliers for which every `rᵉ·c mod n` pad-conforms, each `r` yields `r·m mod n ∈ [2B, 3B)`. The plaintext `m` is therefore a hidden number pinned down by `R`; one LLL reduction recovers it, and stripping the padding yields the message.

---

## 5. System architecture

CipherSleuth is a breadth-first pipeline over a growing set of **artifacts** (files and the files derived from them). Per-artifact modules run first; cross-file **stages** then correlate findings and run the heavyweight solvers; a final extraction stage reads any recovered plaintext.

```
            ┌─────────── ingest (copy read-only, hash) ───────────┐
            │                                                      │
  original files ──► [per-artifact modules] ──► derived artifacts ─┘ (re-queued)
                         identify, inventory, strings, encoding,
                         classical, xor, script-inspect, archive, decrypt
                                        │
                                        ▼
            [cross-file stages]  correlate → rsa_solver → forge_solver
                                 → pkcs1_solver → extract
                                        │
                                        ▼
                         report (JSON / Markdown / HTML) + local web UI
                                        │
                                        ▼
            on a recovery: two write-ups  →  walkthrough.html (beginner)
                           (writeups.py)      technical.html  (practitioner)
```

### 5.1 Components

- **Store (`store.py`).** A SQLite database of investigations, artifacts, jobs, findings, facts, links and recovered-plaintext candidates — the single source of truth.
- **Workspace (`workspace.py`).** The per-investigation directory. Originals are copied in read-only and re-hashed; all derived files are written here. Path confinement is enforced here.
- **Per-artifact modules (`modules/`).** `identify`, `inventory`, `strings`, `encoding`, `classical`, `xor`, `script_inspect`, `archive`, `decrypt`. Each implements a uniform `accepts()` / `run()` contract returning a structured `Result`, and declares its resource `Limits`.
- **Cross-file stages.** `correlate`, `rsa_solver`, `forge_solver`, `pkcs1_solver`, and a final extraction stage. These run inline after the per-artifact queue drains.
- **Solver libraries.** `numtheory.py`, `cm.py`, `lattice.py`, `pkcs1.py`, `forge.py`.
- **Orchestrator (`orchestrator.py`).** Plans jobs, manages the bounded derived queue, runs assisted rounds, enforces the global time budget.
- **Worker (`worker.py`).** Runs each module job in an isolated subprocess under resource limits.
- **Reporting (`report.py`) and web UI (`web/`).** A FastAPI application bound to loopback serving results and evidence chains.
- **Write-ups (`writeups.py`).** On a successful recovery, turns the report into two self-contained, audience-specific HTML documents (see §5.4).

### 5.2 The artifact tree and evidence chains

Every analysis produces artifacts linked to their parents with a recorded transformation and evidence, forming a tree rooted at the original files. Any recovered value is therefore traceable back through each decode/decrypt step. Results are labelled honestly — `decoded`, `candidate plaintext`, `decrypted` — and a recovered string matching a configured target pattern is reported as a candidate that becomes verified only when its SHA-256 matches a hash the user supplies.

### 5.3 Data flow of the PKCS#1 v1.5 oracle attack

1. `pkcs1_solver` scans text artifacts for (a) a PEM public key → `(n, e)`, (b) a hex ciphertext, (c) a list of integers all reduced non-trivially below `n` and numbering at least `required_multipliers(n)` → the set `R`.
2. If the three line up (a strong structural signature), it calls `pkcs1.solve(n, R)`, which builds the Boneh–Venkatesan / Kannan lattice and reduces it with the bundled LLL.
3. The recovered integer is unpadded (`00 02 ‖ PS ‖ 00 ‖ M`) to yield `M`, written out as a derived artifact.
4. The extraction stage scans that artifact and reads the recovered plaintext, recording the finding and its evidence.

The stage refuses multiplier sets whose dimension would exceed `MAX_LLL_DIM = 160`, and degrades gracefully (reporting, not crashing) if `mpmath` is unavailable.

### 5.4 Dual-audience write-ups

A recovered result is only useful if its reader can understand it. Whenever an investigation recovers plaintext, `writeups.py` renders the same evidence into **two** self-contained HTML documents from the single report structure:

- **Walkthrough (`walkthrough.html`)** — a plain-language account for a reader with little background in cryptography. It tells the discovery as a story (what was handed in → the clue that was spotted → the technique → the recovered text), explains the technique by analogy, shows the recovered value, and closes with a short glossary containing only the terms that actually came up.
- **Technical report (`technical.html`)** — a practitioner's document: an executive summary, an attack-chain diagram, and, per recovery step, what was detected, why it works, the parameters taken from the finding, the evidence, and a numbered **replication procedure**. It ends with the provenance chain, an exact reproduction command, the full findings and artifact tables, and the relevant academic references.

Both are generated by keying each finding's `rule` into a knowledge base of explanations and references; a rule with no entry falls back to the finding's own description, so a write-up is still produced for attacks added later. Both documents embed their visuals as inline SVG and carry the same restrictive Content-Security-Policy as the main report — no scripts, no network requests — so they open safely in any browser and are suitable to attach or print. They are written automatically into the workspace's `reports/` folder on every solve; the command line also drops them beside the user (`--out-dir`, default the current directory), and the web UI offers each as a one-click export.

---

## 6. Implementation details

- **Language / dependencies.** Python ≥ 3.9. Core: `fastapi`, `uvicorn`. Crypto extra: `pycryptodome`, `mpmath`. Dev: `pytest`, `httpx`.
- **Isolation of untrusted code.** Supplied scripts are **never executed** (`run_scripts` is hard-wired `False`). They are analysed statically with Python's `ast`: constructions, hard-coded keys, weak PRNG seeding, LCG state updates and integer/list parameters are recognised by walking the parse tree.
- **Worker resource limits.** Each job runs in a separate process. On Linux it sets `RLIMIT_CPU` (20 s), `RLIMIT_AS` (512 MB), `RLIMIT_FSIZE` (1 MB), `RLIMIT_NPROC` (64). On every platform a 20 s wall-clock timeout kills a hung job. The heavyweight solvers run inline under the global budget because they legitimately need longer.
- **Bounds.** Input ≤ 5000 files / 200 MB. Archives ≤ 200 members, ≤ 50 MB expanded, depth ≤ 3, ratio ≤ 200 (zip-bomb guard). Derived: depth ≤ 6, ≤ 1000 artifacts, ≤ 100 MB. Source parse ≤ 1 MB. Whole run ≤ 600 s.
- **Lattice implementation.** `lll_reduce(basis, delta=0.99)` on integer vectors; precision defaults to `2·maxbits + 256` bits. Validated against synthetic HNP instances from 64-bit up to the full 1024-bit / dimension-80 size. `solve_hidden_number(n, multipliers, lo, hi)` builds the embedding, reduces, and returns the unique consistent `x` (or `None`).
- **Deterministic samples.** All sample bundles come from seeded PRNGs, so tests are reproducible.
- **Interfaces.** A command-line interface (`cli.py`) takes a path plus options: a configurable target-match pattern, an optional known-answer SHA-256 for verification, an output directory and an opt-out switch for the write-ups, and, for the opt-in interactive solver, a network-enable switch and a named endpoint. A FastAPI web UI presents investigations, findings and evidence chains, and exports any of the report formats — including the two write-ups — in one click.
- **Dual-audience write-ups (`writeups.py`).** A dependency-free renderer (standard-library `html` only) that produces the beginner walkthrough and technical report described in §5.4. Diagrams are emitted as parametric inline SVG (pipeline, provenance chain, and a PKCS#1 interval schematic); the per-attack explanations and references live in a `rule`-keyed knowledge base with a generic fallback.

---

## 7. Security considerations

CipherSleuth processes untrusted, often deliberately hostile input, so safety is a first-class requirement. Containment is layered — defence in depth.

- **No execution of supplied code** — the single most important property. Scripts are read and parsed, never run.
- **Path confinement.** Reads/writes go through the workspace, which rejects escaping paths, symlinks to outside targets, and hostile archive member names.
- **Integrity of originals.** Copied in at mode `0444` and re-hashed; the report asserts `originals_unchanged`.
- **Archive safety.** Extraction bounded by member count, expanded size, nesting depth and compression ratio — defeating zip bombs and traversal entries.
- **Resource containment.** Per-job and global limits stop a pathological input from exhausting the machine.
- **Bounded, verified cryptanalysis.** Every recovery is checked (`p·q = n`, re-encryption reproduces `c`, or every multiplier is consistent) before being reported — no false recoveries.
- **Local-only interface.** The web server binds to `127.0.0.1`, uses a per-session token (`secrets.token_urlsafe(24)`, `compare_digest`), validates `Host`/`Origin` against loopback, sets a restrictive Content-Security-Policy.
- **Network egress is opt-in.** Only the interactive submission path reaches the outside world, and only when explicitly authorised with a named endpoint.
- **Honest reporting.** "No known weakness found" is stated as **not** a security proof; candidates are distinguished from verified results.

---

## 8. Testing and results

### 8.1 Test strategy

The project uses `pytest` across three tiers:

- **Unit** (`tests/unit/`): number theory, classical transforms, script-inspection rules, CM factoring, signature forgery, the lattice/HNP/PKCS#1 primitives, and the write-up renderer (self-containment, replication content, and the generic fallback for unknown attacks).
- **Integration** (`tests/integration/`): the full pipeline end-to-end over sample bundles and the web API, including the automatic generation of both write-ups on a solve.
- **Safety** (`tests/safety/`): path escapes, hostile filenames, zip-bomb/ratio limits, and the originals-unchanged guarantee.

**Current status: 112 tests passing.**

### 8.2 Validated capabilities

Each attack is validated against a deterministic, reproducibly generated instance; recovery is asserted end-to-end through the pipeline, and a correctly generated key is asserted **not** to be recovered.

| Capability | Validation instance | Outcome |
|---|---|---|
| RSA weakness suite — small-`e`, Fermat, shared / common modulus, Håstad broadcast, Wiener | one deterministic bundle per weakness, plus a soundly generated key | plaintext recovered for each weakness; the sound key correctly not recovered |
| Complex-prime (CM) factoring | prime of the form `(D·s² + 1)/4` | modulus factored; plaintext recovered |
| General bounded factoring | multi-prime / smooth modulus with no single-key weakness | modulus factored; plaintext recovered |
| Signature forgery (`e = 3`) | NUL-stripping verifier | a valid signature forged without the private key |
| PKCS#1 v1.5 padding oracle (LLL + HNP) | 256-bit and 1024-bit instances | plaintext recovered end-to-end by lattice reduction |

The 1024-bit padding-oracle instance is recovered end-to-end by the pipeline from only its three inputs (public key, ciphertext output, and source), in ≈ 240 s, reported as a `pkcs1_bleichenbacher` finding — demonstrating the Hidden Number Problem lattice attack on a full-size modulus.

### 8.3 Performance notes

The bundled LLL is pure Python; the 1024-bit / dimension-80 reduction takes roughly four minutes, while the 256-bit instance takes about a second. Reduction time grows steeply with dimension and entry size — motivating the `MAX_LLL_DIM` guard and the future work in §9.

---

## 9. Interactive attack library and the strategy loop

Static analysis cannot recover a flag that lives on a running service and is released only through a protocol. CipherSleuth therefore pairs its static recogniser with a library of *interactive* attack playbooks and a dispatcher that selects among them. This keeps the tool honest: rather than claim to break cryptography it cannot, it recognises a weakness, states the attack, and — where the attack is a known, general technique — carries it out against the live service.

### 9.1 Recognising interactive weaknesses

The source-inspection module (`modules/script_inspect.py`) performs a light taint analysis over the Python AST — tracking values that derive from network or attacker input — and flags interactive challenges without executing the code. It names the exploitable weakness: chosen-modulus RSA signature forgery (a `pow(signature, e, n)` verification whose modulus is attacker-controlled), CBC padding oracles, `H(secret ‖ message)` MACs vulnerable to length extension, linear-congruential PRNGs, hash/permutation leak oracles, and XOR secret-sharing. Each finding states the attack and, where a playbook exists, the exact command to run it. Precision is guarded by negative cases (an offline CBC decrypt is not a padding oracle; a checksum comparison is not an authentication oracle).

### 9.2 The playbook library

| Playbook | Weakness | Technique |
|---|---|---|
| Chosen-modulus forgery | Verifier accepts an attacker-supplied modulus | Build a smooth composite *n = p·q* with the signature a primitive root mod both factors and gcd(*p*−1, *q*−1) = 2; forge the exponent by a Pohlig–Hellman discrete log, clearing the single parity obstruction by varying the message |
| Multi-share forgery ("Let's Decrypt") | As above, with the flag XOR-split across message patterns | Forge a matching message per pattern within one session, collect every share, and XOR them to recombine the flag |
| CBC padding oracle | Padding validity is observable to the attacker | Byte-at-a-time recovery of each block's intermediate state from the one leaked bit, with the standard pad-of-one false-positive guard |
| Hash length extension | MAC = SHA-256(secret ‖ message) | Resume a from-scratch SHA-256 from the published digest and continue over the glue padding, sweeping the unknown secret length |
| LCG prediction | A linear-congruential PRNG leaks successive outputs | Solve for (*a*, *c*, *m*) from a handful of outputs and predict the next value |

Each playbook is transport-agnostic: an in-process handler for deterministic tests, and newline-delimited JSON over TCP for live services. A small protocol dataclass adapts field and option names to a specific challenge. Every playbook ships a self-contained reference server, so each attack can be demonstrated and tested end to end with no external dependency; all five demos complete in well under a second.

### 9.3 The strategy loop

`ciphersleuth solve <file> --target host:port --allow-network` recognises the weakness in the challenge source, selects the matching playbook, and runs it; `--demo` runs it against the bundled reference server instead. When several weaknesses are present the dispatcher tries them most-specific first; when none has an automated playbook (for example a hash/permutation oracle whose solution is challenge-specific), the tool reports the static diagnosis rather than failing silently.

### 9.4 Authorization and safety

A tool that connects to and exploits network services is dual-use, so the capability is constrained by design. Interactive attacks connect only to a target the operator names explicitly; the tool never scans or discovers hosts, and `--target` requires an explicit `--allow-network` acknowledgement that the operator is authorized to test it. This keeps the capability appropriate for CTF practice services and the operator's own labs.

---

## 10. Limitations and future improvements

### 10.1 Limitations

- **Implemented attacks only.** CipherSleuth executes the attacks it has been given; it does not recognise genuinely novel constructions or synthesise new attacks. An input it cannot solve signals that a new, generalisable module is needed.
- **Interactive playbooks assume their default protocol.** A live challenge whose field or option names differ from the defaults needs its protocol dataclass adapted; the attack logic is unchanged.
- **Pure-Python lattice reduction is slow.** Large instances (≥ 1024-bit, dimension ≥ 80) take minutes; there is no BKZ and no native backend.
- **Platform-dependent containment.** The `setrlimit` caps are Linux-only; elsewhere isolation relies on the wall-clock timeout and process boundary.
- **No general factoring; not a factoring engine.** Factoring is limited to bounded, structure-exploiting methods; strong moduli are intentionally left unsolved. Random hardened semiprimes — for example the RSA Factoring Challenge numbers (RSA-100 … RSA-617) — are explicitly out of scope: they contain no structural weakness and carry no ciphertext, so the only "solution" is a general Number Field Sieve, which CipherSleuth does not implement. This is the practical boundary of being a *basic* RSA solver.
- **Coverage gaps.** No Diffie–Hellman checks, no elliptic-curve/ECDSA attacks, no substitution-cipher solver, no Coppersmith small-roots attacks yet.

### 10.2 Future improvements

- **Faster lattice reduction:** an optional `fpylll`/`flatter` backend when available, or a tuned integer-LLL / BKZ, bringing 1024-bit instances to seconds.
- **More lattice attacks reusing the toolkit:** ECDSA/DSA nonce recovery (another direct HNP application) and Coppersmith-style RSA attacks (stereotyped message, partial key). The LLL/HNP infrastructure now exists; only the per-attack framing is outstanding.
- **Diffie–Hellman and elliptic-curve coverage:** small-subgroup and weak-parameter checks; reused/exposed-nonce ECDSA recovery.
- **Substitution-cipher solver** and a richer classical battery.
- **Hardened cross-platform sandboxing** (seccomp/landlock on Linux; container isolation elsewhere).

---

## 11. References to academic papers

1. A. K. Lenstra, H. W. Lenstra, L. Lovász. "Factoring polynomials with rational coefficients." Mathematische Annalen 261(4):515–534, 1982. (LLL lattice reduction.)
2. D. Bleichenbacher. "Chosen ciphertext attacks against protocols based on the RSA encryption standard PKCS #1." CRYPTO '98, LNCS 1462, 1–12, 1998. (The padding-oracle attack.)
3. D. Boneh, R. Venkatesan. "Hardness of computing the most significant bits of secret keys in Diffie–Hellman and related schemes." CRYPTO '96, LNCS 1109, 129–142, 1996. (The Hidden Number Problem and its lattice solution.)
4. R. Kannan. "Minkowski's convex body theorem and integer programming." Mathematics of Operations Research 12(3):415–440, 1987. (CVP via embedding.)
5. P. Q. Nguyen, I. E. Shparlinski. "The insecurity of the Digital Signature Algorithm with partially known nonces." Journal of Cryptology 15(3):151–176, 2002. (HNP applied to signature nonces.)
6. M. J. Wiener. "Cryptanalysis of short RSA secret exponents." IEEE Transactions on Information Theory 36(3):553–558, 1990.
7. J. Håstad. "Solving simultaneous modular equations of low degree." SIAM Journal on Computing 17(2):336–341, 1988. (Broadcast attack.)
8. D. Coppersmith. "Small solutions to polynomial equations, and low exponent RSA vulnerabilities." Journal of Cryptology 10(4):233–260, 1997.
9. J. M. Pollard. "A Monte Carlo method for factorization." BIT 15(3):331–334, 1975. (ρ.) — and R. P. Brent, "An improved Monte Carlo factorization algorithm", BIT 20(2):176–184, 1980.
10. J. M. Pollard. "Theorems on factorization and primality testing." Proc. Cambridge Phil. Soc. 76(3):521–528, 1974. (p−1 method.)
11. M. O. Rabin. "Probabilistic algorithm for testing primality." Journal of Number Theory 12(1):128–138, 1980. (With G. L. Miller, 1976.)
12. H. Cohen. "A Course in Computational Algebraic Number Theory." GTM 138, Springer, 1993. (LLL Algorithm 2.6.3; Hilbert class polynomials; reduced forms.)
13. A. O. L. Atkin, F. Morain. "Elliptic curves and primality proving." Mathematics of Computation 61(203):29–68, 1993. (CM background.)
14. RSA Laboratories. "PKCS #1: RSA Cryptography Specifications" — v1.5 (RFC 2313, 1998) and v2.2 (RFC 8017, 2016).
15. IACR ePrint 2023/032, https://eprint.iacr.org/2023/032 — relevant to the padding-oracle / Hidden Number Problem analysis used here; listed for provenance (full citation to be completed once reviewed).

---

End of report r3. This document is revised as CipherSleuth develops; see the revision history at the top.

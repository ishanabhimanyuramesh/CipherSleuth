# CipherSleuth 1.0: Implementation Plan

Sources: `Sample Document.pdf` (the proposal), `CipherSleuth UI mockups.pdf` (two screens), and the `chall.py` / `output.txt` sample challenge.

## 1. What we are building

A local web app. The user points it at a challenge folder or archive. It copies the files, analyses the copy without executing anything, and shows findings that trace back to exact files and lines, plus any flag candidates.

**1.0 is done when:**

1. The `ecdsa-lcg` sample produces the three findings in the mockup and honestly reports no flag (section 6).
2. The proposal's demo bundle (clue + Vigenère ciphertext + script + nested archive holding the key) produces a flag candidate with a full evidence chain.
3. A sample for each RSA check in section 4 is solved, and a correctly configured RSA sample is reported as "no known weakness found".
4. The hostile-input tests pass (section 8).
5. Every finding can be traced to a source hash, module version and operation.

## 2. Corrections to the source material

| Issue | Resolution |
|---|---|
| The roadmap defines module contracts and the job runner in week 7, after most modules are written | Move both to weeks 1–2. Otherwise every module gets rewritten in week 7 |
| The mockup's "Browse…" implies a native folder picker, but browsers do not reveal absolute paths to a page | Build a small server-side folder browser restricted to a configured root, and add archive upload |
| The mockup says `ct = 58 bytes`; the real value is **59** | Test against 59 |
| The mockup shows 2.1 KB + 3.4 KB = 5.5 KB; the real files are 2,045 and 2,956 bytes (5,001 total). Its hashes also differ | Treat mockup numbers as placeholders and test against the real files |
| The mockup offers "Run supplied scripts"; the proposal puts automatic execution out of scope | Show the option disabled ("not available in 1.0"). It needs a container sandbox, which is a separate project |
| The mockup states "Outbound network is disabled" | Display this only when the worker is really network-isolated (section 7) |
| The proposal's `Finding` record has no severity, title, rule or line numbers, but the mockup shows them all | Add them to the schema |
| The proposal lists 11 modules; the mockup says 7 | Both hold: 7 always run, the others run only when relevant, and the rest are pipeline stages (section 4) |
| The mockup covers 2 screens; the proposal lists 7 views | Build the 2 screens first. File detail, timeline and correlations become sections of the results page |
| RSA and Diffie-Hellman are common in CTFs, but the proposal names neither | Add bounded RSA checks to 1.0, and basic Diffie-Hellman checks if time allows |
| The proposal lists substitution ciphers for 1.0 | Move the substitution solver to 1.1 to make room for RSA. Caesar/ROT and Vigenère stay |

## 3. Architecture

```
Browser UI ──> FastAPI (127.0.0.1) ──> Orchestrator ──> Worker process per job
                     │                     │                  │
                     └────── SQLite <──────┴── findings ──────┘
                                           │
                              Workspace: original copy (read-only) + derived files
```

**Stack:** Python 3.12, FastAPI, SQLite (stdlib `sqlite3`), PyCryptodome, pytest. The frontend is plain HTML/CSS/JS with no build step.

**Native Python first.** Hashing, strings, entropy, zip/tar/gzip and signatures need no external tools. `file`, `7z`, `exiftool` and `binwalk` are optional: if one is missing, the report says so and the run continues.

```
ciphersleuth/
  cli.py                 # `ciphersleuth scan <path>` and `ciphersleuth serve`
  models.py              # Artifact, Job, Finding, Candidate, Link
  store.py               # SQLite schema and queries
  ingest.py              # validation, working copy, manifest
  workspace.py           # path confinement, quotas, cleanup
  orchestrator.py        # planning, dispatch, derived-artifact queue
  worker.py              # subprocess entry point and resource limits
  tools.py               # the only place external commands are run
  scoring.py             # language and structure scoring
  numtheory.py           # inverse, GCD, CRT, integer roots, bounded discrete log
  correlate.py  flags.py  report.py
  modules/
    base.py  inventory.py  identify.py  strings.py  encoding.py
    classical.py  xor.py  script_inspect.py  archive.py  decrypt.py
    rsa.py  dh.py        # dh.py only if time allows
  web/
    api.py  static/{index.html,results.html,app.css,app.js}
samples/ecdsa-lcg/       # chall.py, output.txt (doubled extensions removed)
samples/demo-vigenere/
samples/rsa/             # one small bundle per check, plus a sound key
tests/{unit,integration,safety}/
```

The CLI comes first. It makes the engine testable before any UI exists and gives a fallback for the demo.

## 4. Core design

### Module contract

```python
class Module(Protocol):
    name: str
    version: str
    risk: Literal["safe", "elevated"]
    required_tools: tuple[str, ...]
    limits: Limits                      # cpu_s, wall_s, memory_mb, output_mb

    def accepts(self, a: Artifact, ctx: Context) -> Decision: ...  # yes/no + reason
    def run(self, a: Artifact, ctx: Context) -> Result: ...

@dataclass
class Result:
    findings: list[Finding]
    derived: list[DerivedArtifact]      # bytes + transformation description
    errors: list[str]
```

`accepts` returns a reason so the log can explain why a technique was or was not tried.

### Records

| Record | Fields |
|---|---|
| Challenge | id, name, source path, scope, flag pattern, validator, status, created |
| Artifact | id, challenge, relative path, size, sha256, detected type, extension mismatch, **parent id, transformation** |
| Job | id, artifact, module, version, status, decision reason, start/end, resource usage, error |
| Finding | id, job, artifact, **severity, title, rule**, description, evidence[{path, line, excerpt}], label, confidence |
| Link | from, to, relation, evidence, confidence |
| Candidate | value, source finding, pattern, state |

- **Labels** follow the proposal: `decoded`, `candidate_plaintext`, `decrypted`. `verified` is a candidate state only.
- **Confidence** is a fixed value per rule or a heuristic score, not a measured probability. The UI and report must say so.

### Orchestration loop

1. Ingest creates root artifacts and queues them.
2. For each artifact, run every module whose `accepts` says yes.
3. Store derived output as a child artifact and queue it, unless its hash was already seen or a limit is reached (derivation depth, total artifacts, total bytes, total time).
4. When the queue empties, run correlation. If it pairs a key with a ciphertext, or groups RSA or Diffie-Hellman values into a new parameter set, queue that and return to step 2.
5. Run flag search, then build the report.

This loop is what lets base64 → zip → Vigenère chains resolve without special cases.

### Modules

| Module | Runs | 1.0 behaviour |
|---|---|---|
| inventory | always | paths, sizes, timestamps, permissions, SHA-256 |
| identify | always | magic bytes, text/binary, entropy, extension mismatch |
| strings | always | printable strings; `name = literal` parsing with size-capped `ast.literal_eval` |
| encoding | always | base64/32/85, hex, URL, binary, escapes; keep only structurally valid output |
| classical | always | Caesar/ROT, Vigenère (index of coincidence + known-key mode) |
| xor | always | single-byte; repeating key up to 32 bytes; minimum length for each |
| script-inspect | always | Python AST rules; regex fallback for other languages |
| archive | if archives exist and enabled | zip, tar, gz; 7z if the tool is present |
| decrypt | if a key and parameters are linked | AES ECB/CBC/CTR/GCM through PyCryptodome |
| rsa | if RSA parameters are found | bounded weakness checks (below) |
| dh *(if time allows)* | if Diffie-Hellman parameters are found | bounded weakness checks (below) |

"Always" means considered for every artifact. A module with nothing suitable completes with a "not applicable" reason, which matches the mockup's "7 of 7 modules complete".

### RSA and Diffie-Hellman checks

**Input.** Correlation groups related values (`n`, `e`, `c`, or `p`, `g` and the public values) into a *parameter set*, stored as a derived artifact with a link to every source file and line. Values come from `name = value` lines in decimal or hex, and from PEM public keys. Grouping uses names, file proximity and usage in the source code, and the reason is recorded. Numbers over 8,192 bits are skipped with a logged reason.

**RSA (1.0)**

| Check | Applies when |
|---|---|
| Small exponent, no padding | `m^e < n`, so an exact integer root of `c` exists |
| Primes too close together | Fermat factorisation succeeds within a fixed step limit |
| Shared prime | Two moduli have a GCD greater than 1 |
| Broadcast | The same message is sent under small `e` to at least `e` coprime moduli |
| Reused modulus | The same message and `n` are used with two coprime exponents |
| Small private exponent | Wiener's continued-fraction method succeeds |

**Diffie-Hellman (1.0 if time allows)**

| Check | Applies when |
|---|---|
| Exposed private value | A private value appears in the supplied files |
| Small prime | The discrete log fits the size and time limits |
| Weak group | The order of `g` has only small factors (Pohlig-Hellman) |

A recovered shared secret is tried as an AES key only through a derivation seen in the source code, such as SHA-256 of the secret.

**Rules for both**

- Every check has fixed step, memory and time limits. Factoring is limited to bounded methods (trial division, perfect-power test, Pollard rho/Brent and p−1) under a single time budget; there is no unbounded or sub-exponential factoring and no open-ended search.
- Check every recovery mathematically: re-encrypt the message, confirm `p * q == n`, or recompute the public value. Report nothing that fails.
- Label recovered plaintext `decrypted`. A flag inside it is still only a candidate.
- If every check fails, report "no known weakness found" and list the checks. Never describe the key as secure.

`numtheory.py` is a shared library, not a user-facing module. Use Python integers throughout; floating-point roots give wrong answers at these sizes.

### Verified versus candidate

A regex match is only ever a **candidate**. In 1.0, **verified** requires the user to supply the SHA-256 of the expected flag. Validator scripts are excluded because they would mean running supplied code.

## 5. API and UI

| Endpoint | Purpose |
|---|---|
| `GET /api/browse?path=` | folder browser, confined to the configured root |
| `POST /api/preview` | file count, types and sizes, for screen 1 |
| `POST /api/uploads` | archive upload with size limit |
| `POST /api/challenges` | start an investigation with its scope |
| `GET /api/challenges/{id}` | status, artifacts, jobs, findings, links, candidates |
| `POST /api/challenges/{id}/rerun` | new run, possibly with different scope |
| `GET /api/challenges/{id}/report?format=json\|md\|html` | export |
| `DELETE /api/challenges/{id}` | delete workspace and records |

- **Screen 1:** as in the mockup, plus optional flag pattern and flag hash fields.
- **Screen 2:** as in the mockup, plus progress while running (poll once per second) and collapsible timeline and correlation sections. Correlations are a linked list in 1.0; a drawn graph is a stretch goal.
- **PDF:** use the browser's print-to-PDF on the HTML report, avoiding a PDF dependency.
- **Rendering:** challenge content is hostile. Insert it with `textContent`, never `innerHTML`; escape it in HTML reports; set a strict Content Security Policy.

## 6. The supplied sample as the first acceptance test

`chall.py` signs 17 messages with ECDSA over secp256k1, taking nonces from a linear congruential generator with an unknown 311-bit prime modulus. It then encrypts the flag with AES-CTR under a key derived from the signing key.

**Expected result:**

| Severity | Rule | Evidence |
|---|---|---|
| HIGH | `weak_rng_nonce` | `chall.py` lines 25, 27, 57 |
| MEDIUM | `key_from_secret` | `chall.py` lines 69, 70 |
| INFO | `python_repr` | `output.txt` lines 1–3: 17 pairs, 59-byte `ct`, 8-byte `nonce` |

Plus a correlation (17 signatures ↔ 17 entries in `msgs`), zero candidates and **no other findings**. That last condition matters: it proves the classical and XOR modules do not report noise on real ciphertext, and that the RSA module does not mistake ECDSA values for RSA parameters.

**How the two main rules work:**

- `weak_rng_nonce`: find a function that updates state as `x = (a*x + b) % p`; follow its result through assignment, `zip` and loop variables into a call; confirm the receiving parameter is inverted with `pow(k, -1, q)`. If only the generator is found, report lower severity.
- `key_from_secret`: trace the `AES.new` key argument back through the hash to `d`, and check `d` is also used as a signing key.

**Scope:** 1.0 identifies this weakness but does not recover the flag, matching the mockup's "Not exploited by this tool". See decision 1.

## 7. Safety

| Risk | Control |
|---|---|
| Changing originals | Copy first, hash before and after, work only on the copy |
| Path traversal and links | Resolve every path and require it to stay inside the workspace; do not follow symlinks; reject link and device entries in archives |
| Archive bombs | 200 files, 50 MB, depth 3 (from the mockup) plus an expansion-ratio limit; count actual bytes while extracting and ignore declared sizes |
| Command injection | `tools.py` only: allowlist, absolute paths, argument arrays, `--` before filenames where supported, timeout, output cap |
| Runaway jobs | One subprocess per job; wall-clock kill of the process group; `setrlimit` for CPU, memory and file size |
| Parser crashes | Catch per job and record the error; the investigation continues. Cap source size before `ast.parse` |
| Other websites calling the local API | Bind to 127.0.0.1, check `Host` and `Origin`, require a per-session token |
| Leaked secrets | Keep secrets out of logs; offer redaction on report export |

**Platform:** Linux is the supported target. The Docker image runs with `--network none` for the worker, a read-only root and a non-root user. On macOS, memory limits are not dependable and there is no equivalent network isolation here, so treat it as development only and have the UI say isolation is reduced.

## 8. Testing

- **Unit:** known plaintext/ciphertext vectors per transform; positive and negative cases per script rule.
- **RSA and Diffie-Hellman:** generated keys with a fixed seed, one solvable and one just-out-of-range case per check, and a sound key that must yield no recovery and stay within its time limit.
- **Integration:** golden JSON for every sample bundle, ignoring ids and timings.
- **Safety:** `../` entries, absolute paths, symlinks, zip bomb, 10-deep nesting, truncated archives, filenames with leading `-`, newlines or `<script>`, and a module that hangs.
- **False positives:** random bytes, ordinary English, ordinary source code and compressed data should yield no candidate plaintext.
- **Evaluation:** 15–20 small bundles with expected outcomes, including some that should *not* be solved. Report solved, missed and false-positive counts. Tune thresholds on a separate set.

## 9. Schedule

Keeps the proposal's 10 weeks, reordered so there is a working end-to-end slice early.

| Weeks | Build | Exit check |
|---|---|---|
| 1–2 | Skeleton, models, SQLite, **module contract, worker, orchestrator**, ingest, inventory, CLI | `ciphersleuth scan samples/ecdsa-lcg` prints a manifest; originals unchanged; a hanging module is killed |
| 3 | identify, strings, `python_repr`, **script-inspect with the two sample rules**, JSON report | The sample's golden test passes from the CLI |
| 4 | API and both mockup screens | Sample works end to end in the browser |
| 5 | scoring, encoding, Caesar/ROT, Vigenère | Known vectors and false-positive tests pass |
| 6 | XOR, `numtheory.py`, RSA checks on values from a single file | XOR vectors pass; every RSA sample is solved; the sound key is not; the ECDSA sample still yields exactly 3 findings |
| 7 | archive, plus all archive safety tests | Hostile archives contained; nested files appear with parents |
| 8 | correlation (including RSA values split across files), decrypt, flag search and hash validation | Demo bundle yields a candidate with its full chain; a split-file RSA sample is solved |
| 9 | Diffie-Hellman checks *(only if week 8 finished on time)*, Markdown/HTML reports, timeline, correlation list, re-run, delete, Docker image | Report reproduces the evidence chain; a clean Linux machine can run it |
| 10 | Evaluation corpus, fixes, documentation, demo rehearsal | All five done criteria met |

**If time runs short, cut in this order:** drawn graph, Diffie-Hellman checks, 7z/ExifTool/Binwalk wrappers, non-Python script inspection, repeating-key XOR, Wiener's method. Do not cut safety tests, provenance or the demo bundle.

## 10. Main risks

| Risk | Response |
|---|---|
| Cipher scoring floods the results with false positives | `accepts` gates, minimum lengths, top 3 per artifact, week 5–6 false-positive tests |
| Script rules fit only this sample | Write at least 3 variants of each rule's target pattern (renamed variables, class-based generator, inlined code) |
| Scope creep into solving modern crypto | Solving is limited to the checks listed in section 4; any other solver needs an explicit decision |
| Unrelated numbers are grouped as RSA or Diffie-Hellman values | Record the grouping reason; report only recoveries that pass the mathematical check |
| Combinatorial growth of derived artifacts | Hash deduplication and global limits from week 1 |

## 11. Decisions needed

1. **Should CipherSleuth solve the sample, or only diagnose it?** Recommended: diagnose only in 1.0, as both documents state. The RSA checks do not change this: the sample needs a different kind of attack. A nonce-recovery solver would be a 1.1 module, probably using lattice methods; its feasibility for this sample (unknown modulus, larger than the curve order) has not been tested.
2. **Is "Run supplied scripts" really excluded from 1.0?** Recommended: yes. Including it means building and testing a container sandbox.
3. **Is the final demo on Linux or macOS?** Recommended: Linux through Docker, since the isolation claims only hold there.

## 12. Built beyond the first plan

- RSA weakness checks (`ciphersleuth/rsa_solver.py`, `ciphersleuth/numtheory.py`): small exponent, close primes (Fermat), shared prime, common modulus, Håstad broadcast, and Wiener. Parameters are grouped across files and from PEM keys; every recovery is verified; a sound key is reported as "no known weakness found". Samples in `samples/rsa/`.
- Complex-prime (CM) factoring (`ciphersleuth/cm.py`): detects primes of the form `(D·s² + 1)/4`, builds the Hilbert class polynomial, and factors `n` by complex multiplication (small class numbers, time-budgeted). Solves CryptoHack "Complex Primes".
- General bounded factoring (`ciphersleuth/numtheory.py::factorize`, `rsa_solver._check_general_factor`): trial division, perfect-power test, Pollard rho/Brent and p−1 under one time budget, for moduli with small, smooth, repeated or multi-prime factors when no single-key weakness fires. Sample `samples/rsa/general-factor/`.
- e = 3 signature forgery against a NUL-stripping verifier (`ciphersleuth/forge.py`), with opt-in interactive submission.
- Self-contained lattice reduction (`ciphersleuth/lattice.py`): a pure-Python LLL (floating Gram–Schmidt via `mpmath`, incremental swap updates) plus a Hidden Number Problem solver (Boneh–Venkatesan lattice, Kannan embedding) — no Sage or fpylll dependency.
- Static PKCS#1 v1.5 padding-oracle recovery (`ciphersleuth/pkcs1.py`, `pkcs1_solver.py`): given an RSA key, a ciphertext and a set of padding-conforming multipliers, recovers the plaintext as a hidden number by one lattice reduction and strips the padding. Solves a real 1024-bit HTB challenge; sample `samples/pkcs1-oracle/`.

## Deferred to 1.1

- Substitution cipher solver
- Diffie-Hellman checks
- Elliptic-curve key recovery (reused/exposed nonce, weak curves)
- Further lattice attacks: ECDSA nonce recovery and Coppersmith-style RSA attacks (partial-key, stereotyped message). The LLL/HNP toolkit they need now exists (`ciphersleuth/lattice.py`); only the per-attack framing is outstanding.

## 13. First steps

1. Install Python 3.12 and Docker (this machine has Python 3.9.6 and no Docker).
2. Copy the sample to `samples/ecdsa-lcg/` as `chall.py` and `output.txt`.
3. Write the golden test from section 6; it will fail at first.
4. Build `models.py`, `modules/base.py`, `store.py` and `worker.py`, then `ingest` and `inventory`.

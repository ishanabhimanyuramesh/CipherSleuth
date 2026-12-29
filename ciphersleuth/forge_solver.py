"""Cross-file stage: forge a small-e signature and, if opted in, solve online.

Static by default. It detects a naive-padding signature verifier, forges the
input that defeats it, and records it as a lead. Only when the caller sets both
``allow_network`` and ``solve_target`` does it connect to the challenge server,
submit the forged input and capture the flag -- which then flows through the
normal flag search with a full evidence chain.
"""
from __future__ import annotations

from typing import Dict, List, Optional

from . import config, forge, rsa_solver
from .models import Evidence, Finding
from .store import Store
from .workspace import Workspace

MODULE = "forge"
VERSION = "0.1"


def run(store: Store, cid: int, ws: Workspace, scope: Dict) -> int:
    sources = [a for a in store.artifacts(cid)
               if "source" in (a.get("detected_type") or "").lower()]
    if not sources:
        return 0
    # Public modulus and exponent from anywhere in the challenge.
    params = rsa_solver._collect(store, cid)
    ne = next(((p.n, p.e, p.source) for p in params if p.n and p.e), (None, None, None))
    n, e, ne_source = ne

    emitted = 0
    for art in sources:
        try:
            text = open(ws.abs_path(art["stored_path"]), "r", encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        target = forge.detect(text)
        if not target:
            continue
        if not (n and e):
            store.add_finding(cid, None, art["id"], MODULE, VERSION, Finding(
                rule="forgeable_signature_no_key",
                title="Forgeable small-e signature check, but no modulus found",
                severity="medium",
                description="This verifier strips NUL bytes before comparing, which a small public exponent makes "
                            "forgeable. The modulus and exponent were not found in the supplied files.",
                evidence=[Evidence(art["display_path"], target.evidence_line,
                                   f"expects {target.message!r} after NUL-splitting")],
                confidence=0.6))
            emitted += 1
            continue
        sig = forge.forge_small_e_signature(n, e, target.message)
        if sig is None:
            continue
        sig_hex = format(sig, "x")
        payload = forge.build_payload(target, sig_hex)
        ev = [Evidence(art["display_path"], target.evidence_line,
                       f"compares pow(sig, e, N) to {target.message!r} after NUL-splitting"),
              Evidence(ne_source, None, f"N = {n.bit_length()}-bit, e = {e}"),
              Evidence("forged", None, f"sig (hex) = {sig_hex}")]
        fid = store.add_finding(cid, None, art["id"], MODULE, VERSION, Finding(
            rule="forgeable_signature",
            title=f"RSA e={e} signature forgeable (naive NUL-strip verifier)",
            severity="high",
            description=f"The check accepts any value whose e-th power ends in NUL + {target.message!r}. "
                        f"With e={e} this is forgeable without the private key. Send the forged value below as the "
                        f"'{target.vote_field or 'vote'}' field (hex).",
            evidence=ev, label="decoded", confidence=0.95,
            data={"sig_hex": sig_hex, "payload": payload, "message": target.message.decode("latin-1")}))
        store.add_fact(cid, art["id"], MODULE, {"kind": "forged_input", "payload": payload, "sig_hex": sig_hex})
        emitted += 1

        emitted += _maybe_submit(store, cid, ws, scope, art, target, payload, fid)
    return emitted


def _maybe_submit(store, cid, ws, scope, art, target, payload, parent_finding) -> int:
    if not scope.get("allow_network") or not scope.get("solve_target"):
        return 0
    try:
        tgt = forge.parse_target(scope["solve_target"])
    except ValueError as err:
        store.event(cid, "error", f"forge target: {err}")
        return 0
    store.event(cid, "network", f"submitting forged input to {tgt.host}:{tgt.port} (user opted in)")
    try:
        raw, flag = forge.submit(tgt, payload)
    except OSError as err:
        store.add_finding(cid, None, art["id"], MODULE, VERSION, Finding(
            rule="forge_submit_failed", title="Could not reach the challenge server", severity="low",
            description=f"The forged input was built but submission to {tgt.host}:{tgt.port} failed: {err}. "
                        "Submit it manually with the value in the forgeable_signature finding.",
            evidence=[Evidence("network", None, str(err))], confidence=1.0))
        return 1
    if flag:
        store.add_finding(cid, None, art["id"], MODULE, VERSION, Finding(
            rule="interactive_solve", title="Challenge server returned a flag for the forged input",
            severity="high",
            description=f"Submitted the forged input to {tgt.host}:{tgt.port}; the server replied with a flag. "
                        "It is shown as a candidate with the response as its source.",
            evidence=[Evidence(f"{tgt.host}:{tgt.port}", None, raw[:200])], label="decrypted", confidence=0.95,
            data={"response": raw[:2000], "flag": flag}))
    else:
        store.add_finding(cid, None, art["id"], MODULE, VERSION, Finding(
            rule="interactive_no_flag", title="Challenge server replied, but without a flag", severity="low",
            description=f"Submitted the forged input to {tgt.host}:{tgt.port}; the response held no flag. "
                        "The forged value or the detected message may be wrong.",
            evidence=[Evidence(f"{tgt.host}:{tgt.port}", None, raw[:200])], confidence=0.9,
            data={"response": raw[:2000]}))
    # Persist the server response so the flag search finds it with a traceable chain.
    content = raw.encode("utf-8", "replace")
    import hashlib
    sha = hashlib.sha256(content).hexdigest()
    if not store.artifact_by_hash(cid, sha):
        prow = store.artifact(art["id"])
        aid = store.add_artifact(
            challenge_id=cid, rel_path="server_response.txt",
            display_path=f"{tgt.host}:{tgt.port} response", stored_path="pending",
            size=len(content), sha256=sha, parent_id=art["id"], parent_finding_id=parent_finding,
            transformation=f"forged input submitted to {tgt.host}:{tgt.port}", label="decrypted",
            depth=(prow["depth"] + 1) if prow else 0, archive_depth=0, origin="derived")
        store.update_artifact(aid, stored_path=ws.write_derived(aid, "server_response.txt", content))
    return 1

"""10. Flag discovery and validation.

A pattern match is a candidate. A candidate becomes verified only when its
SHA-256 equals a hash the user supplied.
"""
from __future__ import annotations

import hashlib
import re
from typing import Dict, List, Optional

from .scoring import DEFAULT_FLAG_PATTERN, compile_flag_pattern
from .store import Store
from .workspace import Workspace

SKIP_TYPES = ("Zip archive", "Gzip data", "Bzip2 data", "XZ data", "7-Zip archive", "RAR archive")
MAX_SCAN = 8 << 20


def _is_placeholder(value: str) -> bool:
    """Redacted template flags like crypto{????...} or FLAG{xxxx}, not real solves."""
    inside = value[value.find("{") + 1:value.rfind("}")]
    return len(set(inside)) <= 1 and inside[:1] in "?xX*._-"


def validate(value: str, flag_sha256: Optional[str]) -> str:
    if not flag_sha256:
        return "candidate"
    return "verified" if hashlib.sha256(value.encode()).hexdigest() == flag_sha256.strip().lower() else "rejected"


def run(store: Store, cid: int, ws: Workspace, scope: Dict) -> int:
    pattern = scope.get("flag_pattern") or None
    try:
        rx = compile_flag_pattern(pattern)
    except re.error as e:
        store.event(cid, "error", f"invalid flag pattern: {e}")
        rx = compile_flag_pattern(None)
        pattern = None
    found = 0
    for a in store.artifacts(cid):
        if a["detected_type"] in SKIP_TYPES:
            continue
        with open(ws.abs_path(a["stored_path"]), "rb") as f:
            text = f.read(MAX_SCAN).decode("latin-1")
        for m in rx.finditer(text):
            value = m.group(0)
            if _is_placeholder(value):
                continue
            line = text.count("\n", 0, m.start()) + 1
            state = validate(value, scope.get("flag_sha256"))
            if store.add_candidate(cid, value, a["id"], a["parent_finding_id"], pattern or DEFAULT_FLAG_PATTERN,
                                   state, line):
                found += 1
    return found


def chain(store: Store, artifact_id: int) -> List[Dict]:
    """Lineage from an artifact back to the original file it came from."""
    out = []
    seen = set()
    findings = {}
    cur = store.artifact(artifact_id)
    while cur and cur["id"] not in seen:
        seen.add(cur["id"])
        step = {"artifact": cur["display_path"], "sha256": cur["sha256"], "label": cur["label"],
                "transformation": cur["transformation"]}
        if cur["parent_finding_id"]:
            if not findings:
                findings = {f["id"]: f for f in store.findings(cur["challenge_id"])}
            f = findings.get(cur["parent_finding_id"])
            if f:
                step["finding"] = {"id": f["id"], "title": f["title"], "module": f["module"],
                                   "version": f["module_version"], "rule": f["rule"]}
        out.append(step)
        cur = store.artifact(cur["parent_id"]) if cur["parent_id"] else None
    return list(reversed(out))

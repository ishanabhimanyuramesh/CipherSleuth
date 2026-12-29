"""1. Challenge ingestion & inventory: confirm size and hash of the working copy."""
from __future__ import annotations

import hashlib

from ..models import Evidence, Finding, Result
from .base import Module


class Inventory(Module):
    name = "inventory"

    def accepts(self, a, ctx):
        return True, "every artifact is inventoried"

    def run(self, a, ctx):
        h = hashlib.sha256()
        size = 0
        with open(a.abs_path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
                size += len(chunk)
        res = Result(updates={"size": size, "sha256": h.hexdigest()})
        if h.hexdigest() != a.sha256:
            res.findings.append(Finding(
                rule="hash_mismatch", title="Working copy hash differs from the recorded hash",
                severity="high", description="The working copy changed after ingestion.",
                evidence=[Evidence(a.display_path, None, f"recorded {a.sha256[:16]}…, now {h.hexdigest()[:16]}…")],
                confidence=1.0))
        if size == 0:
            res.facts.append({"kind": "empty_file", "path": a.display_path})
        return res

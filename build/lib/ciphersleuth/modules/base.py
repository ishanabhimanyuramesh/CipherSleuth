"""Module contract (proposal section 04).

Each module declares its name, version, supported inputs (via accepts),
required tools, risk level, resource limits and returns structured results.
Modules never execute supplied code and never open network connections.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from ..models import ArtifactInfo, Limits, Result


@dataclass
class Context:
    """Read-only information a module may use. Must be picklable."""

    challenge_id: int
    workspace: str
    scope: Dict[str, Any]
    phase: str = "analyse"  # analyse | assisted
    candidate_keys: List[Dict[str, Any]] = field(default_factory=list)
    families: List[str] = field(default_factory=list)
    params: Dict[str, Any] = field(default_factory=dict)
    artifact_facts: List[Dict[str, Any]] = field(default_factory=list)


class Module:
    name = "base"
    version = "0.1"
    risk = "safe"
    required_tools: Tuple[str, ...] = ()
    limits = Limits()
    # Modules marked core run on every investigation (the mockup's list).
    core = True
    phases: Tuple[str, ...] = ("analyse",)

    def accepts(self, a: ArtifactInfo, ctx: Context) -> Tuple[bool, str]:
        return True, "applies to every artifact"

    def run(self, a: ArtifactInfo, ctx: Context) -> Result:
        raise NotImplementedError

    @staticmethod
    def read(a: ArtifactInfo, limit: Optional[int] = None) -> bytes:
        with open(a.abs_path, "rb") as f:
            return f.read() if limit is None else f.read(limit)

    @staticmethod
    def read_text(a: ArtifactInfo, limit: Optional[int] = None) -> str:
        return Module.read(a, limit).decode("utf-8", "replace")

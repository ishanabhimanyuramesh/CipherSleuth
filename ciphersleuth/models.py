"""Records shared by the engine, the store and the modules.

Everything here must stay picklable: module jobs run in a separate process.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

SEVERITIES = ("high", "medium", "low", "info")

# Output labels from the proposal (section 07). "verified" is a candidate
# state, never a finding label.
LABELS = ("observation", "decoded", "candidate_plaintext", "decrypted")

CANDIDATE_STATES = ("candidate", "verified", "rejected")


@dataclass
class Limits:
    wall_s: float = 20.0
    cpu_s: int = 20
    memory_mb: int = 512
    output_mb: int = 64


@dataclass
class Scope:
    static_analysis: bool = True
    extract_archives: bool = True
    # Present for the mockup; 1.0 never executes supplied code.
    run_scripts: bool = False
    flag_pattern: Optional[str] = None
    flag_sha256: Optional[str] = None
    # Opt-in interactive solving: submit a forged input to a challenge server.
    # Off by default; the engine opens no network connection unless both are set.
    allow_network: bool = False
    solve_target: Optional[str] = None


@dataclass
class Evidence:
    path: str
    line: Optional[int] = None
    excerpt: str = ""


@dataclass
class Finding:
    rule: str
    title: str
    severity: str = "info"
    description: str = ""
    evidence: List[Evidence] = field(default_factory=list)
    label: str = "observation"
    confidence: float = 0.5
    data: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DerivedArtifact:
    name: str
    content: bytes
    transformation: str
    label: str = "decoded"
    # Index into Result.findings of the finding that produced it, if any.
    finding_index: Optional[int] = None
    # True when the derived file is an archive member (counts toward depth).
    archive_member: bool = False


@dataclass
class Result:
    findings: List[Finding] = field(default_factory=list)
    derived: List[DerivedArtifact] = field(default_factory=list)
    facts: List[Dict[str, Any]] = field(default_factory=list)
    updates: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    not_applicable: Optional[str] = None


@dataclass
class ArtifactInfo:
    """What a module sees about the artifact it analyses."""

    id: int
    rel_path: str
    display_path: str
    abs_path: str
    size: int
    sha256: str
    detected_type: str = ""
    mime: str = ""
    is_text: bool = False
    entropy: float = 0.0
    parent_id: Optional[int] = None
    transformation: str = ""
    depth: int = 0
    archive_depth: int = 0
    origin: str = "original"  # original | derived

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

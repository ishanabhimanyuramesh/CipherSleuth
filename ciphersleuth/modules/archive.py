"""4. Archive investigation with bounded, in-memory extraction.

Members are read through the archive library and handed back as bytes; the
engine writes them under generated names, so archive paths never touch disk.
"""
from __future__ import annotations

import gzip
import os
import re
import stat
import tarfile
import zipfile
from typing import List, Optional, Tuple

try:  # Optional: absent in minimal CPython builds (e.g. Pyodide/WASM)
    import bz2
except ImportError:  # pragma: no cover
    bz2 = None
try:
    import lzma
except ImportError:  # pragma: no cover
    lzma = None

from ..config import ARCHIVE_MAX_BYTES, ARCHIVE_MAX_DEPTH, ARCHIVE_MAX_FILES, ARCHIVE_MAX_RATIO
from ..models import DerivedArtifact, Evidence, Finding, Limits, Result
from .base import Module

CHUNK = 1 << 16

_ARCHIVE_ERRORS = (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, ValueError, RuntimeError)
if lzma is not None:
    _ARCHIVE_ERRORS = _ARCHIVE_ERRORS + (lzma.LZMAError,)


class LimitHit(Exception):
    pass


def unsafe_reason(name: str) -> Optional[str]:
    if not name or "\x00" in name:
        return "empty or NUL name"
    if name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name):
        return "absolute path"
    if any(p == ".." for p in re.split(r"[\\/]+", name)):
        return "parent-directory reference"
    return None


class Budget:
    def __init__(self, archive_size: int):
        self.files = 0
        self.bytes = 0
        self.archive_size = max(archive_size, 1)

    def add_file(self):
        self.files += 1
        if self.files > ARCHIVE_MAX_FILES:
            raise LimitHit(f"more than {ARCHIVE_MAX_FILES} files")

    def read(self, f) -> bytes:
        parts = []
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                return b"".join(parts)
            self.bytes += len(chunk)
            if self.bytes > ARCHIVE_MAX_BYTES:
                raise LimitHit(f"more than {ARCHIVE_MAX_BYTES // (1 << 20)} MB extracted")
            if self.bytes > (1 << 20) and self.bytes / self.archive_size > ARCHIVE_MAX_RATIO:
                raise LimitHit(f"expansion ratio above {ARCHIVE_MAX_RATIO}:1")
            parts.append(chunk)


class Archive(Module):
    name = "archive"
    core = False
    phases = ("analyse", "assisted")
    limits = Limits(wall_s=60, cpu_s=60, memory_mb=1024)
    TYPES = ("Zip archive", "Tar archive", "Gzip data", "Bzip2 data", "XZ data", "7-Zip archive", "RAR archive")

    def accepts(self, a, ctx):
        if a.detected_type not in self.TYPES:
            return False, "not an archive"
        if not ctx.scope.get("extract_archives", True):
            return False, "archive extraction not in scope"
        if a.archive_depth >= ARCHIVE_MAX_DEPTH:
            return False, f"nesting depth limit ({ARCHIVE_MAX_DEPTH}) reached"
        if a.detected_type in ("7-Zip archive", "RAR archive"):
            return False, f"{a.detected_type}: listing needs 7z, not supported for extraction in 1.0"
        if a.detected_type == "Bzip2 data" and bz2 is None:
            return False, "Bzip2 support unavailable in this build"
        if a.detected_type == "XZ data" and lzma is None:
            return False, "XZ/LZMA support unavailable in this build"
        if ctx.phase == "assisted":
            encrypted = any(f.get("kind") == "encrypted_archive" for f in ctx.artifact_facts)
            if not (encrypted and ctx.candidate_keys):
                return False, "not an encrypted archive awaiting a password"
        return True, f"{a.detected_type}: bounded extraction"

    def run(self, a, ctx):
        res = Result()
        budget = Budget(a.size)
        members: List[Tuple[str, bytes]] = []
        skipped: List[Tuple[str, str]] = []
        limit_msg = None
        listing: List[str] = []
        try:
            if a.detected_type == "Zip archive":
                self._zip(a, ctx, budget, members, skipped, listing, res)
            elif a.detected_type == "Tar archive" or (a.detected_type in ("Gzip data", "Bzip2 data", "XZ data")
                                                      and tarfile.is_tarfile(a.abs_path)):
                self._tar(a, budget, members, skipped, listing)
            else:
                openers = {"Gzip data": gzip.open}
                if bz2 is not None:
                    openers["Bzip2 data"] = bz2.open
                if lzma is not None:
                    openers["XZ data"] = lzma.open
                opener = openers[a.detected_type]
                base = os.path.basename(a.rel_path)
                inner = re.sub(r"\.(gz|bz2|xz|tgz)$", "", base, flags=re.I) or base + ".out"
                with opener(a.abs_path, "rb") as f:
                    budget.add_file()
                    members.append((inner, budget.read(f)))
                listing.append(inner)
        except LimitHit as e:
            limit_msg = str(e)
        except _ARCHIVE_ERRORS as e:
            res.errors.append(f"archive damaged or unreadable: {e}")
            res.findings.append(Finding(rule="archive_damaged", title="Archive is damaged or truncated",
                                        severity="low", description=str(e)[:300],
                                        evidence=[Evidence(a.display_path)], confidence=0.9))

        for name, content in members:
            res.derived.append(DerivedArtifact(name=name, content=content, archive_member=True,
                                               transformation=f"extracted from {a.display_path}",
                                               label="decoded"))
        if listing and ctx.phase == "analyse":
            kind = a.detected_type
            if kind in ("Gzip data", "Bzip2 data", "XZ data") and tarfile.is_tarfile(a.abs_path):
                kind = f"Tar archive ({kind.split()[0].lower()})"
            res.findings.append(Finding(
                rule="archive_listing", title=f"{kind} with {len(listing)} entr{'y' if len(listing) == 1 else 'ies'}",
                severity="info", description=f"{len(members)} member(s) extracted into the workspace for analysis.",
                evidence=[Evidence(a.display_path, None, n) for n in listing[:10]], confidence=1.0))
        if skipped:
            res.findings.append(Finding(
                rule="archive_unsafe_entry", title=f"{len(skipped)} unsafe archive entr{'y' if len(skipped) == 1 else 'ies'} skipped",
                severity="medium",
                description="Entries that could write outside the workspace or link elsewhere were not extracted.",
                evidence=[Evidence(a.display_path, None, f"{n[:120]}: {why}") for n, why in skipped[:10]],
                confidence=1.0))
        if limit_msg:
            res.findings.append(Finding(
                rule="archive_limit", title="Extraction stopped at a safety limit", severity="medium",
                description=f"Stopped because of {limit_msg}. Members read before the limit are kept.",
                evidence=[Evidence(a.display_path)], confidence=1.0))
        return res

    def _zip(self, a, ctx, budget, members, skipped, listing, res):
        with zipfile.ZipFile(a.abs_path) as z:
            passwords = [None] + [str(k.get("value", "")).encode() for k in ctx.candidate_keys if k.get("value")]
            for info in z.infolist():
                name = info.filename
                listing.append(name)
                if info.is_dir():
                    continue
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    skipped.append((name, "symbolic link"))
                    continue
                why = unsafe_reason(name)
                if why:
                    skipped.append((name, why))
                    continue
                budget.add_file()
                if info.flag_bits & 0x1:
                    data, used = None, None
                    for pw in passwords[1:]:
                        try:
                            with z.open(info, pwd=pw) as f:
                                data = budget.read(f)
                            used = pw
                            break
                        except (RuntimeError, zipfile.BadZipFile, ValueError):
                            continue
                    if data is None:
                        res.facts.append({"kind": "encrypted_archive", "path": a.display_path, "member": name})
                        if ctx.phase == "analyse":
                            res.findings.append(Finding(
                                rule="archive_encrypted", title=f"Encrypted member {name}", severity="low",
                                description="The member is password-protected. Passwords found elsewhere in the "
                                            "challenge will be tried automatically.",
                                evidence=[Evidence(a.display_path, None, name)], confidence=1.0))
                        continue
                    res.findings.append(Finding(
                        rule="archive_password", title=f"Password {used.decode(errors='replace')!r} opens {name}",
                        severity="medium", description="A candidate key from the challenge unlocked this member.",
                        evidence=[Evidence(a.display_path, None, name)], label="decrypted", confidence=1.0))
                    members.append((name, data))
                    continue
                with z.open(info) as f:
                    members.append((name, budget.read(f)))

    def _tar(self, a, budget, members, skipped, listing):
        with tarfile.open(a.abs_path, "r:*") as t:
            for m in t:
                listing.append(m.name)
                if m.isdir():
                    continue
                if m.issym() or m.islnk():
                    skipped.append((m.name, "link"))
                    continue
                if not m.isfile():
                    skipped.append((m.name, "device, FIFO or special file"))
                    continue
                why = unsafe_reason(m.name)
                if why:
                    skipped.append((m.name, why))
                    continue
                budget.add_file()
                f = t.extractfile(m)
                if f is not None:
                    members.append((m.name, budget.read(f)))

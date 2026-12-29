"""Per-investigation working directory with path confinement."""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
from pathlib import Path
from typing import Dict, List, Tuple


class UnsafePath(ValueError):
    pass


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_name(name: str, limit: int = 80) -> str:
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._") or "file"
    return name[:limit]


def confine(base: Path, rel: str) -> Path:
    """Resolve rel under base, refusing anything that escapes it."""
    if not rel or "\x00" in rel:
        raise UnsafePath("empty or NUL path")
    if rel.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", rel):
        raise UnsafePath(f"absolute path: {rel!r}")
    parts = re.split(r"[\\/]+", rel)
    if any(p == ".." for p in parts):
        raise UnsafePath(f"parent reference: {rel!r}")
    base = base.resolve()
    target = (base / Path(*[p for p in parts if p not in ("", ".")])).resolve()
    if target != base and base not in target.parents:
        raise UnsafePath(f"escapes workspace: {rel!r}")
    return target


class Workspace:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.original = self.root / "original"
        self.derived = self.root / "derived"

    def create(self) -> None:
        self.original.mkdir(parents=True, exist_ok=False)
        self.derived.mkdir(parents=True, exist_ok=False)

    def copy_tree(self, src: Path, max_files: int, max_bytes: int) -> Tuple[List[Dict], List[str]]:
        """Copy regular files only, never following links.

        Returns (files, skipped) where files hold rel_path and source hash.
        """
        files: List[Dict] = []
        skipped: List[str] = []
        total = 0
        src = src.resolve()
        for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
            dirnames.sort()
            for d in list(dirnames):
                if os.path.islink(os.path.join(dirpath, d)) or d in (".git", "__pycache__"):
                    dirnames.remove(d)
                    skipped.append(os.path.relpath(os.path.join(dirpath, d), src) + " (link or ignored folder)")
            for fn in sorted(filenames):
                p = os.path.join(dirpath, fn)
                rel = os.path.relpath(p, src)
                st = os.lstat(p)
                if not stat.S_ISREG(st.st_mode):
                    skipped.append(rel + " (not a regular file)")
                    continue
                if len(files) >= max_files:
                    raise UnsafePath(f"more than {max_files} files")
                total += st.st_size
                if total > max_bytes:
                    raise UnsafePath(f"more than {max_bytes} bytes")
                dst = confine(self.original, rel)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(p, dst, follow_symlinks=False)
                os.chmod(dst, 0o444)
                files.append({
                    "rel_path": rel.replace(os.sep, "/"),
                    "source_sha256": sha256_file(Path(p)),
                    "size": st.st_size,
                    "mode": stat.filemode(st.st_mode),
                    "mtime": st.st_mtime,
                })
        return files, skipped

    def write_derived(self, artifact_id: int, name: str, content: bytes) -> str:
        rel = f"{artifact_id}_{safe_name(name)}"
        path = confine(self.derived, rel)
        with open(path, "xb") as f:
            f.write(content)
        os.chmod(path, 0o444)
        return "derived/" + rel

    def abs_path(self, stored_rel: str) -> Path:
        return confine(self.root, stored_rel)

    def remove(self) -> None:
        if self.root.exists():
            for dirpath, dirnames, filenames in os.walk(self.root):
                os.chmod(dirpath, 0o755)
                for fn in filenames:
                    try:
                        os.chmod(os.path.join(dirpath, fn), 0o644)
                    except OSError:
                        pass
            shutil.rmtree(self.root)

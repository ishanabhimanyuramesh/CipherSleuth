"""The only place CipherSleuth runs external programs.

Allowlisted executables at fixed locations, argument arrays (never a shell),
a timeout, a capped output size and an empty environment.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from typing import Dict, List, Optional

_SEARCH = ["/usr/bin", "/bin", "/usr/local/bin", "/opt/homebrew/bin"]

ALLOWED = {
    "file": ["--version"],
    "7z": [],
    "exiftool": ["-ver"],
    "binwalk": ["--help"],
}

_cache: Dict[str, Optional[str]] = {}


@dataclass
class ToolRun:
    tool: str
    argv: List[str]
    returncode: int
    stdout: str
    stderr: str
    truncated: bool
    version: str


def which(tool: str) -> Optional[str]:
    if tool not in ALLOWED:
        raise ValueError(f"tool not allowlisted: {tool}")
    if tool not in _cache:
        _cache[tool] = shutil.which(tool, path=os.pathsep.join(_SEARCH))
    return _cache[tool]


def version(tool: str) -> str:
    path = which(tool)
    if not path or not ALLOWED[tool]:
        return "unknown"
    try:
        out = subprocess.run([path] + ALLOWED[tool], capture_output=True, timeout=5,
                             env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, stdin=subprocess.DEVNULL)
        text = (out.stdout or out.stderr).decode("utf-8", "replace").strip().splitlines()
        return text[0][:80] if text else "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def run(tool: str, args: List[str], file_arg: str, timeout: float = 10, max_output: int = 1 << 20) -> ToolRun:
    """Run tool with args followed by `--` (where supported) and the file."""
    path = which(tool)
    if not path:
        raise FileNotFoundError(tool)
    argv = [path] + list(args)
    if tool in ("file",):
        argv.append("--")
    argv.append(file_arg)
    proc = subprocess.run(argv, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, cwd="/")
    out = proc.stdout[:max_output]
    return ToolRun(tool=tool, argv=argv, returncode=proc.returncode,
                   stdout=out.decode("utf-8", "replace"),
                   stderr=proc.stderr[:max_output].decode("utf-8", "replace"),
                   truncated=len(proc.stdout) > max_output, version=version(tool))

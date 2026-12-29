"""2. File identification: magic bytes, text detection, entropy, extension mismatch."""
from __future__ import annotations

import ast
import json
import os
import re
from typing import Optional, Tuple

from .. import tools
from ..models import Evidence, Finding, Result
from ..scoring import entropy, printable_ratio
from .base import Module

# (offset, magic, type, mime)
MAGIC = [
    (0, b"PK\x03\x04", "Zip archive", "application/zip"),
    (0, b"PK\x05\x06", "Zip archive (empty)", "application/zip"),
    (0, b"\x1f\x8b", "Gzip data", "application/gzip"),
    (0, b"BZh", "Bzip2 data", "application/x-bzip2"),
    (0, b"\xfd7zXZ\x00", "XZ data", "application/x-xz"),
    (0, b"7z\xbc\xaf\x27\x1c", "7-Zip archive", "application/x-7z-compressed"),
    (0, b"Rar!\x1a\x07", "RAR archive", "application/vnd.rar"),
    (257, b"ustar", "Tar archive", "application/x-tar"),
    (0, b"%PDF-", "PDF document", "application/pdf"),
    (0, b"\x89PNG\r\n\x1a\n", "PNG image", "image/png"),
    (0, b"\xff\xd8\xff", "JPEG image", "image/jpeg"),
    (0, b"GIF87a", "GIF image", "image/gif"),
    (0, b"GIF89a", "GIF image", "image/gif"),
    (0, b"BM", "BMP image", "image/bmp"),
    (0, b"RIFF", "RIFF container (WAV/AVI)", "audio/x-wav"),
    (0, b"ID3", "MP3 audio", "audio/mpeg"),
    (0, b"\x7fELF", "ELF executable", "application/x-executable"),
    (0, b"MZ", "Windows executable", "application/x-dosexec"),
    (0, b"\xca\xfe\xba\xbe", "Java class or Mach-O", "application/octet-stream"),
    (0, b"\xcf\xfa\xed\xfe", "Mach-O executable", "application/x-mach-binary"),
    (0, b"SQLite format 3\x00", "SQLite database", "application/vnd.sqlite3"),
    (0, b"\xd4\xc3\xb2\xa1", "PCAP capture", "application/vnd.tcpdump.pcap"),
    (0, b"\x0a\x0d\x0d\x0a", "PCAPNG capture", "application/vnd.tcpdump.pcap"),
    (0, b"Salted__", "OpenSSL encrypted data", "application/octet-stream"),
]

ARCHIVE_TYPES = {"Zip archive", "Gzip data", "Bzip2 data", "XZ data", "Tar archive", "7-Zip archive",
                 "RAR archive", "Zip archive (empty)"}

EXT_FAMILY = {
    ".zip": "Zip archive", ".gz": "Gzip data", ".tgz": "Gzip data", ".bz2": "Bzip2 data",
    ".xz": "XZ data", ".tar": "Tar archive", ".7z": "7-Zip archive", ".rar": "RAR archive",
    ".pdf": "PDF document", ".png": "PNG image", ".jpg": "JPEG image", ".jpeg": "JPEG image",
    ".gif": "GIF image", ".bmp": "BMP image", ".wav": "RIFF container (WAV/AVI)", ".mp3": "MP3 audio",
    ".txt": "text", ".py": "text", ".md": "text", ".json": "text", ".c": "text", ".js": "text",
    ".sh": "text", ".pem": "text", ".csv": "text", ".sage": "text", ".rs": "text", ".go": "text",
}

SOURCE_EXT = {".py": "Python source", ".sage": "Sage source", ".js": "JavaScript source",
              ".c": "C source", ".h": "C header", ".cpp": "C++ source", ".go": "Go source",
              ".rs": "Rust source", ".java": "Java source", ".rb": "Ruby source", ".php": "PHP source",
              ".sh": "Shell script", ".ts": "TypeScript source"}


def detect_binary(head: bytes) -> Optional[Tuple[str, str]]:
    for off, magic, typ, mime in MAGIC:
        if head[off:off + len(magic)] == magic:
            return typ, mime
    return None


def text_subtype(text: str, ext: str) -> Tuple[str, str]:
    stripped = text.lstrip()
    if stripped.startswith("-----BEGIN "):
        m = re.match(r"-----BEGIN ([A-Z0-9 ]+)-----", stripped)
        return f"PEM {m.group(1).title() if m else 'block'}", "application/x-pem-file"
    if ext in SOURCE_EXT and ext != ".py":
        return SOURCE_EXT[ext], "text/plain"
    if stripped.startswith("#!") and "python" in stripped.split("\n", 1)[0]:
        return "Python source", "text/x-python"
    if ext in (".py", ".sage") or re.search(r"^(import |from \S+ import |def |class )", text, re.M):
        try:
            if len(text) <= 1 << 20:
                ast.parse(text)
                return "Python source", "text/x-python"
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            if ext in (".py", ".sage"):
                return "Python source (does not parse)", "text/x-python"
    if stripped[:1] in "{[":
        try:
            json.loads(text)
            return "JSON data", "application/json"
        except ValueError:
            pass
    if ext in SOURCE_EXT:
        return SOURCE_EXT[ext], "text/plain"
    try:
        text.encode("ascii")
        return "ASCII text", "text/plain"
    except UnicodeEncodeError:
        return "UTF-8 text", "text/plain"


class Identify(Module):
    name = "identify"

    def accepts(self, a, ctx):
        return True, "every artifact is typed"

    def run(self, a, ctx):
        data = self.read(a, 4 << 20)
        res = Result()
        ext = os.path.splitext(a.rel_path.lower())[1]
        bin_type = detect_binary(data[:512])
        is_text = False
        if bin_type:
            typ, mime = bin_type
        elif not data:
            typ, mime = "Empty file", "application/x-empty"
        else:
            try:
                text = data.decode("utf-8")
                is_text = printable_ratio(data[:65536]) > 0.95
            except UnicodeDecodeError:
                text = ""
            if is_text:
                typ, mime = text_subtype(text, ext)
            else:
                typ, mime = "Binary data", "application/octet-stream"
        ent = round(entropy(data), 3)
        updates = {"detected_type": typ, "mime": mime, "is_text": is_text, "entropy": ent}

        # Optional second opinion from `file`, recorded with its version.
        if a.origin == "original" and tools.which("file"):
            try:
                run = tools.run("file", ["-b"], a.abs_path, timeout=5)
                res.facts.append({"kind": "tool_output", "tool": "file", "version": run.version,
                                  "argv": ["file", "-b", "--", a.display_path], "output": run.stdout.strip()[:300]})
            except Exception as e:  # tool problems never stop the investigation
                res.errors.append(f"file: {e}")

        expected = EXT_FAMILY.get(ext)
        mismatch = False
        if expected and a.origin == "original":
            if expected == "text":
                mismatch = not is_text and typ not in ("Empty file",)
            else:
                mismatch = typ != expected and not (expected == "Gzip data" and typ == "Tar archive")
        updates["ext_mismatch"] = mismatch
        if mismatch:
            res.findings.append(Finding(
                rule="extension_mismatch", title=f"Extension {ext} does not match content ({typ})",
                severity="low",
                description="The file extension suggests a different format from the bytes. "
                            "Challenges often disguise archives or images this way.",
                evidence=[Evidence(a.display_path, None, f"magic bytes: {data[:8].hex(' ')}")],
                confidence=0.9))
        if typ in ARCHIVE_TYPES:
            res.facts.append({"kind": "archive", "type": typ, "path": a.display_path})
        if not is_text and typ == "Binary data" and ent > 7.5 and len(data) >= 64:
            res.facts.append({"kind": "high_entropy", "entropy": ent, "path": a.display_path})
        res.updates = updates
        return res

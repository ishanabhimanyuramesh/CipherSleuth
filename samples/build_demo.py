"""Rebuild samples/demo-vigenere, the proposal's demonstration bundle (section 13).

The bundle holds a text clue (Base64), a classical ciphertext, a script that
reveals the cipher family, and a nested archive with the key. Output is
deterministic so the golden test stays stable.

    python samples/build_demo.py
"""
from __future__ import annotations

import base64
import io
import tarfile
import zipfile
from pathlib import Path

OUT = Path(__file__).resolve().parent / "demo-vigenere"
KEY = "SLEUTH"
MESSAGE = ("Meet me at the old lighthouse after dark. Bring the second map. "
           "The flag is flag{evidence_chain_complete}\n")
CLUE = "The key is two layers deep inside vault.zip. Use it on cipher.txt.\n"
FIXED_TIME = (2026, 1, 1, 0, 0, 0)

SCRIPT = '''"""Encrypts message.txt with the key stored in the vault."""


def vigenere_encrypt(plaintext, key):
    out, i = [], 0
    for c in plaintext:
        if c.isalpha():
            base = 65 if c.isupper() else 97
            shift = ord(key[i % len(key)].lower()) - 97
            out.append(chr((ord(c) - base + shift) % 26 + base))
            i += 1
        else:
            out.append(c)
    return "".join(out)


if __name__ == "__main__":
    key = open("key.txt").read().split(":")[1].strip()
    print(vigenere_encrypt(open("message.txt").read(), key))
'''


def vigenere_encrypt(plaintext: str, key: str) -> str:
    out, i = [], 0
    for c in plaintext:
        if c.isalpha():
            base = 65 if c.isupper() else 97
            out.append(chr((ord(c) - base + ord(key[i % len(key)].lower()) - 97) % 26 + base))
            i += 1
        else:
            out.append(c)
    return "".join(out)


def tar_gz(name: str, content: bytes) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as t:
        info = tarfile.TarInfo(name)
        info.size = len(content)
        info.mtime = 1767225600
        info.mode = 0o644
        t.addfile(info, io.BytesIO(content))
    import gzip
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=1767225600) as g:
        g.write(raw.getvalue())
    return out.getvalue()


def zip_bytes(entries) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in entries:
            z.writestr(zipfile.ZipInfo(name, FIXED_TIME), content)
    return out.getvalue()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "clue.txt").write_text(base64.b64encode(CLUE.encode()).decode() + "\n")
    (OUT / "cipher.txt").write_text(vigenere_encrypt(MESSAGE, KEY))
    (OUT / "encrypt.py").write_text(SCRIPT)
    inner = tar_gz("key.txt", f"key: {KEY}\n".encode())
    (OUT / "vault.zip").write_bytes(zip_bytes([
        ("README.txt", b"Nothing to see here.\n"),
        ("inner.tar.gz", inner),
    ]))
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()

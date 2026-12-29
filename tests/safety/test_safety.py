"""Hostile-input tests (plan section 8)."""
from __future__ import annotations

import io
import os
import tarfile
import zipfile
from pathlib import Path

import pytest

from ciphersleuth.config import ARCHIVE_MAX_FILES
from ciphersleuth.modules.archive import Archive
from ciphersleuth.workspace import UnsafePath, confine
from tests.conftest import ctx, investigate, make_artifact


def _zip(entries, symlink=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
        if symlink:
            info = zipfile.ZipInfo(symlink[0])
            info.external_attr = (0o120777 << 16)
            z.writestr(info, symlink[1])
    return buf.getvalue()


@pytest.mark.parametrize("rel", ["../x", "a/../../x", "/etc/passwd", "C:\\x", "a\\..\\..\\x", ""])
def test_confine_rejects_escapes(tmp_path, rel):
    with pytest.raises(UnsafePath):
        confine(tmp_path, rel)


def test_zip_traversal_and_symlink_skipped(tmp_path):
    data = _zip([("../evil.txt", b"x"), ("/abs.txt", b"y"), ("ok.txt", b"fine")], symlink=("link", "/etc/passwd"))
    a = make_artifact(tmp_path, "t.zip", data)
    res = Archive().run(a, ctx())
    assert [d.name for d in res.derived] == ["ok.txt"]
    unsafe = [f for f in res.findings if f.rule == "archive_unsafe_entry"]
    assert unsafe and len(unsafe[0].evidence) == 3
    assert not (tmp_path.parent / "evil.txt").exists()


def test_tar_links_and_devices_skipped(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, typ in [("sym", tarfile.SYMTYPE), ("hard", tarfile.LNKTYPE), ("dev", tarfile.CHRTYPE)]:
            i = tarfile.TarInfo(name)
            i.type = typ
            i.linkname = "/etc/passwd"
            t.addfile(i)
        i = tarfile.TarInfo("../up.txt")
        i.size = 1
        t.addfile(i, io.BytesIO(b"x"))
    a = make_artifact(tmp_path, "t.tar", buf.getvalue())
    res = Archive().run(a, ctx())
    assert res.derived == []
    assert len([f for f in res.findings if f.rule == "archive_unsafe_entry"][0].evidence) == 4


def test_zip_bomb_stops_at_limit(tmp_path):
    data = _zip([("big.bin", b"\0" * (60 << 20))])
    a = make_artifact(tmp_path, "bomb.zip", data)
    res = Archive().run(a, ctx())
    assert any(f.rule == "archive_limit" for f in res.findings)
    assert sum(len(d.content) for d in res.derived) <= 50 << 20


def test_file_count_limit(tmp_path):
    data = _zip([(f"f{i}.txt", b"x") for i in range(ARCHIVE_MAX_FILES + 20)])
    a = make_artifact(tmp_path, "many.zip", data)
    res = Archive().run(a, ctx())
    assert len(res.derived) == ARCHIVE_MAX_FILES
    assert any(f.rule == "archive_limit" for f in res.findings)


def test_truncated_archive(tmp_path):
    data = _zip([("a.txt", b"hello" * 100)])[:-30]
    a = make_artifact(tmp_path, "trunc.zip", data)
    res = Archive().run(a, ctx())
    assert res.errors or any(f.rule == "archive_damaged" for f in res.findings)


def test_nesting_depth_limited(store, tmp_path):
    data = b"flag{deep}"
    for i in range(10):
        data = _zip([(f"layer{i}.zip" if i else "flag.txt", data)])
    d = tmp_path / "nest"
    d.mkdir()
    (d / "outer.zip").write_bytes(data)
    rep = investigate(store, d)
    assert rep["candidates"] == []
    assert max(a["archive_depth"] for a in rep["artifacts"]) <= 3
    assert any("depth limit" in j["reason"] for j in rep["jobs"])


def test_hostile_filenames_and_originals_untouched(store, tmp_path):
    d = tmp_path / "weird"
    d.mkdir()
    names = ["-rf", "<script>alert(1)<.script>.txt", "new\nline.txt"]
    for n in names:
        (d / n).write_bytes(b"flag{<img src=x onerror=alert(1)>}")
    os.symlink("/etc/passwd", d / "passwd-link")
    rep = investigate(store, d)
    assert rep["challenge"]["summary"]["originals_unchanged"]
    roots = {a["rel_path"] for a in rep["artifacts"] if a["origin"] == "original"}
    assert roots == set(names)
    from ciphersleuth import report
    html = report.to_html(rep)
    assert "<script>" not in html and "<img" not in html


def test_hanging_module_is_killed(store, tmp_path):
    d = tmp_path / "h"
    d.mkdir()
    (d / "a.txt").write_text("hello")
    from ciphersleuth.modules import REGISTRY
    REGISTRY["selftest-hang"] = "ciphersleuth.modules._selftest:Hang"
    REGISTRY["selftest-crash"] = "ciphersleuth.modules._selftest:Crash"
    try:
        rep = investigate(store, d, isolation="process",
                          modules=["identify", "selftest-hang", "selftest-crash", "strings"])
    finally:
        REGISTRY.pop("selftest-hang")
        REGISTRY.pop("selftest-crash")
    status = {j["module"]: j["status"] for j in rep["jobs"]}
    assert status["selftest-hang"] == "timeout"
    assert status["selftest-crash"] == "error"
    assert status["strings"] in ("done", "not_applicable")
    assert rep["challenge"]["status"] == "complete"


def test_symlink_submission_rejected(store, tmp_path):
    from ciphersleuth.orchestrator import new_challenge
    target = tmp_path / "real"
    target.mkdir()
    os.symlink(target, tmp_path / "ln")
    with pytest.raises(UnsafePath):
        new_challenge(store, str(tmp_path / "ln"))


def test_encrypted_zip_opened_with_found_password(store, tmp_path):
    pytest.importorskip("zipfile")
    # Python cannot write ZipCrypto, so this fixture is built by hand.
    import struct
    import zlib

    def zipcrypto(data: bytes, pw: bytes) -> bytes:
        keys = [0x12345678, 0x23456789, 0x34567890]
        crc = lambda c, b: (zlib.crc32(bytes([b]), c ^ 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF
        def update(b):
            keys[0] = crc(keys[0], b)
            keys[1] = (keys[1] + (keys[0] & 0xFF)) & 0xFFFFFFFF
            keys[1] = (keys[1] * 134775813 + 1) & 0xFFFFFFFF
            keys[2] = crc(keys[2], keys[1] >> 24)
        for b in pw:
            update(b)
        out = bytearray()
        for b in data:
            t = (keys[2] | 2) & 0xFFFF
            k = ((t * (t ^ 1)) >> 8) & 0xFF
            out.append(b ^ k)
            update(b)
        return bytes(out)

    plain = b"flag{zip_password_reuse}"
    crc = zlib.crc32(plain) & 0xFFFFFFFF
    header = bytes(11) + bytes([crc >> 24])
    body = zipcrypto(header + plain, b"hunter22")
    name = b"secret.txt"
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 1, 0, 0, 0, crc, len(body), len(plain), len(name), 0) + name + body
    central = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 1, 0, 0, 0, crc, len(body), len(plain),
                          len(name), 0, 0, 0, 0, 0, 0) + name
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(central), len(local), 0)
    d = tmp_path / "enc"
    d.mkdir()
    (d / "locked.zip").write_bytes(local + central + end)
    (d / "notes.txt").write_text("password: hunter22\n")
    rep = investigate(store, d)
    assert [c["value"] for c in rep["candidates"]] == ["flag{zip_password_reuse}"]
    assert any(f["rule"] == "archive_password" for f in rep["findings"])

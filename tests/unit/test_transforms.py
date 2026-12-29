"""Known-vector tests for encodings, classical ciphers and XOR."""
from __future__ import annotations

import base64
import os
import random
import zlib

import pytest

from ciphersleuth.modules.classical import Classical, atbash, rot47, shift_text, vigenere_decrypt, vigenere_solve
from ciphersleuth.modules.encoding import Encoding
from ciphersleuth.modules.xor import Xor, xor
from ciphersleuth.scoring import english_score, find_flags
from tests.conftest import ctx, make_artifact

ENGLISH = ("It was the best of times, it was the worst of times, it was the age of wisdom, it was the age of "
           "foolishness, it was the epoch of belief, it was the epoch of incredulity, it was the season of light.")
FLAG = "flag{x0r_is_n0t_encrypti0n}"


def vig_encrypt(text, key):
    out, i = [], 0
    for c in text:
        if c.isalpha():
            base = 65 if c.isupper() else 97
            out.append(chr((ord(c) - base + ord(key[i % len(key)].lower()) - 97) % 26 + base))
            i += 1
        else:
            out.append(c)
    return "".join(out)


def test_english_score_separates_prose_from_noise():
    assert english_score(ENGLISH) > 0.7
    assert english_score(shift_text(ENGLISH, 7)) < 0.45
    rnd = "".join(random.Random(1).choice("abcdefghijklmnopqrstuvwxyz ") for _ in range(300))
    assert english_score(rnd) < 0.45


def test_default_flag_pattern():
    assert find_flags("x flag{abc} picoCTF{def_1} HTB{ghi} nope{xyz}") == ["flag{abc}", "picoCTF{def_1}", "HTB{ghi}"]
    assert find_flags('print(f"{ct = }")') == []


@pytest.mark.parametrize("encode,name", [
    (lambda b: base64.b64encode(b).decode(), "base64"),
    (lambda b: base64.b32encode(b).decode(), "base32"),
    (lambda b: b.hex(), "hex"),
    (lambda b: " ".join(format(x, "08b") for x in b), "binary"),
    (lambda b: "".join(f"%{x:02X}" for x in b), "URL"),
    (lambda b: " ".join(str(x) for x in b), "decimal"),
])
def test_encodings_decode(tmp_path, encode, name):
    plain = b"the secret flag{enc0ded} is here"
    a = make_artifact(tmp_path, "e.txt", encode(plain).encode())
    res = Encoding().run(a, ctx())
    assert any(d.content == plain for d in res.derived), name
    assert all(f.label == "decoded" for f in res.findings)


def test_encoding_ignores_decimal_numbers_and_identifiers(tmp_path):
    text = b"sigs = [(49045447930003829750162655581084595201459949397872275714162821319721992870137, 2109852973213)]\n" \
           b"def AbstractFactoryBean(): return SimpleNameResolver\n"
    a = make_artifact(tmp_path, "n.txt", text)
    assert Encoding().run(a, ctx()).findings == []


@pytest.mark.parametrize("shift", [3, 13, 21])
def test_caesar(tmp_path, shift):
    a = make_artifact(tmp_path, "c.txt", shift_text(ENGLISH, -shift).encode())
    res = Classical().run(a, ctx())
    assert res.derived and res.derived[0].content.decode() == ENGLISH
    assert res.findings[0].label == "candidate_plaintext"


def test_rot13_flag_inside_english(tmp_path):
    a = make_artifact(tmp_path, "r.txt", f"Your reward: {shift_text(FLAG, 13)} and more words".encode())
    res = Classical().run(a, ctx())
    assert any(FLAG in d.content.decode() for d in res.derived)


def test_rot47_and_atbash_roundtrip():
    assert rot47(rot47(ENGLISH)) == ENGLISH
    assert atbash(atbash(ENGLISH)) == ENGLISH


def test_vigenere_statistical():
    long_text = ENGLISH * 3
    ct = vig_encrypt(long_text, "LEMON")
    keys = [k for k, _, _ in vigenere_solve(ct)]
    assert "lemon" in keys


def test_vigenere_known_key(tmp_path):
    ct = vig_encrypt(f"short note {FLAG}", "SLEUTH")
    a = make_artifact(tmp_path, "v.txt", ct.encode())
    kf = {"value": "SLEUTH", "path": "key.txt", "line": 1}
    res = Classical().run(a, ctx(phase="assisted", candidate_keys=[kf]))
    assert res.findings and res.findings[0].label == "decrypted"
    assert FLAG in res.derived[0].content.decode()


def test_plain_english_is_not_reported(tmp_path):
    a = make_artifact(tmp_path, "p.txt", ENGLISH.encode())
    assert Classical().run(a, ctx()).findings == []


def test_xor_single_byte(tmp_path):
    a = make_artifact(tmp_path, "x.bin", xor(ENGLISH.encode(), b"\x5a"))
    res = Xor().run(a, ctx())
    assert res.derived and res.derived[0].content == ENGLISH.encode()


def test_xor_known_prefix(tmp_path):
    a = make_artifact(tmp_path, "x.bin", xor(FLAG.encode(), b"k3y"))
    res = Xor().run(a, ctx())
    assert res.derived and res.derived[0].content == FLAG.encode()


def test_xor_repeating_key(tmp_path):
    a = make_artifact(tmp_path, "x.bin", xor((ENGLISH * 2).encode(), b"ICE-cold"))
    res = Xor().run(a, ctx())
    assert res.derived and res.derived[0].content == (ENGLISH * 2).encode()


@pytest.mark.parametrize("data", [
    os.urandom(59), os.urandom(4096), zlib.compress(ENGLISH.encode() * 20)[2:],
])
def test_xor_no_false_positive_on_noise(tmp_path, data):
    a = make_artifact(tmp_path, "n.bin", data)
    ok, _ = Xor().accepts(a, ctx())
    if ok:
        assert Xor().run(a, ctx()).findings == []


def test_xor_known_key(tmp_path):
    a = make_artifact(tmp_path, "x.bin", xor(ENGLISH.encode(), b"opensesame"))
    res = Xor().run(a, ctx(phase="assisted", candidate_keys=[{"value": "opensesame", "path": "k", "line": 1}]))
    assert res.findings[0].label == "decrypted"

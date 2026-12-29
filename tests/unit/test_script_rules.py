"""Script-inspection rules: the sample plus renamed and restructured variants."""
from __future__ import annotations

import textwrap

from ciphersleuth.modules.script_inspect import ScriptInspect
from tests.conftest import SAMPLES, ctx, make_artifact


def rules(tmp_path, src: str, name="s.py"):
    a = make_artifact(tmp_path, name, textwrap.dedent(src).encode())
    res = ScriptInspect().run(a, ctx())
    return {f.rule: f for f in res.findings}, res


def test_sample_rules(tmp_path):
    found, res = rules(tmp_path, (SAMPLES / "ecdsa-lcg" / "chall.py").read_text())
    assert set(found) == {"weak_rng_nonce", "key_from_secret"}
    kinds = {f["kind"] for f in res.facts}
    assert {"printed", "opens_file", "key_derivation", "cipher_call", "assignment"} <= kinds


def test_lcg_renamed_and_next(tmp_path):
    found, _ = rules(tmp_path, """
        def gen(m, c, n, s):
            while True:
                s = (s * m + c) % n
                yield s

        def do_sign(priv, h, nonce):
            return pow(nonce, -1, 1000003) * (h + priv)

        g = gen(1, 2, 3, 4)
        for h in range(5):
            k = next(g)
            do_sign(7, h, k)
    """)
    assert "weak_rng_nonce" in found


def test_lcg_class_based(tmp_path):
    found, _ = rules(tmp_path, """
        class Rng:
            def __init__(self, seed):
                self.state = seed
            def next(self):
                self.state = (self.state * 1103515245 + 12345) % 2**31
                return self.state

        r = Rng(42)
        k = r.next()
        inv = pow(k, -1, 97)
    """)
    assert "weak_rng_nonce" in found


def test_lcg_without_nonce_use_is_medium(tmp_path):
    found, _ = rules(tmp_path, """
        def lcg(x):
            return (x * 5 + 3) % 16
        print(lcg(1))
    """)
    assert "weak_rng_lcg" in found and found["weak_rng_lcg"].severity == "medium"


def test_hardcoded_key_and_ecb(tmp_path):
    found, res = rules(tmp_path, """
        from Crypto.Cipher import AES
        key = b"0123456789abcdef"
        c = AES.new(key, AES.MODE_ECB)
    """)
    assert {"hardcoded_key", "ecb_mode"} <= set(found)
    assert any(f["kind"] == "candidate_key" and f["value"] == b"0123456789abcdef".hex() for f in res.facts)


def test_static_iv(tmp_path):
    found, _ = rules(tmp_path, """
        from Crypto.Cipher import AES
        import os
        key = os.urandom(16)
        c = AES.new(key, AES.MODE_CBC, iv=b"\\x00" * 16)
        d = AES.new(key, AES.MODE_CBC, iv=b"AAAAAAAAAAAAAAAA")
    """)
    assert "static_iv" in found and "hardcoded_key" not in found


def test_predictable_seed(tmp_path):
    found, _ = rules(tmp_path, """
        import random, time
        random.seed(int(time.time()))
        key = random.getrandbits(128)
    """)
    assert {"predictable_seed", "weak_prng"} <= set(found)


def test_clean_script_has_no_findings(tmp_path):
    found, _ = rules(tmp_path, """
        from Crypto.Cipher import AES
        from Crypto.Random import get_random_bytes
        key = get_random_bytes(32)
        cipher = AES.new(key, AES.MODE_GCM)
        ct, tag = cipher.encrypt_and_digest(b"hello")
    """)
    assert found == {}


def test_syntax_error_is_recorded_not_raised(tmp_path):
    found, res = rules(tmp_path, "def broken(:\n    pass\n", name="b.py")
    assert res.errors or found == {}


def test_non_python_regex_fallback(tmp_path):
    a = make_artifact(tmp_path, "x.js", b"const key = 'supersecret';\nconst n = Math.random();\n")
    res = ScriptInspect().run(a, ctx())
    assert {"hardcoded_key", "weak_prng"} <= {f.rule for f in res.findings}

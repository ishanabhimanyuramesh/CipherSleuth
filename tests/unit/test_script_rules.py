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


def test_chosen_modulus_forgery(tmp_path):
    found, _ = rules(tmp_path, """
        from utils import listener
        def handle(your_input):
            n = int(your_input['pubkey'], 16)
            e = int(your_input['e'], 16)
            if pow(SIGNATURE, e, n) == DIGEST:
                return FLAG
        listener.start_server(port=1337)
    """)
    assert "rsa_chosen_modulus_forgery" in found
    assert found["rsa_chosen_modulus_forgery"].data["interactive"] is True
    assert "interactive_challenge" in found


def test_hash_equality_oracle(tmp_path):
    found, _ = rules(tmp_path, """
        import hashlib
        def auth(password, salt, hashed):
            return hashlib.sha256(password + salt).hexdigest() == hashed
        for _ in range(10):
            hashed = input('[hash] ')
            auth(SECRET, b'salt', hashed)
    """)
    assert "hash_equality_oracle" in found
    assert "interactive_challenge" in found


def test_checksum_is_not_a_hash_oracle(tmp_path):
    # raw[-4:] is a derived slice, not a value handed in whole: not an auth oracle.
    found, _ = rules(tmp_path, """
        import hashlib
        def check(msg):
            raw = decode(msg)
            return raw[-4:] == hashlib.sha256(raw[:-4]).digest()[:4]
    """)
    assert "hash_equality_oracle" not in found


def test_padding_oracle_recognised(tmp_path):
    found, _ = rules(tmp_path, """
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import unpad
        def handle(request):
            data = bytes.fromhex(request['ciphertext'])
            try:
                pt = AES.new(KEY, AES.MODE_CBC, data[:16]).decrypt(data[16:])
                unpad(pt, 16)
                return {'valid': True}
            except ValueError:
                return {'valid': False}
        while True:
            handle(input())
    """)
    assert "padding_oracle" in found
    assert "interactive_challenge" in found


def test_padding_oracle_needs_interactive(tmp_path):
    # Offline CBC decrypt with unpad is not an oracle (validity is not observable).
    found, _ = rules(tmp_path, """
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import unpad
        pt = unpad(AES.new(KEY, AES.MODE_CBC, IV).decrypt(CT), 16)
        print(pt)
    """)
    assert "padding_oracle" not in found


def test_hash_length_extension_recognised(tmp_path):
    found, _ = rules(tmp_path, """
        import hashlib
        def verify(message, mac):
            return hashlib.sha256(SECRET + message).hexdigest() == mac
        while True:
            verify(bytes.fromhex(input()), input())
    """)
    assert "hash_length_extension" in found


def test_offline_rsa_script_is_not_interactive(tmp_path):
    found, _ = rules(tmp_path, """
        from Crypto.Util.number import getPrime
        n = getPrime(512) * getPrime(512)
        e = 65537
        c = pow(1234567, e, n)
        print(n, e, c)
    """)
    assert "interactive_challenge" not in found
    assert "rsa_chosen_modulus_forgery" not in found


def test_non_python_regex_fallback(tmp_path):
    a = make_artifact(tmp_path, "x.js", b"const key = 'supersecret';\nconst n = Math.random();\n")
    res = ScriptInspect().run(a, ctx())
    assert {"hardcoded_key", "weak_prng"} <= {f.rule for f in res.findings}

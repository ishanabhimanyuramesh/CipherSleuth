"""End-to-end solves for the LCG, length-extension and multi-share playbooks,
plus the Phase 4 recognise-and-dispatch loop."""
from __future__ import annotations

import random
import textwrap

from ciphersleuth.interactive import demo_server
from ciphersleuth.interactive.dispatch import PLAYBOOKS, recognize, run_playbook
from ciphersleuth.interactive.length_ext import length_extension_flag
from ciphersleuth.interactive.lets_decrypt import solve_lets_decrypt
from ciphersleuth.interactive.prng import predict_lcg_flag
from ciphersleuth.interactive.transport import LocalTransport

BITS = 512


def _local(server):
    return lambda: LocalTransport(server.new_session().handle)


def test_lcg_playbook():
    server = demo_server.LcgServer(flag="flag{lcg}", seed=42)
    res = predict_lcg_flag(LocalTransport(server.new_session().handle))
    assert res is not None and res.flag == "flag{lcg}"


def test_length_extension_playbook():
    server = demo_server.LengthExtServer(flag="flag{hle}", seed=5)
    res = length_extension_flag(LocalTransport(server.handle))
    assert res is not None and res.flag == "flag{hle}"
    assert res.forged_message.endswith(b"&admin=true")


def test_lets_decrypt_multi_share():
    server = demo_server.LetsDecryptServer(flag="flag{shares}", bit_length=BITS, seed=3)
    res = solve_lets_decrypt(_local(server), bit_length=BITS, rng=random.Random(1))
    assert res is not None and res.flag == b"flag{shares}" and res.shares == 3


def test_dispatch_recognises_and_runs(tmp_path):
    # A padding-oracle challenge file is recognised and solved against its demo.
    src = tmp_path / "chall.py"
    src.write_text(textwrap.dedent("""
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import unpad
        def handle(req):
            d = bytes.fromhex(req['ciphertext'])
            try:
                unpad(AES.new(KEY, AES.MODE_CBC, d[:16]).decrypt(d[16:]), 16); return {'valid': True}
            except ValueError:
                return {'valid': False}
        while True:
            handle(input())
    """))
    assert recognize(str(src)) == ["padding-oracle"]
    server = demo_server.PaddingOracleServer(flag="flag{dispatched}", seed=1)
    flag = run_playbook("padding-oracle", lambda: LocalTransport(server.handle))
    assert flag == "flag{dispatched}"


def test_every_playbook_has_a_demo():
    for name, spec in PLAYBOOKS.items():
        assert callable(spec.demo) and callable(spec.run) and spec.summary

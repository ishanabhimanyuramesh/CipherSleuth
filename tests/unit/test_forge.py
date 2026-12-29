"""Offline tests for the e=3 signature forgery and its static detection.

No network: the forged value is checked against a local replica of the
server's verification, and submission is tested with a fake socket.
"""
from __future__ import annotations

import json

import pytest

from ciphersleuth import forge

# A real-looking public modulus (the CryptoHack "Vote for Pedro" N).
N = 22266616657574989868109324252160663470925207690694094953312891282341426880506924648525181014287214350136557941201445475540830225059514652125310445352175047408966028497316806142156338927162621004774769949534239479839334209147097793526879762417526445739552772039876568156469224491682030314994880247983332964121759307658270083947005466578077153185206199759569902810832114058818478518470715726064960617482910172035743003538122402440142861494899725720505181663738931151677884218457824676140190841393217857683627886497104915390385283364971133316672332846071665082777884028170668140862010444247560019193505999704028222347577

SOURCE = """
FLAG = "crypto{????????????????????}"
class Challenge():
    def challenge(self, your_input):
        if 'option' not in your_input:
            return {"error": "send an option"}
        elif your_input['option'] == 'vote':
            vote = int(your_input['vote'], 16)
            verified_vote = long_to_bytes(pow(vote, ALICE_E, ALICE_N))
            vote = verified_vote.split(b'\\00')[-1]
            if vote == b'VOTE FOR PEDRO':
                return {"flag": FLAG}
            return {"error": "You should have voted for Pedro"}
"""


def _server_check(n: int, e: int, sig_hex: str, message: bytes) -> bool:
    """Replica of the challenge's verify: pow, to-bytes, strip NUL, compare."""
    v = pow(int(sig_hex, 16), e, n)
    recovered = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big").split(b"\x00")[-1]
    return recovered == message


def test_cube_root_mod_2k():
    m = int.from_bytes(b"VOTE FOR PEDRO", "big")
    x = forge.cube_root_mod_2k(m, 120)
    assert pow(x, 3, 1 << 120) == m
    assert forge.cube_root_mod_2k(2, 16) is None  # even has no unique cube root here


def test_forge_defeats_the_verifier():
    sig = forge.forge_small_e_signature(N, 3, b"VOTE FOR PEDRO")
    assert sig is not None
    assert _server_check(N, 3, format(sig, "x"), b"VOTE FOR PEDRO")


def test_forge_rejects_unsupported_exponent():
    assert forge.forge_small_e_signature(N, 65537, b"VOTE FOR PEDRO") is None


def test_detect_reads_message_and_fields():
    t = forge.detect(SOURCE)
    assert t is not None
    assert t.message == b"VOTE FOR PEDRO"
    assert t.option_field == "option" and t.option_value == "vote" and t.vote_field == "vote"
    payload = forge.build_payload(t, "abcd")
    assert payload == {"option": "vote", "vote": "abcd"}


def test_detect_ignores_unrelated_source():
    assert forge.detect("def f(x):\n    return x + 1\n") is None


def test_parse_target():
    t = forge.parse_target("socket.cryptohack.org:13375")
    assert t.host == "socket.cryptohack.org" and t.port == 13375
    with pytest.raises(ValueError):
        forge.parse_target("not-a-target")
    assert forge.parse_target(None) is None


def test_submit_with_fake_socket(monkeypatch):
    sent = {}

    class FakeFile:
        def __init__(self):
            self._lines = [b"Place your vote.\n", json.dumps({"flag": "crypto{fake_flag}"}).encode() + b"\n"]
        def readline(self):
            return self._lines.pop(0)
        def write(self, b):
            sent["payload"] = b
        def flush(self):
            pass

    class FakeSock:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def settimeout(self, _):
            pass
        def makefile(self, _):
            return FakeFile()

    monkeypatch.setattr(forge.socket, "create_connection", lambda *a, **k: FakeSock())
    raw, flag = forge.submit(forge.Target("example.test", 1234), {"option": "vote", "vote": "ab"})
    assert flag == "crypto{fake_flag}"
    assert json.loads(sent["payload"].decode()) == {"option": "vote", "vote": "ab"}


def test_full_offline_run_forges_without_network(store, tmp_path):
    from tests.conftest import investigate
    d = tmp_path / "vote"
    d.mkdir()
    (d / "chall.py").write_text(SOURCE)
    (d / "alice.key").write_text(f"N = {N}\ne = 3\n")
    rep = investigate(store, d, flag_pattern=r"crypto\{[^}]+\}")
    # The placeholder flag in the source must NOT be reported.
    assert rep["candidates"] == []
    forge_findings = {f["rule"]: f for f in rep["findings"] if f["module"] == "forge"}
    assert "forgeable_signature" in forge_findings
    sig_hex = forge_findings["forgeable_signature"]["data"]["sig_hex"]
    assert _server_check(N, 3, sig_hex, b"VOTE FOR PEDRO")
    # No outbound finding when network is not opted in.
    assert "interactive_solve" not in forge_findings

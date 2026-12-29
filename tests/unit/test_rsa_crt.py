"""Unit tests for the CRT private-key RSA attack (p, q, dp, dq -> plaintext)."""
from __future__ import annotations

import pytest

from ciphersleuth import rsa_solver
from ciphersleuth.rsa_solver import ParamSet, _crt_decrypt, _check_single, resolve_role


# A small but genuine CRT key, generated so that dp = d mod (p-1), dq = d mod (q-1).
P = 11387480584909854985125335848240384226653929942757756384489381242206157197986555243995335158328781970310603060671486688856263776452654268043936036556215243
Q = 12972222875218086547425818961477257915105515705982283726851833508079600460542479267972050216838604649742870515200462359007315431848784163790312424462439629
DP = 8191957726161111880866028229950166742224147653136894248088678244548815086744810656765529876284622829884409590596114090872889522887052772791407131880103961
DQ = 3570695757580148093370242608506191464756425954703930236924583065811730548932270595568088372441809535917032142349986828862994856575730078580414026791444659
C = 95272795986475189505518980251137003509292621140166383887854853863720692420204142448424074834657149326853553097626486371206617513769930277580823116437975487148956107509247564965652417450550680181691869432067892028368985007229633943149091684419834136214793476910417359537696632874045272326665036717324623992885
PLAINTEXT = b"Theres_more_than_one_way_to_RSA"


def test_crt_decrypt_recovers_message():
    m = _crt_decrypt(P, Q, DP, DQ, C)
    assert m is not None
    blen = (m.bit_length() + 7) // 8
    assert m.to_bytes(blen, "big") == PLAINTEXT


def test_check_single_emits_crt_key_finding_without_n_or_e():
    # No modulus and no public exponent supplied: only the CRT components.
    ps = ParamSet(artifact_id=1, source="chal.txt", c=C, p=P, q=Q, dp=DP, dq=DQ)
    recoveries = _check_single(ps)
    assert len(recoveries) == 1
    r = recoveries[0]
    assert r.name == "rsa_crt_key"
    assert r.plaintext == PLAINTEXT
    assert r.finding.severity == "high"


def test_crt_decrypt_rejects_degenerate_primes():
    assert _crt_decrypt(1, Q, DP, DQ, C) is None


@pytest.mark.parametrize("name,role", [
    ("n", "n"), ("N", "n"), ("modulus", "n"), ("rsa_n", "n"), ("mod", "n"),
    ("e", "e"), ("exponent", "e"), ("public_exponent", "e"), ("pubexp", "e"),
    ("c", "c"), ("ct", "c"), ("cipher", "c"), ("ciphertext", "c"), ("enc", "c"),
    ("p", "p"), ("prime1", "p"), ("prime_p", "p"), ("factor1", "p"), ("p1", "p"),
    ("q", "q"), ("prime2", "q"), ("prime_q", "q"), ("factor2", "q"), ("p2", "q"),
    ("d", "d"), ("private_exponent", "d"), ("privkey", "d"),
    ("phi", "phi"), ("totient", "phi"), ("lambda", "phi"),
    ("dp", "dp"), ("d_p", "dp"), ("dmp1", "dp"), ("d_mod_p", "dp"),
    ("dq", "dq"), ("d_q", "dq"), ("dmq1", "dq"), ("d_mod_q", "dq"),
])
def test_resolve_role_maps_parallels(name, role):
    assert resolve_role(name) == role


@pytest.mark.parametrize("name", [
    "m", "message", "plaintext", "seed", "flag", "nonce", "key", "iv",
    "salt", "g", "hash", "modinv", "",
])
def test_resolve_role_ignores_non_rsa_names(name):
    assert resolve_role(name) is None


def test_collect_style_derivation_fills_missing_modulus():
    # With the primes present but no modulus named, the CRT key still decrypts
    # because n is derived as p * q inside the attack.
    ps = ParamSet(artifact_id=1, source="chal.txt",
                  c=C, p=P, q=Q, dp=DP, dq=DQ)
    assert ps.n is None
    recoveries = _check_single(ps)
    assert recoveries and recoveries[0].plaintext == PLAINTEXT

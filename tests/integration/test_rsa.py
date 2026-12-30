"""RSA weakness checks end to end on the generated sample bundles."""
from __future__ import annotations

import pytest

from tests.conftest import SAMPLES, investigate

RSA = SAMPLES / "rsa"
FLAG = "flag{rsa_weaknesses_are_fun}"

EXPECTED_RULE = {
    "small-exponent": "rsa_small_exponent",
    "close-primes": "rsa_close_primes",
    "shared-prime": "rsa_shared_prime",
    "common-modulus": "rsa_common_modulus",
    "broadcast": "rsa_broadcast",
    "wiener": "rsa_wiener",
}


@pytest.fixture(scope="module", autouse=True)
def built():
    if not (RSA / "general-factor" / "output.txt").exists():
        import samples.build_rsa as b
        b.main()


@pytest.mark.parametrize("folder,rule", EXPECTED_RULE.items())
def test_rsa_attack_recovers_flag(store, folder, rule):
    rep = investigate(store, RSA / folder, isolation="inline", flag_pattern=r"flag\{[^}]+\}")
    assert rep["challenge"]["summary"]["originals_unchanged"]
    assert FLAG in [c["value"] for c in rep["candidates"]], f"{folder} did not recover the flag"
    rules = {f["rule"] for f in rep["findings"]}
    assert rule in rules, f"{folder}: expected {rule}, got {rules}"
    # The recovered plaintext must trace back to the source via an rsa finding.
    cand = next(c for c in rep["candidates"] if c["value"] == FLAG)
    assert any(step.get("finding", {}).get("module") == "rsa" for step in cand["chain"])


def test_general_factor_recovers_flag(store):
    # A multi-prime modulus with no single-key weakness: only the autonomous
    # bounded-factoring layer can crack it.
    rep = investigate(store, RSA / "general-factor", isolation="inline",
                      flag_pattern=r"crypto\{[^}]+\}")
    assert [c["value"] for c in rep["candidates"]] == ["crypto{sm00th_factors}"]
    rules = {f["rule"] for f in rep["findings"] if f["module"] == "rsa"}
    assert rules == {"rsa_factored"}, rules
    cand = rep["candidates"][0]
    assert any(step.get("finding", {}).get("module") == "rsa" for step in cand["chain"])


def test_sound_key_is_not_solved(store):
    rep = investigate(store, RSA / "sound", isolation="inline", flag_pattern=r"flag\{[^}]+\}")
    assert rep["candidates"] == []
    rsa_findings = [f for f in rep["findings"] if f["module"] == "rsa"]
    assert [f["rule"] for f in rsa_findings] == ["rsa_no_weakness"]
    assert rsa_findings[0]["severity"] == "info"
    assert "not a proof of security" in rsa_findings[0]["description"].lower()


def test_rsa_does_not_fire_without_parameters(store):
    # The ECDSA sample has no n/e/c, so the RSA stage stays silent.
    rep = investigate(store, SAMPLES / "ecdsa-lcg", isolation="inline")
    assert not any(f["module"] == "rsa" for f in rep["findings"])
    assert [f["rule"] for f in rep["findings"]] == ["weak_rng_nonce", "key_from_secret", "python_repr"]


def test_complex_prime_sample_is_factored(store):
    import samples.build_complex as b
    if not (SAMPLES / "complex-small" / "output.txt").exists():
        b.main()
    rep = investigate(store, SAMPLES / "complex-small", isolation="inline", flag_pattern=r"crypto\{[^}]+\}")
    assert [c["value"] for c in rep["candidates"]] == ["crypto{cm_factoring_works}"]
    assert any(f["rule"] == "rsa_complex_prime" for f in rep["findings"])


def test_shared_prime_pem_keys_and_binary_ciphertext(store, tmp_path):
    # Two PEM public keys sharing a prime, and the flag in a binary flag.enc
    # (no named `c` anywhere) -- the realistic "two pubkeys + flag.enc" layout.
    from Crypto.PublicKey import RSA
    from Crypto.Util.number import getPrime, bytes_to_long
    p = getPrime(512)
    n1, n2, e = p * getPrime(512), p * getPrime(512), 65537
    d = tmp_path / "chal"
    d.mkdir()
    (d / "pubkey1.txt").write_bytes(RSA.construct((n1, e)).export_key("PEM"))
    (d / "pubkey2.txt").write_bytes(RSA.construct((n2, e)).export_key("PEM"))
    flag = b"flag{sh4red_pr1me_g00d}"
    c = pow(bytes_to_long(flag), e, n1)
    (d / "flag.enc").write_bytes(c.to_bytes((n1.bit_length() + 7) // 8, "big"))

    rep = investigate(store, d, isolation="inline", flag_pattern=r"flag\{[^}]+\}")
    assert flag.decode() in [cand["value"] for cand in rep["candidates"]]
    solved = [f for f in rep["findings"]
              if f["rule"] == "rsa_shared_prime" and f["label"] == "decrypted"]
    assert solved, "shared-prime decryption with binary flag.enc did not fire"


def test_binary_ciphertext_blob_is_parsed_as_int():
    from ciphersleuth.rsa_solver import _blob_to_int
    assert _blob_to_int((123456789 ** 3).to_bytes(16, "big")) == 123456789 ** 3
    assert _blob_to_int(b"deadbeef" * 3) == int("deadbeef" * 3, 16)   # hex text
    assert _blob_to_int(str(2 ** 300).encode()) == 2 ** 300           # decimal text
    assert _blob_to_int(b"") is None


def test_loose_ciphertext_assignment_prefers_fitting_modulus():
    from ciphersleuth.rsa_solver import ParamSet, _assign_loose_ciphertexts
    small = ParamSet(artifact_id=1, source="k_small", n=10 ** 40, e=65537)
    big = ParamSet(artifact_id=2, source="k_big", n=10 ** 80, e=65537)
    c = 10 ** 60  # fits only under the big modulus
    _assign_loose_ciphertexts([small, big], [(c, "flag.enc")])
    assert big.c == c and big.c_inferred
    assert small.c is None  # c >= small.n, so it is not misassigned

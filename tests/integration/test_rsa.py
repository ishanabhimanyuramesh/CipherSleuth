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

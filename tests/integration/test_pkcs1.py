"""Static PKCS#1 v1.5 padding-oracle recovery, end to end on the sample bundle."""
from __future__ import annotations

import pytest

from tests.conftest import SAMPLES, investigate

BUNDLE = SAMPLES / "pkcs1-oracle"
FLAG = "HTB{p4dd1ng_0racle}"


@pytest.fixture(scope="module", autouse=True)
def built():
    if not (BUNDLE / "output.txt").exists():
        import samples.build_pkcs1 as b
        b.main()


def test_pkcs1_oracle_recovers_flag(store):
    rep = investigate(store, BUNDLE, isolation="inline")
    assert FLAG in [c["value"] for c in rep["candidates"]], "flag not recovered"
    rules = {f["rule"] for f in rep["findings"] if f["module"] == "pkcs1-oracle"}
    assert rules == {"pkcs1_bleichenbacher"}, rules
    # the recovery must be reported as a decryption, high severity
    f = next(f for f in rep["findings"] if f["module"] == "pkcs1-oracle")
    assert f["severity"] == "high" and f["label"] == "decrypted"


def test_pkcs1_does_not_fire_without_multipliers(store):
    # The plain RSA sample has a key and ciphertext but no multiplier set.
    rep = investigate(store, SAMPLES / "rsa" / "sound", isolation="inline")
    assert not any(f["module"] == "pkcs1-oracle" for f in rep["findings"])

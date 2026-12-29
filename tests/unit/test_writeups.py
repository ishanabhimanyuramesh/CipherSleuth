"""Beginner and technical write-ups generated for a solved investigation."""
from __future__ import annotations

from ciphersleuth import writeups


def _rep(findings, candidates, name="demo"):
    return {
        "tool": {"name": "CipherSleuth", "version": "0.1.0", "external_tools": {}},
        "challenge": {"name": name, "source_path": "/in", "status": "complete",
                      "summary": {"files": 1, "bytes": 100, "derived": 1, "modules": ["a"],
                                  "modules_complete": 1, "elapsed_s": 0.1, "originals_unchanged": True}},
        "artifacts": [{"display_path": "output.txt", "detected_type": "text", "size": 100,
                       "sha256": "a" * 64, "transformation": "", "origin": "original"}],
        "findings": findings, "candidates": candidates, "links": [], "jobs": [], "facts": [],
    }


def _finding(rule, label="decrypted", conf=0.9, **data):
    return {"rule": rule, "title": f"{rule} title", "severity": "high", "description": "desc here",
            "label": label, "confidence": conf, "module": "m", "module_version": "0.1",
            "evidence": [{"path": "output.txt", "line": 2, "excerpt": "n = 2048-bit"}], "data": data}


def test_is_solved_detects_recovery():
    assert writeups.is_solved(_rep([_finding("rsa_small_exponent")], []))
    assert writeups.is_solved(_rep([], [{"state": "candidate", "value": "flag{x}"}]))
    assert not writeups.is_solved(_rep([_finding("rsa_no_weakness", label="observation")], []))


def test_beginner_html_is_self_contained_and_plain():
    rep = _rep([_finding("pkcs1_bleichenbacher", modulus_bits=1024, multipliers=78)],
               [{"state": "candidate", "value": "flag{padding}", "chain": []}])
    h = writeups.beginner_html(rep)
    assert h.startswith("<!DOCTYPE html>")
    assert "<script" not in h.lower()                      # no scripts
    assert "Content-Security-Policy" in h
    assert "flag{padding}" in h                            # the recovered value is shown
    assert "<svg" in h                                     # a visual is embedded
    # beginner analogy present, not just the raw rule
    assert "padding" in h.lower()


def test_technical_html_has_replication_and_params():
    rep = _rep([_finding("pkcs1_bleichenbacher", modulus_bits=1024, multipliers=78)],
               [{"state": "verified", "value": "flag{padding}",
                 "chain": [{"artifact": "output.txt", "transformation": "", "finding": None}]}])
    h = writeups.technical_html(rep)
    assert "How to reproduce" in h
    assert "ciphersleuth scan" in h
    assert "modulus_bits" in h and "78" in h               # finding.data surfaced
    assert "References" in h and "Bleichenbacher" in h     # per-rule references
    assert "verified" in h and "<svg" in h


def test_unknown_rule_falls_back_to_description():
    rep = _rep([_finding("brand_new_attack")], [{"state": "candidate", "value": "v", "chain": []}])
    b = writeups.beginner_html(rep)
    t = writeups.technical_html(rep)
    assert "desc here" in b and "desc here" in t           # generic fallback uses the finding text
    assert "brand_new_attack" in t                         # rule still cited in the technical report


def test_write_pair(tmp_path):
    rep = _rep([_finding("rsa_wiener")], [{"state": "candidate", "value": "flag{w}", "chain": []}])
    paths = writeups.write_pair(rep, tmp_path, "demo")
    assert [p.name for p in paths] == ["demo-walkthrough.html", "demo-technical.html"]
    assert all(p.read_text().startswith("<!DOCTYPE html>") for p in paths)

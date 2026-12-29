"""A solved investigation automatically writes the two HTML write-ups."""
from __future__ import annotations

from ciphersleuth import config, writeups
from tests.conftest import SAMPLES, investigate


def test_solve_writes_both_writeups(store, home):
    rep = investigate(store, SAMPLES / "rsa" / "small-exponent", isolation="inline")
    assert writeups.is_solved(rep)
    cid = rep["challenge"]["id"]
    reports = config.home() / "workspaces" / str(cid) / "reports"
    assert (reports / "walkthrough.html").exists()
    assert (reports / "technical.html").exists()
    # the write-ups are recorded in the challenge summary
    assert rep["challenge"]["summary"].get("writeups") == \
        ["reports/walkthrough.html", "reports/technical.html"]
    # the recovered value appears in the beginner walkthrough
    value = rep["candidates"][0]["value"]
    assert value in (reports / "walkthrough.html").read_text()


def test_unsolved_scan_writes_no_writeups(store, home):
    # A plain text file with no recoverable plaintext is not "solved".
    rep = investigate(store, SAMPLES / "rsa" / "sound", isolation="inline")
    cid = rep["challenge"]["id"]
    reports = config.home() / "workspaces" / str(cid) / "reports"
    if not writeups.is_solved(rep):
        assert not reports.exists()

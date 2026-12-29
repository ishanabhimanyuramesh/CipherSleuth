"""End-to-end: the padding-oracle playbook decrypts the reference challenge."""
from __future__ import annotations

import queue
import threading

from ciphersleuth.interactive import demo_server
from ciphersleuth.interactive.padding_oracle import (padding_oracle_decrypt, strip_pkcs7)
from ciphersleuth.interactive.transport import LocalTransport, TcpJsonLineTransport

FLAG = "flag{padding_oracle_recovered_me}"


def test_padding_oracle_local():
    server = demo_server.PaddingOracleServer(flag=FLAG, seed=21)
    pt = padding_oracle_decrypt(LocalTransport(server.handle))
    assert pt.decode() == FLAG


def test_padding_oracle_only_leaks_one_bit():
    # The oracle must answer validity and nothing else — otherwise it is a
    # different (easier) weakness. Confirm the response is just a boolean.
    server = demo_server.PaddingOracleServer(flag=FLAG, seed=1)
    r = server.handle({"option": "decrypt", "ciphertext": server.ciphertext.hex()})
    assert set(r) == {"valid"} and r["valid"] is True


def test_padding_oracle_over_tcp():
    pq: "queue.Queue[int]" = queue.Queue()
    th = threading.Thread(target=demo_server.serve_padding,
                          kwargs=dict(host="127.0.0.1", port=0, flag=FLAG, seed=2, ready=pq.put),
                          daemon=True)
    th.start()
    port = pq.get(timeout=10)
    pt = padding_oracle_decrypt(TcpJsonLineTransport("127.0.0.1", port))
    assert pt.decode() == FLAG


def test_strip_pkcs7():
    assert strip_pkcs7(b"YELLOW SUBMARINE" + b"\x10" * 16, 16) == b"YELLOW SUBMARINE"  # full pad block
    assert strip_pkcs7(b"hi\x02\x02", 16) == b"hi"
    assert strip_pkcs7(b"nopadding", 16) == b"nopadding"  # invalid pad: left as-is

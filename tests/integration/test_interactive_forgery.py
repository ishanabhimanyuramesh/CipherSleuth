"""End-to-end: the forgery playbook recovers the flag from the reference
challenge, over the in-process transport and over a real TCP socket."""
from __future__ import annotations

import queue
import random
import threading

from ciphersleuth.interactive import demo_server
from ciphersleuth.interactive.forgery import forge_signature_flag
from ciphersleuth.interactive.pkcs1 import pkcs1_digest_int
from ciphersleuth.interactive.transport import LocalTransport, TcpJsonLineTransport
from ciphersleuth import numtheory as nt

BITS = 512
FLAG = "flag{interactive_forgery_recovered}"


def test_forgery_local_transport():
    server = demo_server.ForgeryServer(flag=FLAG, bit_length=BITS, seed=11)
    res = forge_signature_flag(lambda: LocalTransport(server.new_session().handle),
                               bit_length=BITS, rng=random.Random(2))
    assert res is not None and res.flag == FLAG
    # It is a genuine forgery: our modulus is composite, differs from the server
    # key, and actually satisfies the verification equation.
    assert res.modulus != server.N
    assert not nt.is_probable_prime(res.modulus)
    assert pow(server.SIGNATURE, res.exponent, res.modulus) == pkcs1_digest_int(res.message.encode(), BITS)


def test_forgery_over_tcp():
    pq: "queue.Queue[int]" = queue.Queue()
    th = threading.Thread(target=demo_server.serve,
                          kwargs=dict(host="127.0.0.1", port=0, flag=FLAG, bit_length=BITS,
                                      seed=4, ready=pq.put), daemon=True)
    th.start()
    port = pq.get(timeout=10)
    res = forge_signature_flag(lambda: TcpJsonLineTransport("127.0.0.1", port),
                               bit_length=BITS, rng=random.Random(3))
    assert res is not None and res.flag == FLAG


def test_prime_modulus_is_rejected():
    # The server must refuse a prime n, which is why the attack builds a composite.
    session = demo_server.ForgeryServer(flag=FLAG, bit_length=BITS, seed=1).new_session()
    assert "error" in session.handle({"option": "set_pubkey", "pubkey": hex(nt.primes_up_to(10000)[-1])})

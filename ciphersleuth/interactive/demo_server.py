"""A self-contained reference challenge: RSA signature verification with an
attacker-chosen public key. It exists so the forgery playbook can be
demonstrated and tested end to end with no external service — the flag lives
only in a process you run yourself.

The verification matches real CryptoHack-style challenges (e.g. "Let's Decrypt"):
the server signs a fixed message with its real key, hands you the signature, then
lets you present your own (n, e) and a message to "prove" ownership.
"""
from __future__ import annotations

import json
import random
import secrets
import socket
from typing import Dict, Optional

from .. import numtheory as nt
from .pkcs1 import pkcs1_digest_int

SERVER_MESSAGE = b"We are the real owners of this key."


def _gen_prime(bits: int, rng: random.Random) -> int:
    while True:
        cand = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if nt.is_probable_prime(cand):
            return cand


class ForgeryServer:
    """Holds the real (global) key material. One per running service."""

    def __init__(self, flag: str = "flag{forged_the_signature_with_a_chosen_modulus}",
                 bit_length: int = 1024, seed: Optional[int] = None):
        self.bit_length = bit_length
        self.flag = flag
        rng = random.Random(seed)
        p = _gen_prime(bit_length // 2, rng)
        q = _gen_prime(bit_length // 2, rng)
        self.N = p * q
        self.E = 65537
        d = nt.inverse(self.E, (p - 1) * (q - 1))
        assert d is not None
        self.SIGNATURE = pow(pkcs1_digest_int(SERVER_MESSAGE, bit_length), d, self.N)

    def new_session(self) -> "ForgerySession":
        return ForgerySession(self)


class ForgerySession:
    """Per-connection state: the one-shot public key and its suffix."""

    def __init__(self, server: ForgeryServer):
        self.s = server
        self.pubkey: Optional[int] = None
        self.suffix: Optional[str] = None

    def handle(self, request: Dict) -> Dict:
        option = request.get("option")

        if option == "get_signature":
            return {"N": hex(self.s.N), "E": hex(self.s.E), "signature": hex(self.s.SIGNATURE)}

        if option == "set_pubkey":
            try:
                n = int(str(request["pubkey"]), 16)
            except (KeyError, ValueError):
                return {"error": "bad pubkey"}
            if n < 2 or nt.is_probable_prime(n):
                return {"error": "everyone knows RSA keys are not prime..."}
            self.pubkey = n
            self.suffix = secrets.token_hex(16)
            return {"status": "ok", "suffix": self.suffix}

        if option == "claim":
            if self.pubkey is None or self.suffix is None:
                return {"error": "set a public key first"}
            msg = str(request.get("msg", ""))
            if not msg.endswith(self.suffix):
                return {"error": "message must end with the suffix"}
            try:
                e = int(str(request["e"]), 16)
            except (KeyError, ValueError):
                return {"error": "bad exponent"}
            digest = pkcs1_digest_int(msg.encode(), self.s.bit_length)
            if pow(self.s.SIGNATURE, e, self.pubkey) == digest:
                return {"status": "verified", "secret": self.s.flag}
            return {"error": "invalid signature"}

        return {"error": "unknown option"}


class PaddingOracleServer:
    """CBC-encrypts a secret under a random key and leaks PKCS#7 padding validity
    for attacker-supplied ciphertext — the classic padding oracle. Stateless, so
    one instance serves every session/connection."""

    def __init__(self, flag: str = "flag{padding_oracle_leaks_one_bit_at_a_time}",
                 seed: Optional[int] = None):
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import pad
        rng = random.Random(seed)
        self._AES = AES
        self.block_size = 16
        self.key = bytes(rng.getrandbits(8) for _ in range(16))
        iv = bytes(rng.getrandbits(8) for _ in range(16))
        body = AES.new(self.key, AES.MODE_CBC, iv).encrypt(pad(flag.encode(), 16))
        self.ciphertext = iv + body

    def handle(self, request: Dict) -> Dict:
        option = request.get("option")
        if option == "ciphertext":
            return {"ciphertext": self.ciphertext.hex()}
        if option == "decrypt":
            from Crypto.Util.Padding import unpad
            try:
                data = bytes.fromhex(str(request["ciphertext"]))
                iv, body = data[:16], data[16:]
                if not body or len(body) % 16:
                    return {"valid": False}
                pt = self._AES.new(self.key, self._AES.MODE_CBC, iv).decrypt(body)
                unpad(pt, 16)
                return {"valid": True}
            except (ValueError, KeyError):
                return {"valid": False}
        return {"error": "unknown option"}

    def new_session(self) -> "PaddingOracleServer":
        return self


def serve(host: str, port: int, flag: str = "flag{demo}", bit_length: int = 1024,
          seed: Optional[int] = None, ready=None) -> None:
    """Run the reference forgery service on a TCP socket (newline-delimited JSON)."""
    server = ForgeryServer(flag=flag, bit_length=bit_length, seed=seed)
    _serve_sessions(host, port, server, ready)


def serve_padding(host: str, port: int, flag: str = "flag{demo}",
                  seed: Optional[int] = None, ready=None) -> None:
    """Run the reference padding-oracle service on a TCP socket."""
    _serve_sessions(host, port, PaddingOracleServer(flag=flag, seed=seed), ready)


def _serve_sessions(host, port, server, ready) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(8)
    if ready is not None:
        ready(sock.getsockname()[1])  # report the bound port (useful when port=0)
    try:
        while True:
            conn, _ = sock.accept()
            session = server.new_session()
            with conn:
                buf = b""
                conn_file = conn.makefile("rwb")
                for raw in conn_file:
                    line = raw.decode("utf-8", "replace").strip()
                    if not line:
                        continue
                    try:
                        req = json.loads(line)
                    except json.JSONDecodeError:
                        conn_file.write(b'{"error": "bad json"}\n'); conn_file.flush(); continue
                    conn_file.write((json.dumps(session.handle(req)) + "\n").encode())
                    conn_file.flush()
    finally:
        sock.close()

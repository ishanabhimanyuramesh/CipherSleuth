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
import re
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


class LcgServer:
    """Leaks successive outputs of an LCG, then grants the flag to whoever
    predicts the next one. Stateful per session (its own stream position)."""

    def __init__(self, flag: str = "flag{predicted_the_next_prng_output}", seed: Optional[int] = None):
        self.flag = flag
        rng = random.Random(seed)
        self.m = _gen_prime(48, rng)
        self.a = rng.randrange(2, self.m)
        self.c = rng.randrange(1, self.m)
        self._server_seed = rng.randrange(0, self.m)

    def new_session(self) -> "LcgSession":
        return LcgSession(self)


class LcgSession:
    def __init__(self, server: LcgServer):
        self.s = server
        self.state = server._server_seed

    def handle(self, request: Dict) -> Dict:
        option = request.get("option")
        if option == "next":
            out = self.state
            self.state = (self.s.a * self.state + self.s.c) % self.s.m
            return {"value": str(out)}
        if option == "guess":
            try:
                v = int(str(request["value"]))
            except (KeyError, ValueError):
                return {"error": "bad value"}
            if v == self.state:
                return {"status": "correct", "secret": self.s.flag}
            return {"error": "wrong prediction"}
        return {"error": "unknown option"}


def serve(host: str, port: int, flag: str = "flag{demo}", bit_length: int = 1024,
          seed: Optional[int] = None, ready=None) -> None:
    """Run the reference forgery service on a TCP socket (newline-delimited JSON)."""
    server = ForgeryServer(flag=flag, bit_length=bit_length, seed=seed)
    _serve_sessions(host, port, server, ready)


def serve_lcg(host: str, port: int, flag: str = "flag{demo}", seed: Optional[int] = None, ready=None) -> None:
    """Run the reference LCG-prediction service on a TCP socket."""
    _serve_sessions(host, port, LcgServer(flag=flag, seed=seed), ready)


class LengthExtServer:
    """Authenticates messages with MAC = SHA256(secret || message) and grants the
    flag for any validly-MAC'd message that asks for admin. Stateless."""

    def __init__(self, flag: str = "flag{length_extension_forged_the_mac}", seed: Optional[int] = None):
        rng = random.Random(seed)
        self.flag = flag
        self.secret = bytes(rng.getrandbits(8) for _ in range(rng.randrange(8, 33)))
        self.message = b"user=guest&admin=false"

    def _mac(self, data: bytes) -> str:
        from ..sha256ext import sha256
        return sha256(self.secret + data)

    def handle(self, request: Dict) -> Dict:
        option = request.get("option")
        if option == "token":
            return {"message": self.message.hex(), "mac": self._mac(self.message)}
        if option == "verify":
            try:
                data = bytes.fromhex(str(request["message"]))
            except (KeyError, ValueError):
                return {"error": "bad message"}
            if request.get("mac") != self._mac(data):
                return {"error": "bad mac"}
            if b"&admin=true" in data:
                return {"status": "ok", "secret": self.flag}
            return {"status": "ok"}
        return {"error": "unknown option"}

    def new_session(self) -> "LengthExtServer":
        return self


def serve_hle(host: str, port: int, flag: str = "flag{demo}", seed: Optional[int] = None, ready=None) -> None:
    """Run the reference length-extension service on a TCP socket."""
    _serve_sessions(host, port, LengthExtServer(flag=flag, seed=seed), ready)


# Patterns a claimed message (minus the session suffix) must match, one per share.
LETS_DECRYPT_PATTERNS = (r"id=[0-9]+", r"tag=[0-9a-f]+", r"n=[0-9]+z")


class LetsDecryptServer:
    """The full 'Let's Decrypt' shape: a chosen-modulus signature forgery whose
    flag is XOR-split into one share per pattern, with the shares regenerated per
    connection — so every share must be forged within a single session."""

    def __init__(self, flag: str = "flag{forged_every_share_and_recombined}",
                 bit_length: int = 1024, seed: Optional[int] = None):
        self.bit_length = bit_length
        self.flag = flag.encode()
        self.patterns = [re.compile(p) for p in LETS_DECRYPT_PATTERNS]
        rng = random.Random(seed)
        p = _gen_prime(bit_length // 2, rng)
        q = _gen_prime(bit_length // 2, rng)
        self.N = p * q
        self.E = 65537
        d = nt.inverse(self.E, (p - 1) * (q - 1))
        assert d is not None
        self.SIGNATURE = pow(pkcs1_digest_int(SERVER_MESSAGE, bit_length), d, self.N)

    def new_session(self) -> "LetsDecryptSession":
        return LetsDecryptSession(self)


class LetsDecryptSession:
    def __init__(self, server: LetsDecryptServer):
        self.s = server
        self.pubkey: Optional[int] = None
        self.suffix: Optional[str] = None
        # Fresh XOR split of the flag for this connection.
        rng = random.Random()
        n_shares = len(server.patterns)
        self.shares = [bytes(rng.getrandbits(8) for _ in range(len(server.flag))) for _ in range(n_shares - 1)]
        last = server.flag
        for sh in self.shares:
            last = bytes(a ^ b for a, b in zip(last, sh))
        self.shares.append(last)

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
                return {"error": "RSA moduli are not prime..."}
            self.pubkey = n
            self.suffix = secrets.token_hex(16)
            return {"status": "ok", "suffix": self.suffix}
        if option == "claim":
            if self.pubkey is None or self.suffix is None:
                return {"error": "set a public key first"}
            try:
                index = int(request["index"])
                e = int(str(request["e"]), 16)
            except (KeyError, ValueError):
                return {"error": "bad request"}
            if not (0 <= index < len(self.s.patterns)):
                return {"error": "bad index"}
            msg = str(request.get("msg", ""))
            if not msg.endswith(self.suffix):
                return {"error": "message must end with the suffix"}
            if pow(self.s.SIGNATURE, e, self.pubkey) != pkcs1_digest_int(msg.encode(), self.s.bit_length):
                return {"error": "invalid signature"}
            body = msg[:-len(self.suffix)]
            if not self.s.patterns[index].fullmatch(body):
                return {"error": "message does not match the required pattern"}
            return {"status": "verified", "share": self.shares[index].hex()}
        return {"error": "unknown option"}


def serve_lets_decrypt(host: str, port: int, flag: str = "flag{demo}", bit_length: int = 1024,
                       seed: Optional[int] = None, ready=None) -> None:
    """Run the reference multi-share forgery service on a TCP socket."""
    _serve_sessions(host, port, LetsDecryptServer(flag=flag, bit_length=bit_length, seed=seed), ready)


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

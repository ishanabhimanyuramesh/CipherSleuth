#!/usr/bin/env python3
"""Demo interactive challenge: RSA signature verification with an
attacker-chosen modulus. (Synthetic illustration for CipherSleuth. The flag is
read at runtime and served only over the protocol — it is not in this file.)"""
import hashlib
import os
import secrets
from Crypto.Util.number import bytes_to_long, isPrime
from server_utils import listener

# Real server key material lives elsewhere; the signature is precomputed.
# from params import N, E, D, SIGNATURE

FLAG = os.environ.get("FLAG", "<served at runtime>")
BIT_LENGTH = 1024


def pkcs1_digest(msg: bytes) -> int:
    pad = b"\x00\x01" + b"\xff" * (BIT_LENGTH // 8 - len(msg) - 3) + b"\x00"
    return bytes_to_long(pad + hashlib.sha256(msg).digest())


class Server:
    def __init__(self):
        self.pubkey = None
        self.suffix = None

    def handle(self, request):
        option = request.get("option")

        if option == "get_signature":
            return {"N": hex(N), "E": hex(E), "signature": hex(SIGNATURE)}

        if option == "set_pubkey":
            n = int(request["pubkey"], 16)
            if isPrime(n):
                return {"error": "RSA moduli are not prime..."}
            self.pubkey = n
            self.suffix = secrets.token_hex(16)
            return {"status": "ok", "suffix": self.suffix}

        if option == "claim":
            n = self.pubkey
            e = int(request["e"], 16)
            msg = request["msg"]
            if not msg.endswith(self.suffix):
                return {"error": "bad message"}
            digest = pkcs1_digest(msg.encode())
            if pow(SIGNATURE, e, n) == digest:
                return {"secret": FLAG}
            return {"error": "signature mismatch"}

        return {"error": "unknown option"}


if __name__ == "__main__":
    listener.start_server(Server().handle, port=1337)

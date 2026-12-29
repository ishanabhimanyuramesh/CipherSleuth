#!/usr/bin/env python3
"""Demo interactive challenge: a CBC padding oracle. (Synthetic illustration for
CipherSleuth. The flag is encrypted at runtime and the service only ever leaks
whether the padding was valid — the plaintext is never in this file.)"""
import os
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

KEY = os.urandom(16)
FLAG = os.environ.get("FLAG", "<encrypted at runtime>").encode()


def make_token() -> bytes:
    iv = os.urandom(16)
    return iv + AES.new(KEY, AES.MODE_CBC, iv).encrypt(pad(FLAG, 16))


class Server:
    def handle(self, request):
        option = request.get("option")

        if option == "ciphertext":
            return {"ciphertext": make_token().hex()}

        if option == "decrypt":
            data = bytes.fromhex(request["ciphertext"])
            iv, body = data[:16], data[16:]
            try:
                unpad(AES.new(KEY, AES.MODE_CBC, iv).decrypt(body), 16)
                return {"valid": True}
            except ValueError:
                return {"valid": False}

        return {"error": "unknown option"}


def main():
    server = Server()
    while True:
        line = input("[req] ")
        print(server.handle(__import__("json").loads(line)))


if __name__ == "__main__":
    main()

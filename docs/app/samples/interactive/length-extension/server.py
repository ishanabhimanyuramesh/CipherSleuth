#!/usr/bin/env python3
"""Demo interactive challenge: a MAC of the form SHA256(secret || message).
(Synthetic illustration for CipherSleuth. The secret and flag are server-side.)"""
import hashlib
import os

SECRET = os.urandom(16)
MESSAGE = b"user=guest&admin=false"


def mac(data: bytes) -> str:
    return hashlib.sha256(SECRET + data).hexdigest()


class Server:
    def handle(self, request):
        option = request.get("option")

        if option == "token":
            return {"message": MESSAGE.hex(), "mac": mac(MESSAGE)}

        if option == "verify":
            data = bytes.fromhex(request["message"])
            if request.get("mac") == mac(data) and b"&admin=true" in data:
                return {"flag": os.environ.get("FLAG", "<served at runtime>")}
            return {"error": "denied"}

        return {"error": "unknown option"}


def main():
    server = Server()
    while True:
        line = input("[req] ")
        print(server.handle(__import__("json").loads(line)))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Demo interactive challenge: a token stream from a linear congruential
generator. (Synthetic illustration for CipherSleuth. The winning token is served
only by the running process.)"""
import os

M = 0xffffffffffffffc5
A = int.from_bytes(os.urandom(8), "big") % M
C = int.from_bytes(os.urandom(8), "big") % M


class Server:
    def __init__(self):
        self.state = int.from_bytes(os.urandom(8), "big") % M

    def handle(self, request):
        option = request.get("option")

        if option == "next":
            out = self.state
            self.state = (self.state * A + C) % M
            return {"value": str(out)}

        if option == "guess":
            if int(request["value"]) == self.state:
                return {"flag": os.environ.get("FLAG", "<served at runtime>")}
            return {"error": "wrong"}

        return {"error": "unknown option"}


def main():
    server = Server()
    while True:
        line = input("[req] ")
        print(server.handle(__import__("json").loads(line)))


if __name__ == "__main__":
    main()

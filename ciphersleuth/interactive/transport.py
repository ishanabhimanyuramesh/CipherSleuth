"""Transports for talking to a challenge service.

A Transport exchanges JSON objects with one session of a service. The playbook
never assumes TCP: tests and the self-contained demo drive a LocalTransport that
wraps a Python handler, so the whole attack runs in-process with no sockets.
"""
from __future__ import annotations

import json
import socket
from typing import Callable, Dict, Optional, Protocol


class Transport(Protocol):
    def send(self, obj: Dict) -> None: ...
    def recv(self) -> Dict: ...
    def close(self) -> None: ...


class LocalTransport:
    """Wrap an in-process handler: handler(request_dict) -> response_dict.

    A fresh handler is built per session via `factory`, mirroring a new network
    connection (so per-connection server state, like a one-shot set_pubkey,
    resets)."""

    def __init__(self, handler: Callable[[Dict], Dict]):
        self._handler = handler
        self._last: Optional[Dict] = None

    def send(self, obj: Dict) -> None:
        self._last = self._handler(obj)

    def recv(self) -> Dict:
        if self._last is None:
            raise RuntimeError("recv() with no pending response")
        out, self._last = self._last, None
        return out

    def close(self) -> None:
        self._last = None


class TcpJsonLineTransport:
    """Newline-delimited JSON over TCP — the common CTF `nc`/listener shape.

    Only connect to a target you are authorized to attack."""

    def __init__(self, host: str, port: int, timeout: float = 15.0):
        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._buf = b""

    def send(self, obj: Dict) -> None:
        self._sock.sendall((json.dumps(obj) + "\n").encode())

    def recv(self) -> Dict:
        while b"\n" not in self._buf:
            chunk = self._sock.recv(65536)
            if not chunk:
                break
            self._buf += chunk
        line, _, self._buf = self._buf.partition(b"\n")
        text = line.decode("utf-8", "replace").strip()
        # Tolerate servers that print a prompt or banner before the JSON line.
        start = text.find("{")
        return json.loads(text[start:] if start >= 0 else text)

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

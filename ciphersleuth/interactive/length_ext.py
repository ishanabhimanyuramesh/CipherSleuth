"""Playbook: SHA-256 hash length-extension forgery.

When a service authenticates a message with MAC = SHA256(secret || message) and
hands you one valid (message, MAC) pair, you can append your own bytes and
compute a MAC the server will accept — without the secret — because SHA-256
exposes its whole state in the digest. The only unknown is len(secret), so we
sweep a small range of lengths.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, Optional, Sequence

from ..sha256ext import length_extension
from .transport import Transport


@dataclass
class LengthExtProtocol:
    fetch_request: Dict = field(default_factory=lambda: {"option": "token"})
    message_field: str = "message"          # hex-encoded
    mac_field: str = "mac"
    suffix: bytes = b"&admin=true"
    submit_request: Callable[[str, str], Dict] = field(
        default_factory=lambda: (lambda msg_hex, mac: {"option": "verify", "message": msg_hex, "mac": mac}))
    flag_fields: Sequence[str] = ("flag", "secret")


@dataclass
class LengthExtResult:
    flag: str
    secret_len: int
    forged_message: bytes
    forged_mac: str


def length_extension_flag(transport: Transport, *, protocol: Optional[LengthExtProtocol] = None,
                          max_secret_len: int = 64,
                          log: Callable[[str], None] = lambda _m: None) -> Optional[LengthExtResult]:
    proto = protocol or LengthExtProtocol()
    transport.send(proto.fetch_request)
    resp = transport.recv()
    message = bytes.fromhex(str(resp[proto.message_field]))
    mac = str(resp[proto.mac_field])
    log(f"  got a valid MAC for {message!r}; sweeping secret lengths…")
    for secret_len in range(max_secret_len + 1):
        forged_message, forged_mac = length_extension(mac, message, secret_len, proto.suffix)
        transport.send(proto.submit_request(forged_message.hex(), forged_mac))
        out = transport.recv()
        for fld in proto.flag_fields:
            if fld in out:
                log(f"  secret length {secret_len} worked")
                return LengthExtResult(flag=str(out[fld]), secret_len=secret_len,
                                       forged_message=forged_message, forged_mac=forged_mac)
    log(f"  no secret length in 0..{max_secret_len} was accepted")
    return None

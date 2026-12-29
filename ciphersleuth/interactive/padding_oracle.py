"""Playbook: CBC padding-oracle decryption.

The weakness: a service decrypts attacker-supplied CBC ciphertext and reveals —
by a boolean, an error message, or a timing difference — whether the PKCS#7
padding was valid. That one bit per query is enough to decrypt any ciphertext
without the key, one byte at a time, from the last byte of each block backwards.

For a two-block query [C' || C], CBC gives P = D(C) XOR C'. We choose C' so the
tail of P is valid padding; each success reveals one byte of the intermediate
state D(C), and XOR-ing that with the real previous block yields plaintext.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from .transport import Transport


@dataclass
class PaddingOracleProtocol:
    """How to drive a given padding oracle. Defaults match the reference server."""
    block_size: int = 16
    fetch_request: Optional[Dict] = field(default_factory=lambda: {"option": "ciphertext"})
    ciphertext_field: str = "ciphertext"
    oracle_request: Callable[[str], Dict] = field(
        default_factory=lambda: (lambda ct_hex: {"option": "decrypt", "ciphertext": ct_hex}))
    valid_when: Callable[[Dict], bool] = field(default_factory=lambda: (lambda r: bool(r.get("valid"))))


class PaddingOracleError(RuntimeError):
    pass


def strip_pkcs7(data: bytes, block_size: int = 16) -> bytes:
    """Remove PKCS#7 padding if present and valid, else return data unchanged."""
    if data and 1 <= data[-1] <= block_size and data[-data[-1]:] == bytes([data[-1]]) * data[-1]:
        return data[:-data[-1]]
    return data


def _recover_block(oracle: Callable[[bytes], bool], prev: bytes, target: bytes,
                   block_size: int, log: Callable[[str], None]) -> bytes:
    """Recover one plaintext block via the oracle over [crafted_prev || target]."""
    inter = bytearray(block_size)  # D(target), discovered byte by byte
    for pad in range(1, block_size + 1):
        pos = block_size - pad
        crafted = bytearray(block_size)
        for k in range(pos + 1, block_size):
            crafted[k] = inter[k] ^ pad
        found = False
        for guess in range(256):
            crafted[pos] = guess
            if not oracle(bytes(crafted) + target):
                continue
            # Guard against the false positive where an existing byte already
            # formed valid padding: perturb the byte before and require it holds.
            if pos > 0:
                probe = bytearray(crafted)
                probe[pos - 1] ^= 0xFF
                if not oracle(bytes(probe) + target):
                    continue
            inter[pos] = guess ^ pad
            found = True
            break
        if not found:
            raise PaddingOracleError(f"no valid byte at position {pos}; oracle may be unreliable")
    return bytes(inter[i] ^ prev[i] for i in range(block_size))


def padding_oracle_decrypt(transport: Transport, *, protocol: Optional[PaddingOracleProtocol] = None,
                           ciphertext: Optional[bytes] = None,
                           log: Callable[[str], None] = lambda _m: None) -> bytes:
    """Decrypt a CBC ciphertext (IV || blocks) through a padding oracle. Returns
    the plaintext with PKCS#7 padding stripped."""
    proto = protocol or PaddingOracleProtocol()
    b = proto.block_size

    if ciphertext is None:
        if proto.fetch_request is None:
            raise PaddingOracleError("no ciphertext supplied and no fetch_request configured")
        transport.send(proto.fetch_request)
        ciphertext = bytes.fromhex(str(transport.recv()[proto.ciphertext_field]))
    if len(ciphertext) % b or len(ciphertext) < 2 * b:
        raise PaddingOracleError("ciphertext must be a whole number of blocks, IV included")

    def oracle(data: bytes) -> bool:
        transport.send(proto.oracle_request(data.hex()))
        return proto.valid_when(transport.recv())

    blocks: List[bytes] = [ciphertext[i:i + b] for i in range(0, len(ciphertext), b)]
    out = bytearray()
    for i in range(1, len(blocks)):
        log(f"  recovering block {i}/{len(blocks) - 1}…")
        out += _recover_block(oracle, blocks[i - 1], blocks[i], b, log)
    return strip_pkcs7(bytes(out), b)

"""Interactive challenge support: connect to a service, model it as an oracle,
and run an attack playbook. Phase 2 of CipherSleuth.

Network connections to external hosts are made only when the user supplies an
explicit target they are authorized to attack (CTF practice services, their own
labs). Nothing here scans or discovers targets.
"""
from .transport import LocalTransport, TcpJsonLineTransport, Transport
from .pkcs1 import emsa_pkcs1_v15, pkcs1_digest_int
from .forgery import ForgeryResult, forge_signature_flag
from .padding_oracle import (PaddingOracleProtocol, padding_oracle_decrypt, strip_pkcs7)

__all__ = [
    "Transport", "LocalTransport", "TcpJsonLineTransport",
    "emsa_pkcs1_v15", "pkcs1_digest_int",
    "forge_signature_flag", "ForgeryResult",
    "PaddingOracleProtocol", "padding_oracle_decrypt", "strip_pkcs7",
]

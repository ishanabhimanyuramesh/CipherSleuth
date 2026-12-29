"""Playbook: predict a linear-congruential PRNG from its outputs.

Many challenges leak successive outputs of random-looking values that actually
come from an LCG, then use the "next" value as a secret token. A few samples
recover (a, c, m); from there every future value is known.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, Optional, Sequence

from ..lcg import predict_next, recover_lcg
from .transport import Transport


@dataclass
class LcgProtocol:
    next_request: Dict = field(default_factory=lambda: {"option": "next"})
    value_field: str = "value"
    guess_request: Callable[[int], Dict] = field(
        default_factory=lambda: (lambda v: {"option": "guess", "value": str(v)}))
    flag_fields: Sequence[str] = ("flag", "secret")


@dataclass
class PrngResult:
    flag: str
    a: int
    c: int
    m: int
    samples: int


def _as_int(v) -> int:
    if isinstance(v, int):
        return v
    s = str(v).strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s)


def predict_lcg_flag(transport: Transport, *, protocol: Optional[LcgProtocol] = None,
                     samples: int = 10, log: Callable[[str], None] = lambda _m: None) -> Optional[PrngResult]:
    proto = protocol or LcgProtocol()
    outputs = []
    for _ in range(samples):
        transport.send(proto.next_request)
        outputs.append(_as_int(transport.recv()[proto.value_field]))
    log(f"  collected {len(outputs)} outputs; solving for the generator…")
    rec = recover_lcg(outputs)
    if rec is None:
        log("  outputs do not fit an LCG")
        return None
    a, c, m = rec
    nxt = predict_next(a, c, m, outputs[-1])
    log(f"  recovered a, c, m ({m.bit_length()}-bit modulus); predicting the next value")
    transport.send(proto.guess_request(nxt))
    resp = transport.recv()
    for fld in proto.flag_fields:
        if fld in resp:
            return PrngResult(flag=str(resp[fld]), a=a, c=c, m=m, samples=len(outputs))
    log(f"  prediction rejected: {resp}")
    return None

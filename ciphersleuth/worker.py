"""Run one module job in a separate process with resource limits.

A job that hangs is killed at its wall-clock limit; a job that crashes is
recorded as an error. Neither stops the investigation.
"""
from __future__ import annotations

import multiprocessing as mp
import os
import queue
import sys
import time
import traceback
from dataclasses import dataclass
from typing import Optional

from .models import ArtifactInfo, Limits, Result
from .modules import base as _base

try:
    # Unavailable in some sandboxes (e.g. WebAssembly/Pyodide), where only
    # inline isolation is used; fall back to inline there.
    _CTX = mp.get_context("fork" if sys.platform.startswith("linux") else "spawn")
except (ValueError, ImportError, OSError):
    _CTX = None


@dataclass
class JobOutcome:
    status: str  # done | error | timeout
    result: Optional[Result]
    error: Optional[str]
    elapsed: float
    resources: dict


def _apply_limits(limits: Limits) -> None:
    try:
        import resource
    except ImportError:
        return
    def set_limit(kind, value):
        try:
            soft, hard = resource.getrlimit(kind)
            if hard != resource.RLIM_INFINITY:
                value = min(value, hard)
            resource.setrlimit(kind, (value, hard))
        except (ValueError, OSError):
            pass
    set_limit(resource.RLIMIT_CPU, int(limits.cpu_s))
    set_limit(resource.RLIMIT_FSIZE, 1 << 20)
    if sys.platform.startswith("linux"):
        set_limit(resource.RLIMIT_AS, limits.memory_mb * (1 << 20))
        set_limit(resource.RLIMIT_NPROC, 64)


def _child(spec: str, info: ArtifactInfo, ctx, limits: Limits, q) -> None:
    try:
        os.setsid() if hasattr(os, "setsid") else None
    except OSError:
        pass
    _apply_limits(limits)
    try:
        from .modules import load
        module = load(spec)
        start = time.process_time()
        result = module.run(info, ctx)
        q.put(("ok", result, time.process_time() - start))
    except BaseException:
        q.put(("error", traceback.format_exc(limit=6)[-2000:], 0.0))


def run_job(spec: str, info: ArtifactInfo, ctx: "_base.Context", limits: Limits,
            isolation: str = "process") -> JobOutcome:
    start = time.monotonic()
    if isolation == "inline" or _CTX is None:
        from .modules import load
        try:
            result = load(spec).run(info, ctx)
            return JobOutcome("done", result, None, time.monotonic() - start, {"isolation": "inline"})
        except Exception:
            return JobOutcome("error", None, traceback.format_exc(limit=6)[-2000:], time.monotonic() - start, {})

    q = _CTX.Queue(maxsize=1)
    p = _CTX.Process(target=_child, args=(spec, info, ctx, limits, q), daemon=True)
    p.start()
    try:
        kind, payload, cpu = q.get(timeout=limits.wall_s)
    except queue.Empty:
        kind, payload, cpu = "timeout", None, 0.0
    finally:
        if kind == "timeout" or p.is_alive():
            p.join(0.5)
        if p.is_alive():
            p.kill()
            p.join(2)
    elapsed = time.monotonic() - start
    res = {"isolation": "process", "cpu_s": round(cpu, 3), "wall_s": round(elapsed, 3), "exitcode": p.exitcode}
    if kind == "ok":
        return JobOutcome("done", payload, None, elapsed, res)
    if kind == "timeout":
        msg = f"killed after {limits.wall_s:.1f}s wall-clock limit"
        if p.exitcode is not None and p.exitcode < 0:
            msg = f"process ended by signal {-p.exitcode} (resource limit or kill)"
        return JobOutcome("timeout", None, msg, elapsed, res)
    return JobOutcome("error", None, str(payload), elapsed, res)

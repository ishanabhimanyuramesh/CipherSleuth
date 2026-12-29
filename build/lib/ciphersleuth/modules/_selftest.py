"""Modules used only by the safety tests. Not registered by default."""
from __future__ import annotations

import time

from ..models import Limits, Result
from .base import Module


class Hang(Module):
    name = "selftest-hang"
    limits = Limits(wall_s=1.5, cpu_s=5)

    def run(self, a, ctx):
        while True:
            time.sleep(0.05)


class Crash(Module):
    name = "selftest-crash"

    def run(self, a, ctx):
        raise RuntimeError("deliberate failure")


class Fine(Module):
    name = "selftest-fine"

    def run(self, a, ctx):
        return Result(facts=[{"kind": "selftest"}])

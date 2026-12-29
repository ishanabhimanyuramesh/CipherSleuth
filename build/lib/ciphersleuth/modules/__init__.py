"""Analysis modules, in display order. "core" modules make up the mockup's list."""
from __future__ import annotations

import importlib
from typing import Dict, List

from .base import Context, Module

REGISTRY: Dict[str, str] = {
    "inventory": "ciphersleuth.modules.inventory:Inventory",
    "identify": "ciphersleuth.modules.identify:Identify",
    "strings": "ciphersleuth.modules.strings:Strings",
    "encoding": "ciphersleuth.modules.encoding:Encoding",
    "classical": "ciphersleuth.modules.classical:Classical",
    "xor": "ciphersleuth.modules.xor:Xor",
    "script-inspect": "ciphersleuth.modules.script_inspect:ScriptInspect",
    "archive": "ciphersleuth.modules.archive:Archive",
    "decrypt": "ciphersleuth.modules.decrypt:Decrypt",
}

DEFAULT_ORDER = list(REGISTRY)


def load(spec: str) -> Module:
    mod_name, cls_name = spec.split(":")
    return getattr(importlib.import_module(mod_name), cls_name)()


def default_modules() -> List[Module]:
    return [load(REGISTRY[n]) for n in DEFAULT_ORDER]


__all__ = ["Context", "Module", "REGISTRY", "default_modules", "load"]

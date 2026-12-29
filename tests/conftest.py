from __future__ import annotations

import os
from pathlib import Path

import pytest

from ciphersleuth.models import ArtifactInfo, Scope
from ciphersleuth.modules.base import Context

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    monkeypatch.setenv("CIPHERSLEUTH_HOME", str(h))
    return h


@pytest.fixture
def store(home):
    from ciphersleuth.store import Store
    return Store(home / "ciphersleuth.db")


def investigate(store, path, isolation="inline", modules=None, **scope):
    from ciphersleuth import report
    from ciphersleuth.orchestrator import Investigation, new_challenge
    cid = new_challenge(store, str(path), Scope(**scope))
    Investigation(store, cid, modules=modules, isolation=isolation).run()
    return report.build(store, cid)


def make_artifact(tmp_path, name: str, content: bytes, **kw) -> ArtifactInfo:
    from ciphersleuth.modules.identify import Identify
    p = tmp_path / name
    p.write_bytes(content)
    info = ArtifactInfo(id=1, rel_path=name, display_path=name, abs_path=str(p), size=len(content), sha256="")
    upd = Identify().run(info, ctx()).updates
    for k, v in {**upd, **kw}.items():
        if hasattr(info, k):
            setattr(info, k, v)
    return info


def ctx(**kw) -> Context:
    base = dict(challenge_id=1, workspace="/nonexistent", scope={"extract_archives": True})
    base.update(kw)
    return Context(**base)

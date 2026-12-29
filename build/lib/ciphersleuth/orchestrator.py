"""Plan, dispatch and log module jobs; manage the derived-artifact queue."""
from __future__ import annotations

import hashlib
import json
import os
import time
import traceback
from collections import deque
from dataclasses import asdict
from pathlib import Path
from typing import Callable, Deque, Dict, List, Optional, Set, Tuple

from . import config, correlate, flags, forge_solver, pkcs1_solver, rsa_solver, writeups
from .models import ArtifactInfo, Result, Scope
from .modules import REGISTRY, Context, Module, load
from .store import Store
from .worker import run_job
from .workspace import UnsafePath, Workspace, sha256_file

MAX_ASSISTED_ROUNDS = 3


class Investigation:
    def __init__(self, store: Store, challenge_id: int, modules: Optional[List[str]] = None,
                 isolation: str = "process", on_progress: Optional[Callable[[], None]] = None):
        self.store = store
        self.cid = challenge_id
        self.names = modules or list(REGISTRY)
        self.specs = {n: REGISTRY.get(n, n) for n in self.names}
        self.modules: Dict[str, Module] = {n: load(s) for n, s in self.specs.items()}
        self.isolation = isolation
        self.on_progress = on_progress or (lambda: None)
        ch = store.challenge(challenge_id)
        self.scope = ch["scope"]
        self.ws = Workspace(config.home() / "workspaces" / str(challenge_id))
        self.derived_bytes = 0
        self.started = time.monotonic()
        self.queue: Deque[int] = deque()
        self.assisted_done: Set[Tuple[str, int, str]] = set()
        self.solved: Set[int] = set()

    # ---------------------------------------------------------------- run --
    def run(self) -> Dict:
        st = self.store
        st.update_challenge(self.cid, status="running", started=time.time())
        st.event(self.cid, "start", f"investigation started with scope {json.dumps(self.scope)}")
        try:
            originals = self.ingest()
            self.drain()
            for round_no in range(MAX_ASSISTED_ROUNDS):
                if not self.assisted_round():
                    break
                self.drain()
            correlate.run(st, self.cid)
            rsa_solver.run(st, self.cid, self.ws, self.scope)
            forge_solver.run(st, self.cid, self.ws, self.scope)
            pkcs1_solver.run(st, self.cid, self.ws, self.scope)
            flags.run(st, self.cid, self.ws, self.scope)
            summary = self.summary(originals)
            st.update_challenge(self.cid, status="complete", finished=time.time(), summary=summary)
            st.event(self.cid, "finish", f"complete in {summary['elapsed_s']}s")
            try:
                rel = writeups.generate(st, self.cid, self.ws)
                if rel:
                    summary["writeups"] = rel
                    st.update_challenge(self.cid, summary=summary)
                    st.event(self.cid, "writeups",
                             "wrote beginner walkthrough and technical report to " + ", ".join(rel))
            except Exception as e:  # a write-up must never fail an investigation
                st.event(self.cid, "writeups", f"write-up generation skipped: {e}")
            return summary
        except Exception as e:
            st.update_challenge(self.cid, status="failed", finished=time.time(), error=str(e)[:500])
            st.event(self.cid, "error", traceback.format_exc(limit=5)[-1500:])
            raise
        finally:
            self.on_progress()

    # ------------------------------------------------------------- ingest --
    def ingest(self) -> List[Dict]:
        ch = self.store.challenge(self.cid)
        src = Path(ch["source_path"])
        self.ws.create()
        if src.is_dir():
            files, skipped = self.ws.copy_tree(src, config.MAX_INPUT_FILES, config.MAX_INPUT_BYTES)
        elif src.is_file():
            if src.is_symlink():
                raise UnsafePath("submitted path is a symbolic link")
            if src.stat().st_size > config.MAX_INPUT_BYTES:
                raise UnsafePath("submitted archive too large")
            files, skipped = [], []
            dst = self.ws.original / src.name
            dst.write_bytes(src.read_bytes())
            os.chmod(dst, 0o444)
            st_ = src.stat()
            import stat as _stat
            files.append({"rel_path": src.name, "source_sha256": sha256_file(src), "size": st_.st_size,
                          "mode": _stat.filemode(st_.st_mode), "mtime": st_.st_mtime})
        else:
            raise FileNotFoundError(str(src))
        for s in skipped:
            self.store.event(self.cid, "skip", f"not copied: {s}")
        for f in files:
            stored = "original/" + f["rel_path"]
            sha = sha256_file(self.ws.abs_path(stored))
            if sha != f["source_sha256"]:
                raise RuntimeError(f"copy of {f['rel_path']} does not match its source")
            aid = self.store.add_artifact(
                challenge_id=self.cid, rel_path=f["rel_path"], display_path=f["rel_path"], stored_path=stored,
                size=f["size"], sha256=sha, source_sha256=f["source_sha256"], mode=f["mode"], mtime=f["mtime"],
                label="original", origin="original")
            self.queue.append(aid)
        self.store.event(self.cid, "ingest", f"{len(files)} file(s) copied and hashed; {len(skipped)} skipped")
        self.on_progress()
        return files

    # -------------------------------------------------------------- queue --
    def info(self, row: Dict) -> ArtifactInfo:
        return ArtifactInfo(
            id=row["id"], rel_path=row["rel_path"], display_path=row["display_path"],
            abs_path=str(self.ws.abs_path(row["stored_path"])), size=row["size"], sha256=row["sha256"],
            detected_type=row["detected_type"], mime=row["mime"], is_text=row["is_text"],
            entropy=row["entropy"], parent_id=row["parent_id"], transformation=row["transformation"],
            depth=row["depth"], archive_depth=row["archive_depth"], origin=row["origin"])

    def context(self, phase: str, artifact_id: Optional[int]) -> Context:
        facts = self.store.facts(self.cid)
        keys = [f["data"] for f in facts if f["kind"] == "candidate_key"]
        seen, uniq = set(), []
        for k in keys:
            sig = (k.get("value"), k.get("encoding"))
            if sig not in seen:
                seen.add(sig)
                uniq.append(k)
        return Context(
            challenge_id=self.cid, workspace=str(self.ws.root), scope=self.scope, phase=phase,
            candidate_keys=uniq,
            families=sorted({f["data"].get("family") for f in facts if f["kind"] == "cipher_family"}),
            params={
                "cipher_calls": [f["data"] for f in facts if f["kind"] == "cipher_call"],
                "iv_values": [f["data"] for f in facts if f["kind"] == "iv_value"],
                "key_derivations": [f["data"] for f in facts if f["kind"] == "key_derivation"],
            },
            artifact_facts=[f["data"] for f in facts if f["artifact_id"] == artifact_id])

    def out_of_time(self) -> bool:
        return time.monotonic() - self.started > config.MAX_INVESTIGATION_S

    def drain(self) -> None:
        while self.queue:
            if self.out_of_time():
                self.store.event(self.cid, "limit", "investigation time limit reached; remaining artifacts skipped")
                self.queue.clear()
                return
            aid = self.queue.popleft()
            row = self.store.artifact(aid)
            info = self.info(row)
            for name in self.names:
                module = self.modules[name]
                if "analyse" not in module.phases:
                    continue
                self.dispatch(name, module, info, "analyse")
                info = self.info(self.store.artifact(aid))
            self.on_progress()

    def dispatch(self, name: str, module: Module, info: ArtifactInfo, phase: str) -> Optional[Result]:
        ctx = self.context(phase, info.id)
        try:
            ok, reason = module.accepts(info, ctx)
        except Exception as e:
            ok, reason = False, f"accepts() failed: {e}"
        if not ok:
            self.store.add_job(challenge_id=self.cid, artifact_id=info.id, module=name, version=module.version,
                               phase=phase, status="not_applicable", reason=reason)
            return None
        jid = self.store.add_job(challenge_id=self.cid, artifact_id=info.id, module=name, version=module.version,
                                 phase=phase, status="running", reason=reason, started=time.time())
        outcome = run_job(self.specs[name], info, ctx, module.limits, self.isolation)
        status = outcome.status
        result = outcome.result
        error = outcome.error
        if result is not None:
            if result.not_applicable:
                status, error = "not_applicable", None
                reason = result.not_applicable
            elif result.errors:
                error = "; ".join(result.errors)[:1000]
        self.store.update_job(jid, status=status, finished=time.time(), error=error, reason=reason,
                              resources=outcome.resources)
        if result is not None:
            self.apply(name, module, info, jid, result)
        return result

    def apply(self, name: str, module: Module, info: ArtifactInfo, jid: int, result: Result) -> None:
        st = self.store
        if result.updates:
            allowed = {"detected_type", "mime", "is_text", "entropy", "ext_mismatch", "size", "sha256"}
            st.update_artifact(info.id, **{k: v for k, v in result.updates.items()
                                           if k in allowed and k not in ("size", "sha256")})
        finding_ids = [st.add_finding(self.cid, jid, info.id, name, module.version, f) for f in result.findings]
        for f in result.findings:
            if f.label in ("decrypted", "candidate_plaintext"):
                self.solved.add(info.id)
        for fact in result.facts:
            st.add_fact(self.cid, info.id, name, fact)
        for d in result.derived:
            self.add_derived(info, d, finding_ids)

    def add_derived(self, parent: ArtifactInfo, d, finding_ids: List[int]) -> None:
        st = self.store
        depth = parent.depth + 1
        archive_depth = parent.archive_depth + (1 if d.archive_member else 0)
        sha = hashlib.sha256(d.content).hexdigest()
        finding_id = finding_ids[d.finding_index] if d.finding_index is not None and d.finding_index < len(finding_ids) else None
        existing = st.artifact_by_hash(self.cid, sha)
        if existing:
            st.add_link(self.cid, parent.id, existing["id"], "same_content",
                        f"{d.transformation} reproduces {existing['display_path']}", [], 1.0)
            return
        reasons = []
        if depth > config.MAX_DERIVATION_DEPTH:
            reasons.append(f"derivation depth {config.MAX_DERIVATION_DEPTH}")
        if len(st.artifacts(self.cid)) >= config.MAX_ARTIFACTS:
            reasons.append(f"{config.MAX_ARTIFACTS} artifacts")
        if self.derived_bytes + len(d.content) > config.MAX_DERIVED_BYTES:
            reasons.append("derived-bytes budget")
        if reasons:
            st.event(self.cid, "limit", f"not keeping {d.name} from {parent.display_path}: {', '.join(reasons)}")
            return
        self.derived_bytes += len(d.content)
        sep = "/" if d.archive_member else "#"
        display = f"{parent.display_path}{sep}{d.name}"
        aid = st.add_artifact(challenge_id=self.cid, rel_path=d.name, display_path=display, stored_path="pending",
                              size=len(d.content), sha256=sha, parent_id=parent.id, parent_finding_id=finding_id,
                              transformation=d.transformation, label=d.label, depth=depth,
                              archive_depth=archive_depth, origin="derived")
        stored = self.ws.write_derived(aid, d.name, d.content)
        st.update_artifact(aid, stored_path=stored)
        self.queue.append(aid)

    # ----------------------------------------------------------- assisted --
    def assisted_round(self) -> bool:
        """Retry artifacts with keys found anywhere in the challenge."""
        ctx = self.context("assisted", None)
        if not ctx.candidate_keys:
            return False
        keysig = hashlib.sha256(json.dumps(sorted(str(k.get("value")) for k in ctx.candidate_keys)).encode()).hexdigest()
        ran = False
        for row in self.store.artifacts(self.cid):
            if row["label"] in ("decrypted", "candidate_plaintext"):
                continue  # already an output of a solve
            info = self.info(row)
            for name in self.names:
                module = self.modules[name]
                if "assisted" not in module.phases:
                    continue
                sig = (name, row["id"], keysig)
                if sig in self.assisted_done:
                    continue
                self.assisted_done.add(sig)
                before = len(self.queue)
                self.dispatch(name, module, info, "assisted")
                ran = ran or len(self.queue) > before
        return ran

    # ------------------------------------------------------------ summary --
    def summary(self, originals: List[Dict]) -> Dict:
        st = self.store
        ch = st.challenge(self.cid)
        src = Path(ch["source_path"])
        unchanged = True
        for f in originals:
            p = src / f["rel_path"] if src.is_dir() else src
            try:
                if sha256_file(p) != f["source_sha256"]:
                    unchanged = False
            except OSError:
                unchanged = False
        jobs = st.jobs(self.cid)
        considered = [n for n in self.names if self.modules[n].core or
                      any(j["module"] == n and j["status"] != "not_applicable" for j in jobs)]
        failed = sorted({j["module"] for j in jobs if j["status"] in ("error", "timeout")})
        arts = st.artifacts(self.cid)
        roots = [a for a in arts if a["origin"] == "original"]
        archives = [a for a in roots if a["detected_type"] in ("Zip archive", "Tar archive", "Gzip data",
                                                                 "7-Zip archive", "RAR archive", "Bzip2 data", "XZ data")]
        return {
            "files": len(roots), "bytes": sum(a["size"] for a in roots), "archives": len(archives),
            "derived": len(arts) - len(roots),
            "modules": considered, "modules_complete": len([m for m in considered if m not in failed]),
            "modules_failed": failed, "jobs": len(jobs),
            "elapsed_s": round(time.monotonic() - self.started, 2),
            "originals_unchanged": unchanged, "isolation": self.isolation,
            "network_isolated": network_isolated(),
        }


def network_isolated() -> bool:
    """True only when the OS shows no network interface but loopback (Linux)."""
    try:
        return set(os.listdir("/sys/class/net")) <= {"lo"}
    except OSError:
        return False


def new_challenge(store: Store, path: str, scope: Optional[Scope] = None, name: Optional[str] = None) -> int:
    scope = scope or Scope()
    p = Path(path).expanduser()
    if p.is_symlink():
        raise UnsafePath("submitted path is a symbolic link")
    p = p.resolve()
    if not p.exists():
        raise FileNotFoundError(path)
    data = asdict(scope)
    data["run_scripts"] = False  # never enabled in 1.0
    return store.add_challenge(name or p.name, str(p), data)

"""SQLite persistence for challenges, artifacts, jobs, findings and lineage."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from .models import Finding

SCHEMA = """
CREATE TABLE IF NOT EXISTS challenges (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    source_path TEXT NOT NULL,
    scope TEXT NOT NULL,
    status TEXT NOT NULL,
    created REAL NOT NULL,
    started REAL,
    finished REAL,
    summary TEXT NOT NULL DEFAULT '{}',
    error TEXT
);
CREATE TABLE IF NOT EXISTS artifacts (
    id INTEGER PRIMARY KEY,
    challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
    rel_path TEXT NOT NULL,
    display_path TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    source_sha256 TEXT,
    mode TEXT,
    mtime REAL,
    detected_type TEXT NOT NULL DEFAULT '',
    mime TEXT NOT NULL DEFAULT '',
    is_text INTEGER NOT NULL DEFAULT 0,
    entropy REAL NOT NULL DEFAULT 0,
    ext_mismatch INTEGER NOT NULL DEFAULT 0,
    parent_id INTEGER REFERENCES artifacts(id),
    parent_finding_id INTEGER,
    transformation TEXT NOT NULL DEFAULT '',
    label TEXT NOT NULL DEFAULT 'original',
    depth INTEGER NOT NULL DEFAULT 0,
    archive_depth INTEGER NOT NULL DEFAULT 0,
    origin TEXT NOT NULL DEFAULT 'original'
);
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY,
    challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
    artifact_id INTEGER REFERENCES artifacts(id),
    module TEXT NOT NULL,
    version TEXT NOT NULL,
    phase TEXT NOT NULL DEFAULT 'analyse',
    status TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    started REAL,
    finished REAL,
    error TEXT,
    resources TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
    job_id INTEGER REFERENCES jobs(id),
    artifact_id INTEGER REFERENCES artifacts(id),
    module TEXT NOT NULL,
    module_version TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT NOT NULL,
    label TEXT NOT NULL,
    confidence REAL NOT NULL,
    data TEXT NOT NULL DEFAULT '{}',
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS facts (
    id INTEGER PRIMARY KEY,
    challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
    artifact_id INTEGER REFERENCES artifacts(id),
    module TEXT NOT NULL,
    kind TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS links (
    id INTEGER PRIMARY KEY,
    challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
    from_artifact INTEGER REFERENCES artifacts(id),
    to_artifact INTEGER REFERENCES artifacts(id),
    relation TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT NOT NULL,
    confidence REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS candidates (
    id INTEGER PRIMARY KEY,
    challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
    value TEXT NOT NULL,
    artifact_id INTEGER REFERENCES artifacts(id),
    finding_id INTEGER,
    pattern TEXT NOT NULL,
    state TEXT NOT NULL,
    line INTEGER,
    UNIQUE (challenge_id, value)
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    challenge_id INTEGER REFERENCES challenges(id) ON DELETE CASCADE,
    at REAL NOT NULL,
    kind TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_art_ch ON artifacts(challenge_id);
CREATE INDEX IF NOT EXISTS ix_find_ch ON findings(challenge_id);
CREATE INDEX IF NOT EXISTS ix_job_ch ON jobs(challenge_id);
CREATE INDEX IF NOT EXISTS ix_fact_ch ON facts(challenge_id);
"""

JSON_COLS = {"scope", "summary", "evidence", "data", "resources"}


def _row(r: sqlite3.Row) -> Dict[str, Any]:
    d = dict(r)
    for k in JSON_COLS & d.keys():
        d[k] = json.loads(d[k]) if d[k] else {}
    for k in ("is_text", "ext_mismatch"):
        if k in d:
            d[k] = bool(d[k])
    return d


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._lock = threading.RLock()
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)

    # -- generic helpers -------------------------------------------------
    def _insert(self, table: str, values: Dict[str, Any]) -> int:
        cols = list(values)
        vals = [json.dumps(v) if k in JSON_COLS else v for k, v in values.items()]
        sql = f"INSERT INTO {table} ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})"
        with self._lock:
            return self.db.execute(sql, vals).lastrowid

    def _update(self, table: str, id_: int, values: Dict[str, Any]) -> None:
        sets = ",".join(f"{k}=?" for k in values)
        vals = [json.dumps(v) if k in JSON_COLS else v for k, v in values.items()]
        with self._lock:
            self.db.execute(f"UPDATE {table} SET {sets} WHERE id=?", vals + [id_])

    def _all(self, sql: str, args=()) -> List[Dict[str, Any]]:
        with self._lock:
            return [_row(r) for r in self.db.execute(sql, args).fetchall()]

    def _one(self, sql: str, args=()) -> Optional[Dict[str, Any]]:
        rows = self._all(sql, args)
        return rows[0] if rows else None

    # -- challenges ------------------------------------------------------
    def add_challenge(self, name: str, source_path: str, scope: Dict) -> int:
        return self._insert("challenges", {"name": name, "source_path": source_path, "scope": scope,
                                           "status": "queued", "created": time.time()})

    def update_challenge(self, cid: int, **values) -> None:
        self._update("challenges", cid, values)

    def challenge(self, cid: int) -> Optional[Dict]:
        return self._one("SELECT * FROM challenges WHERE id=?", (cid,))

    def challenges(self) -> List[Dict]:
        return self._all("SELECT * FROM challenges ORDER BY id DESC")

    def delete_challenge(self, cid: int) -> None:
        with self._lock:
            for t in ("candidates", "links", "facts", "findings", "jobs", "events"):
                self.db.execute(f"DELETE FROM {t} WHERE challenge_id=?", (cid,))
            self.db.execute("UPDATE artifacts SET parent_id=NULL WHERE challenge_id=?", (cid,))
            self.db.execute("DELETE FROM artifacts WHERE challenge_id=?", (cid,))
            self.db.execute("DELETE FROM challenges WHERE id=?", (cid,))

    # -- artifacts -------------------------------------------------------
    def add_artifact(self, **values) -> int:
        return self._insert("artifacts", values)

    def update_artifact(self, aid: int, **values) -> None:
        if values:
            self._update("artifacts", aid, values)

    def artifact(self, aid: int) -> Optional[Dict]:
        return self._one("SELECT * FROM artifacts WHERE id=?", (aid,))

    def artifacts(self, cid: int) -> List[Dict]:
        return self._all("SELECT * FROM artifacts WHERE challenge_id=? ORDER BY id", (cid,))

    def artifact_by_hash(self, cid: int, sha: str) -> Optional[Dict]:
        return self._one("SELECT * FROM artifacts WHERE challenge_id=? AND sha256=? ORDER BY id LIMIT 1", (cid, sha))

    # -- jobs ------------------------------------------------------------
    def add_job(self, **values) -> int:
        return self._insert("jobs", values)

    def update_job(self, jid: int, **values) -> None:
        self._update("jobs", jid, values)

    def jobs(self, cid: int) -> List[Dict]:
        return self._all("SELECT * FROM jobs WHERE challenge_id=? ORDER BY id", (cid,))

    # -- findings, facts, links, candidates ------------------------------
    def add_finding(self, cid: int, job_id: Optional[int], artifact_id: Optional[int], module: str,
                    version: str, f: Finding) -> int:
        return self._insert("findings", {
            "challenge_id": cid, "job_id": job_id, "artifact_id": artifact_id, "module": module,
            "module_version": version, "rule": f.rule, "severity": f.severity, "title": f.title,
            "description": f.description, "evidence": [asdict(e) for e in f.evidence],
            "label": f.label, "confidence": round(float(f.confidence), 2), "data": f.data,
            "created": time.time()})

    def findings(self, cid: int) -> List[Dict]:
        return self._all("SELECT * FROM findings WHERE challenge_id=? ORDER BY id", (cid,))

    def add_fact(self, cid: int, artifact_id: Optional[int], module: str, fact: Dict) -> int:
        return self._insert("facts", {"challenge_id": cid, "artifact_id": artifact_id, "module": module,
                                      "kind": fact.get("kind", "unknown"), "data": fact})

    def facts(self, cid: int, kind: Optional[str] = None) -> List[Dict]:
        if kind:
            return self._all("SELECT * FROM facts WHERE challenge_id=? AND kind=? ORDER BY id", (cid, kind))
        return self._all("SELECT * FROM facts WHERE challenge_id=? ORDER BY id", (cid,))

    def add_link(self, cid: int, from_artifact, to_artifact, relation: str, description: str,
                 evidence: List[Dict], confidence: float) -> int:
        return self._insert("links", {"challenge_id": cid, "from_artifact": from_artifact,
                                      "to_artifact": to_artifact, "relation": relation,
                                      "description": description, "evidence": evidence,
                                      "confidence": round(confidence, 2)})

    def links(self, cid: int) -> List[Dict]:
        return self._all("SELECT * FROM links WHERE challenge_id=? ORDER BY id", (cid,))

    def add_candidate(self, cid: int, value: str, artifact_id, finding_id, pattern: str, state: str,
                      line: Optional[int]) -> Optional[int]:
        with self._lock:
            cur = self.db.execute(
                "INSERT OR IGNORE INTO candidates (challenge_id,value,artifact_id,finding_id,pattern,state,line)"
                " VALUES (?,?,?,?,?,?,?)", (cid, value, artifact_id, finding_id, pattern, state, line))
            return cur.lastrowid if cur.rowcount else None

    def candidates(self, cid: int) -> List[Dict]:
        return self._all("SELECT * FROM candidates WHERE challenge_id=? ORDER BY id", (cid,))

    def event(self, cid: Optional[int], kind: str, message: str) -> None:
        self._insert("events", {"challenge_id": cid, "at": time.time(), "kind": kind, "message": message})

    def events(self, cid: int) -> List[Dict]:
        return self._all("SELECT * FROM events WHERE challenge_id=? ORDER BY id", (cid,))

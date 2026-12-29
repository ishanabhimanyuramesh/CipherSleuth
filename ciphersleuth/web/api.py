"""Local web API and UI. Binds to 127.0.0.1 and requires a per-session token."""
from __future__ import annotations

import json
import os
import secrets
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from .. import __version__, config, report, writeups
from ..models import Scope
from ..modules.identify import ARCHIVE_TYPES, detect_binary, text_subtype
from ..orchestrator import Investigation, network_isolated, new_challenge
from ..scoring import printable_ratio
from ..store import Store
from ..workspace import Workspace, safe_name

STATIC = Path(__file__).parent / "static"
CORE_MODULES = 7


def quick_type(path: Path) -> str:
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError:
        return "unreadable"
    b = detect_binary(head[:512])
    if b:
        return b[0]
    if not head:
        return "Empty file"
    if printable_ratio(head) > 0.95:
        try:
            return text_subtype(head.decode("utf-8", "replace"), os.path.splitext(path.name)[1].lower())[0]
        except Exception:
            return "Text"
    return "Binary data"


def create_app(store: Optional[Store] = None, token: Optional[str] = None, isolation: str = "process") -> FastAPI:
    store = store or Store(config.home() / "ciphersleuth.db")
    token = token or secrets.token_urlsafe(24)
    root = config.browse_root()
    uploads = config.home() / "uploads"
    pool = ThreadPoolExecutor(max_workers=1)
    running = {}
    lock = threading.Lock()

    app = FastAPI(title="CipherSleuth", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.token = token
    app.state.store = store

    def allowed_path(p: str) -> Path:
        if not p:
            raise HTTPException(400, "path required")
        cand = Path(p).expanduser()
        if not cand.is_absolute():
            cand = root / cand
        if cand.is_symlink():
            raise HTTPException(400, "symbolic links are not accepted")
        cand = cand.resolve()
        for base in (root, uploads.resolve()):
            if cand == base or base in cand.parents:
                if not cand.exists():
                    raise HTTPException(404, "path not found")
                return cand
        raise HTTPException(403, f"path must be inside {root}")

    @app.middleware("http")
    async def guard(request: Request, call_next):
        host = request.headers.get("host", "").split(":")[0]
        if host not in ("127.0.0.1", "localhost", "testserver"):
            return JSONResponse({"detail": "host not allowed"}, status_code=403)
        origin = request.headers.get("origin")
        if origin and origin.split("://", 1)[-1].split(":")[0] not in ("127.0.0.1", "localhost", "testserver"):
            return JSONResponse({"detail": "origin not allowed"}, status_code=403)
        if request.url.path.startswith("/api/") and \
                not secrets.compare_digest(request.headers.get("x-cipherSleuth-token", ""), token):
            return JSONResponse({"detail": "missing or invalid session token"}, status_code=401)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    def page(name: str) -> HTMLResponse:
        html = (STATIC / name).read_text().replace("{{TOKEN}}", token).replace("{{VERSION}}", __version__)
        return HTMLResponse(html)

    @app.get("/", response_class=HTMLResponse)
    def index():
        return page("index.html")

    @app.get("/results/{cid}", response_class=HTMLResponse)
    def results(cid: int):
        return page("results.html")

    app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")

    @app.get("/api/info")
    def info():
        return {"version": __version__, "root": str(root), "network_isolated": network_isolated(),
                "core_modules": CORE_MODULES, "max_upload_mb": config.MAX_UPLOAD_BYTES >> 20}

    @app.get("/api/browse")
    def browse(path: str = ""):
        target = allowed_path(path or str(root))
        if not target.is_dir():
            raise HTTPException(400, "not a folder")
        entries = []
        for e in sorted(target.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))[:500]:
            if e.name.startswith(".") or e.is_symlink():
                continue
            entries.append({"name": e.name, "dir": e.is_dir(), "path": str(e)})
        parent = str(target.parent) if target != root else None
        return {"path": str(target), "parent": parent, "entries": entries}

    @app.post("/api/preview")
    def preview(body: dict = Body(...)):
        target = allowed_path(body.get("path", ""))
        files = []
        total = 0
        if target.is_file():
            items = [target]
            base = target.parent
        else:
            items = []
            for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
                dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d != "__pycache__")
                for fn in sorted(filenames):
                    items.append(Path(dirpath) / fn)
                if len(items) > config.MAX_INPUT_FILES:
                    break
            base = target
        archives = 0
        for p in items:
            if p.is_symlink() or not p.is_file():
                continue
            size = p.stat().st_size
            total += size
            typ = quick_type(p)
            archives += typ in ARCHIVE_TYPES
            if len(files) < 200:
                files.append({"name": str(p.relative_to(base)), "size": size, "type": typ})
        return {"path": str(target), "count": len(items), "archives": archives, "bytes": total, "files": files,
                "truncated": len(items) > len(files)}

    @app.post("/api/uploads")
    async def upload(request: Request, name: str):
        data = bytearray()
        async for chunk in request.stream():
            data += chunk
            if len(data) > config.MAX_UPLOAD_BYTES:
                raise HTTPException(413, "upload too large")
        folder = uploads / uuid.uuid4().hex
        folder.mkdir(parents=True)
        dest = folder / safe_name(name)
        dest.write_bytes(bytes(data))
        return {"path": str(dest), "size": len(data)}

    def start(path: Path, scope: Scope, name: Optional[str] = None) -> int:
        cid = new_challenge(store, str(path), scope, name)

        def job():
            try:
                Investigation(store, cid, isolation=isolation).run()
            except Exception:
                pass  # recorded on the challenge by the orchestrator
            finally:
                with lock:
                    running.pop(cid, None)
        with lock:
            running[cid] = pool.submit(job)
        return cid

    def parse_scope(raw: dict) -> Scope:
        import re
        pattern = (raw.get("flag_pattern") or "").strip() or None
        if pattern:
            try:
                re.compile(pattern)
            except re.error as e:
                raise HTTPException(400, f"invalid flag pattern: {e}")
        sha = (raw.get("flag_sha256") or "").strip().lower() or None
        if sha and not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise HTTPException(400, "flag SHA-256 must be 64 hex characters")
        return Scope(static_analysis=True, extract_archives=bool(raw.get("extract_archives", True)),
                     run_scripts=False, flag_pattern=pattern, flag_sha256=sha)

    @app.post("/api/challenges")
    def create(body: dict = Body(...)):
        target = allowed_path(body.get("path", ""))
        cid = start(target, parse_scope(body.get("scope") or {}), body.get("name"))
        return {"id": cid}

    @app.get("/api/challenges")
    def list_challenges():
        return [{k: c[k] for k in ("id", "name", "status", "created", "summary")} for c in store.challenges()]

    @app.get("/api/challenges/{cid}")
    def get_challenge(cid: int):
        if not store.challenge(cid):
            raise HTTPException(404, "no such challenge")
        rep = report.build(store, cid)
        rep["network_isolated"] = network_isolated()
        return JSONResponse(json.loads(json.dumps(rep, default=str)))

    @app.post("/api/challenges/{cid}/rerun")
    def rerun(cid: int, body: dict = Body(default={})):
        ch = store.challenge(cid)
        if not ch:
            raise HTTPException(404, "no such challenge")
        scope = parse_scope({**ch["scope"], **(body.get("scope") or {})})
        return {"id": start(allowed_path(ch["source_path"]), scope, ch["name"])}

    @app.get("/api/challenges/{cid}/report")
    def export(cid: int, format: str = "json", redact: bool = False):
        if not store.challenge(cid):
            raise HTTPException(404, "no such challenge")
        rep = report.build(store, cid, redact=redact)
        name = safe_name(rep["challenge"]["name"])
        if format == "md":
            body, mime, ext = report.markdown(rep), "text/markdown", "md"
        elif format == "html":
            body, mime, ext = report.to_html(rep), "text/html", "html"
        elif format == "json":
            body, mime, ext = json.dumps(rep, indent=2, default=str), "application/json", "json"
        elif format == "story":
            body, mime, ext = writeups.beginner_html(rep), "text/html", "walkthrough.html"
        elif format == "technical":
            body, mime, ext = writeups.technical_html(rep), "text/html", "technical.html"
        else:
            raise HTTPException(400, "format must be json, md, html, story or technical")
        return Response(body, media_type=mime,
                        headers={"Content-Disposition": f'attachment; filename="{name}-report.{ext}"'})

    @app.delete("/api/challenges/{cid}")
    def delete(cid: int):
        if not store.challenge(cid):
            raise HTTPException(404, "no such challenge")
        with lock:
            if cid in running:
                raise HTTPException(409, "investigation still running")
        Workspace(config.home() / "workspaces" / str(cid)).remove()
        store.delete_challenge(cid)
        return {"deleted": cid}

    return app


def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    import uvicorn
    if host not in ("127.0.0.1", "localhost"):
        raise SystemExit("CipherSleuth only serves on 127.0.0.1")
    app = create_app()
    print(f"CipherSleuth {__version__} on http://{host}:{port}/  (folder root: {config.browse_root()})")
    uvicorn.run(app, host=host, port=port, log_level="warning")

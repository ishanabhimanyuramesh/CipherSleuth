"""Web API: token, host checks, path confinement and the investigation flow."""
from __future__ import annotations

import shutil
import time

import pytest
from fastapi.testclient import TestClient

from tests.conftest import SAMPLES


@pytest.fixture
def client(home, tmp_path, monkeypatch):
    root = tmp_path / "root"
    shutil.copytree(SAMPLES, root / "samples")
    monkeypatch.setenv("CIPHERSLEUTH_ROOT", str(root))
    from ciphersleuth.web.api import create_app
    app = create_app(token="t0k", isolation="inline")
    c = TestClient(app)
    c.headers["X-CipherSleuth-Token"] = "t0k"
    c.root = root
    return c


def test_token_required(client):
    r = client.get("/api/info", headers={"X-CipherSleuth-Token": "wrong"})
    assert r.status_code == 401


def test_foreign_host_and_origin_rejected(client):
    assert client.get("/api/info", headers={"Host": "evil.example"}).status_code == 403
    assert client.get("/api/info", headers={"Origin": "https://evil.example"}).status_code == 403


def test_pages_have_csp_and_token(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "script-src 'self'" in r.headers["content-security-policy"]
    assert 'content="t0k"' in r.text


def test_path_outside_root_refused(client):
    assert client.post("/api/preview", json={"path": "/usr"}).status_code == 403
    assert client.post("/api/preview", json={"path": "/etc"}).status_code in (400, 403)
    assert client.post("/api/preview", json={"path": "samples/../../.."}).status_code == 403


def test_preview_and_full_flow(client):
    pv = client.post("/api/preview", json={"path": "samples/ecdsa-lcg"}).json()
    assert pv["count"] == 2 and pv["archives"] == 0
    assert {f["name"]: f["type"] for f in pv["files"]} == {"chall.py": "Python source", "output.txt": "ASCII text"}
    cid = client.post("/api/challenges", json={"path": "samples/ecdsa-lcg", "scope": {}}).json()["id"]
    for _ in range(100):
        data = client.get(f"/api/challenges/{cid}").json()
        if data["challenge"]["status"] in ("complete", "failed"):
            break
        time.sleep(0.1)
    assert data["challenge"]["status"] == "complete"
    assert [f["rule"] for f in data["findings"]] == ["weak_rng_nonce", "key_from_secret", "python_repr"]
    md = client.get(f"/api/challenges/{cid}/report?format=md")
    assert md.status_code == 200 and "attachment" in md.headers["content-disposition"]
    assert client.delete(f"/api/challenges/{cid}").status_code == 200
    assert client.get(f"/api/challenges/{cid}").status_code == 404


def test_invalid_scope_rejected(client):
    r = client.post("/api/challenges", json={"path": "samples/ecdsa-lcg", "scope": {"flag_pattern": "("}})
    assert r.status_code == 400
    r = client.post("/api/challenges", json={"path": "samples/ecdsa-lcg", "scope": {"flag_sha256": "abc"}})
    assert r.status_code == 400


def test_upload(client):
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("flag.txt", "flag{uploaded}")
    r = client.post("/api/uploads?name=../../x.zip", content=buf.getvalue(),
                    headers={"Content-Type": "application/octet-stream"})
    assert r.status_code == 200
    path = r.json()["path"]
    assert path.endswith("/x.zip") and ".." not in path
    pv = client.post("/api/preview", json={"path": path}).json()
    assert pv["archives"] == 1

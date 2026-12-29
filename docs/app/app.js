"use strict";
const $ = (id) => document.getElementById(id);
let pyodide = null;
let writeups = { beginner: "", technical: "" };

function status(msg, spinning = true) {
  $("status-text").textContent = msg;
  document.querySelector("#status .spin").style.visibility = spinning ? "visible" : "hidden";
}
function showError(e) {
  const box = $("error");
  box.textContent = typeof e === "string" ? e : (e && e.stack) || String(e);
  box.classList.remove("hidden");
}

const PY_SETUP = `
import os, json
os.environ.setdefault("CIPHERSLEUTH_HOME", "/home/pyodide/cshome")

def cs_solve(workdir):
    try:
        from ciphersleuth import config, report, writeups
        from ciphersleuth.models import Scope
        from ciphersleuth.orchestrator import Investigation, new_challenge
        from ciphersleuth.store import Store
        store = Store(config.home() / "cs.db")
        cid = new_challenge(store, workdir, Scope())
        Investigation(store, cid, isolation="inline").run()
        rep = report.build(store, cid)
        out = {
            "ok": True,
            "solved": writeups.is_solved(rep),
            "candidates": [{"state": c["state"], "value": c["value"]} for c in rep["candidates"]],
            "findings": [{"severity": f["severity"], "title": f["title"], "rule": f["rule"],
                          "label": f["label"], "confidence": float(f["confidence"]),
                          "description": f.get("description", ""),
                          "attack": (f.get("data") or {}).get("attack"),
                          "interactive": bool((f.get("data") or {}).get("interactive"))}
                         for f in rep["findings"]],
            "recovered": [
                {"title": f["title"], "rule": f["rule"],
                 "value": next((e["excerpt"] for e in f.get("evidence", [])
                                if e.get("path") == "recovered"), None)}
                for f in rep["findings"]
                if f.get("label") in ("decrypted", "candidate_plaintext")
            ],
            "summary": rep["challenge"].get("summary") or {},
        }
        if out["solved"]:
            out["beginner"] = writeups.beginner_html(rep)
            out["technical"] = writeups.technical_html(rep)
        return json.dumps(out)
    except Exception:
        import traceback
        return json.dumps({"ok": False, "error": traceback.format_exc()[-3000:]})
`;

async function boot() {
  try {
    status("Loading the Python runtime (Pyodide, ~10 MB)…");
    pyodide = await loadPyodide();
    status("Loading math & crypto packages (mpmath, pycryptodome, sqlite3)…");
    await pyodide.loadPackage(["micropip", "mpmath", "pycryptodome", "sqlite3"]);
    status("Installing the CipherSleuth engine…");
    // Install inside Python so deps=False is honored (we bring crypto/math via
    // loadPackage and never want fastapi/uvicorn/pydantic pulled in).
    await pyodide.runPythonAsync(`
import micropip
await micropip.install("./ciphersleuth-0.1.0-py3-none-any.whl", deps=False)
`);
    await pyodide.runPythonAsync(PY_SETUP);
    await loadSamples();
    status("Ready — pick a sample and press Investigate.", false);
    $("run").disabled = false;
    $("sample").disabled = false;
    $("upload").disabled = false;
    const auto = new URLSearchParams(location.search).get("run");
    if (auto && SAMPLES.some((s) => s.id === auto)) {
      $("sample").value = auto;
      $("run").click();
    }
  } catch (e) {
    status("Failed to start.", false);
    showError(e);
  }
}

let SAMPLES = [];
async function loadSamples() {
  const manifest = await (await fetch("samples/manifest.json")).json();
  SAMPLES = manifest.samples;
  const sel = $("sample");
  sel.innerHTML = "";
  for (const s of SAMPLES) {
    const o = document.createElement("option");
    o.value = s.id;
    o.textContent = `${s.title}  (${s.tag})`;
    sel.append(o);
  }
}

async function writeFilesToFS(dir, entries) {
  pyodide.FS.mkdirTree(dir);
  for (const { name, bytes } of entries) {
    pyodide.FS.writeFile(`${dir}/${name}`, bytes);
  }
}

async function runInvestigation(entries, label) {
  $("error").classList.add("hidden");
  $("results").classList.add("hidden");
  $("run").disabled = true;
  const t0 = performance.now();
  status(`Investigating “${label}” in your browser…`);
  try {
    const dir = `/work/run_${Date.now()}`;
    await writeFilesToFS(dir, entries);
    const resJson = await pyodide.runPythonAsync(`cs_solve(${JSON.stringify(dir)})`);
    const res = JSON.parse(resJson);
    if (!res.ok) { showError("Engine error:\n\n" + res.error); status("Finished with an error.", false); return; }
    render(res, label, (performance.now() - t0) / 1000);
    status("Ready — pick another sample or upload files.", false);
  } catch (e) {
    showError(e);
    status("Finished with an error.", false);
  } finally {
    $("run").disabled = false;
  }
}

function render(res, label, secs) {
  $("r-title").textContent = `Result — ${label}`;
  const verdict = $("r-verdict");
  const diagnoses = (res.findings || []).filter(x => x.interactive);
  if (res.solved) {
    verdict.innerHTML = `<span class="pill v">solved</span> <span style="color:var(--mut);font-size:14px">plaintext recovered in the browser</span>`;
  } else if (diagnoses.length) {
    verdict.innerHTML = `<span class="pill d">weakness identified</span> <span style="color:var(--mut);font-size:14px">interactive challenge — the flag is served by a protocol, not in the files</span>`;
  } else {
    verdict.innerHTML = `<span class="pill c">no recovery</span> <span style="color:var(--mut);font-size:14px">no plaintext recovered for these inputs</span>`;
  }

  const diag = $("r-diagnosis");
  if (!res.solved && diagnoses.length) {
    let html = `<div class="diag"><h3>How to solve this challenge</h3>`;
    for (const x of diagnoses) {
      html += `<div class="diag-item"><div class="diag-h">${esc(x.title)}` +
              (x.attack ? ` <span class="diag-tag">${esc(x.attack)}</span>` : "") + `</div>` +
              `<p>${esc(x.description)}</p></div>`;
    }
    diag.innerHTML = html + `</div>`;
    diag.classList.remove("hidden");
  } else {
    diag.innerHTML = "";
    diag.classList.add("hidden");
  }

  const vals = $("r-values");
  vals.innerHTML = "";
  const recovered = (res.recovered || []).filter((r) => r.value);
  if (recovered.length) {
    const lab = document.createElement("div");
    lab.className = "vlabel";
    lab.textContent = "Recovered plaintext";
    vals.append(lab);
    for (const r of recovered) {
      const d = document.createElement("div");
      d.className = "big";
      d.textContent = r.value;
      d.title = r.title;
      vals.append(d);
    }
  }
  if (res.candidates.length) {
    const lab = document.createElement("div");
    lab.className = "vlabel";
    lab.textContent = "Flag candidates";
    vals.append(lab);
  }
  for (const c of res.candidates) {
    const d = document.createElement("div");
    d.className = "big" + (c.state === "verified" ? "" : " cand");
    d.textContent = c.value;
    vals.append(d);
  }

  const s = res.summary || {};
  $("r-summary").textContent =
    `${s.files || 0} file(s) · ${s.derived || 0} derived artifact(s) · ` +
    `${(s.modules_complete || 0)}/${(s.modules || []).length} modules · ` +
    `engine ${s.elapsed_s ?? "?"}s · wall ${secs.toFixed(1)}s`;

  const f = $("r-findings");
  if (res.findings.length) {
    let html = "<table><tr><th>Severity</th><th>Finding</th><th>Rule</th><th>Label</th><th>Conf.</th></tr>";
    for (const x of res.findings) {
      html += `<tr><td>${esc(x.severity)}</td><td>${esc(x.title)}</td><td><code>${esc(x.rule)}</code></td>` +
              `<td>${esc(x.label)}</td><td>${x.confidence.toFixed(2)}</td></tr>`;
    }
    f.innerHTML = html + "</table>";
  } else {
    f.innerHTML = "<p style='color:var(--mut)'>No findings.</p>";
  }

  const wu = $("r-writeups");
  if (res.solved && res.beginner) {
    writeups = { beginner: res.beginner, technical: res.technical };
    wu.classList.remove("hidden");
    selectTab("beginner");
  } else {
    wu.classList.add("hidden");
  }
  $("results").classList.remove("hidden");
  $("results").scrollIntoView({ behavior: "smooth", block: "start" });
}

function selectTab(which) {
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.w === which));
  $("r-frame").srcdoc = writeups[which] || "";
}
function esc(s) { const d = document.createElement("div"); d.textContent = s == null ? "" : String(s); return d.innerHTML; }

// --- wire up UI ---
$("run").addEventListener("click", async () => {
  const id = $("sample").value;
  const s = SAMPLES.find((x) => x.id === id);
  if (!s) return;
  const entries = [];
  for (const name of s.files) {
    const bytes = new Uint8Array(await (await fetch(`samples/${id}/${name}`)).arrayBuffer());
    entries.push({ name, bytes });
  }
  runInvestigation(entries, s.title);
});

$("upload").addEventListener("change", async () => {
  const files = [...$("upload").files];
  if (!files.length) return;
  const entries = [];
  for (const file of files) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    entries.push({ name: file.name.replace(/[^\w.\-]+/g, "_"), bytes });
  }
  runInvestigation(entries, files.length === 1 ? files[0].name : `${files.length} uploaded files`);
});

document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => selectTab(t.dataset.w)));

boot();

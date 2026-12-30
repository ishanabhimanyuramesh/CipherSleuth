"use strict";
const $ = (id) => document.getElementById(id);
let pyodide = null;
let writeups = { beginner: "", technical: "" };

function status(msg, spinning = true) {
  $("status-text").textContent = msg;
  const ind = $("status").firstElementChild;
  if (ind) ind.className = spinning ? "spin" : "dot-ok";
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
    $("drop").classList.remove("disabled");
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
  $("r-title").textContent = label;
  const verdict = $("r-verdict");
  const diagnoses = (res.findings || []).filter(x => x.interactive);
  if (res.solved) {
    verdict.innerHTML = `<span class="pill v">solved</span><span class="vtext">Plaintext recovered in the browser</span>`;
  } else if (diagnoses.length) {
    verdict.innerHTML = `<span class="pill d">weakness identified</span><span class="vtext">Interactive challenge — the flag is served by a protocol, not in the files</span>`;
  } else {
    verdict.innerHTML = `<span class="pill c">no recovery</span><span class="vtext">No plaintext recovered for these inputs</span>`;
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
  let vi = 0;
  const addLabel = (t) => { const l = document.createElement("div"); l.className = "vlabel"; l.textContent = t; vals.append(l); };
  const addValue = (text, cand, title) => {
    const wrap = document.createElement("div");
    wrap.className = "bigwrap";
    const d = document.createElement("div");
    d.className = "big" + (cand ? " cand" : "");
    d.textContent = text;
    d.style.animationDelay = (vi++ * 70) + "ms";
    if (title) d.title = title;
    const btn = document.createElement("button");
    btn.className = "copy";
    btn.type = "button";
    btn.textContent = "Copy";
    btn.addEventListener("click", () => copyText(text, btn));
    wrap.append(d, btn);
    vals.append(wrap);
  };
  const recovered = (res.recovered || []).filter((r) => r.value);
  if (recovered.length) {
    addLabel("Recovered plaintext");
    for (const r of recovered) addValue(r.value, false, r.title);
  }
  if (res.candidates.length) {
    addLabel("Flag candidates");
    for (const c of res.candidates) addValue(c.value, c.state !== "verified");
  }

  const s = res.summary || {};
  const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
  const parts = [
    plural(s.files || 0, "file"),
    plural(s.derived || 0, "derived artifact"),
    `${s.modules_complete || 0}/${(s.modules || []).length} modules`,
    `engine ${s.elapsed_s ?? "?"}s`,
    `wall ${secs.toFixed(1)}s`,
  ];
  const sum = $("r-summary");
  sum.innerHTML = "";
  parts.forEach((p, i) => {
    if (i) { const d = document.createElement("span"); d.className = "sdot"; sum.append(d); }
    const span = document.createElement("span"); span.textContent = p; sum.append(span);
  });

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
  const panel = $("results");
  panel.classList.remove("hidden", "reveal");
  void panel.offsetWidth;            // reflow so the animation replays each run
  panel.classList.add("reveal");
  panel.scrollIntoView({ behavior: "smooth", block: "start" });
}

function copyText(text, btn) {
  const done = () => { btn.classList.add("done"); btn.textContent = "Copied"; setTimeout(() => { btn.classList.remove("done"); btn.textContent = "Copy"; }, 1400); };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done, () => fallbackCopy(text, done));
  } else { fallbackCopy(text, done); }
}
function fallbackCopy(text, done) {
  const ta = document.createElement("textarea");
  ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
  document.body.append(ta); ta.select();
  try { document.execCommand("copy"); done(); } catch (e) {}
  ta.remove();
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

async function processFiles(fileList) {
  const files = [...fileList];
  if (!files.length) return;
  const sub = $("drop-sub");
  sub.textContent = files.length === 1 ? files[0].name : `${files.length} files selected`;
  const entries = [];
  for (const file of files) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    entries.push({ name: file.name.replace(/[^\w.\-]+/g, "_"), bytes });
  }
  runInvestigation(entries, files.length === 1 ? files[0].name : `${files.length} uploaded files`);
}

function dropReady() { return !$("upload").disabled; }

(function wireDropzone() {
  const drop = $("drop");
  const input = $("upload");
  input.addEventListener("change", () => processFiles(input.files));
  drop.addEventListener("click", () => { if (dropReady()) input.click(); });
  drop.addEventListener("keydown", (e) => {
    if ((e.key === "Enter" || e.key === " ") && dropReady()) { e.preventDefault(); input.click(); }
  });
  let depth = 0;
  const show = (on) => drop.classList.toggle("drag", on && dropReady());
  ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => {
    e.preventDefault(); if (ev === "dragenter") depth++; show(true);
  }));
  drop.addEventListener("dragleave", () => { if (--depth <= 0) { depth = 0; show(false); } });
  drop.addEventListener("drop", (e) => {
    e.preventDefault(); depth = 0; show(false);
    if (dropReady() && e.dataTransfer && e.dataTransfer.files.length) processFiles(e.dataTransfer.files);
  });
  // block the page from navigating away if a file is dropped outside the zone
  window.addEventListener("dragover", (e) => e.preventDefault());
  window.addEventListener("drop", (e) => e.preventDefault());
})();

document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => selectTab(t.dataset.w)));

/* ---- decorative mosaic motif ---- */
function mulberry32(seed) {
  return function () {
    seed |= 0; seed = (seed + 0x6D2B79F5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const MOSAIC = [  // [color, weight]
  ["#1d2746", 7], ["#141b33", 4], ["#3a56a8", 5], ["#c3d0ea", 5],
  ["#c4932f", 4], ["#e6d3a1", 3], ["#2d7d6e", 3], ["#cfe3d6", 3], ["#eed3cd", 2],
];
function pickColor(r) {
  const total = MOSAIC.reduce((a, [, w]) => a + w, 0);
  let x = r * total;
  for (const [c, w] of MOSAIC) { if ((x -= w) <= 0) return c; }
  return MOSAIC[0][0];
}
function mosaicSVG(cx, cy, a0, a1, seed) {
  const S = 440, rnd = mulberry32(seed);
  const rings = [];
  for (let r = 150; r <= 445; r += 27) rings.push(r);
  let cells = "";
  const rad = (d) => d * Math.PI / 180;
  for (const r of rings) {
    const step = 27, arc = r * (rad(a1) - rad(a0));
    const n = Math.max(2, Math.round(arc / step));
    for (let k = 0; k <= n; k++) {
      if (rnd() < 0.12) continue;                 // organic gaps
      const th = rad(a0) + (rad(a1) - rad(a0)) * (k / n);
      const x = cx + r * Math.cos(th), y = cy + r * Math.sin(th);
      const s = 18.5, col = pickColor(rnd());
      const deg = th * 180 / Math.PI;
      cells += `<rect x="${(x - s / 2).toFixed(1)}" y="${(y - s / 2).toFixed(1)}" width="${s}" height="${s}" rx="3" fill="${col}" transform="rotate(${deg.toFixed(1)} ${x.toFixed(1)} ${y.toFixed(1)})"/>`;
    }
  }
  return `<svg viewBox="0 0 ${S} ${S}" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">${cells}</svg>`;
}
function paintDeco() {
  const specs = {
    "deco-tr": [440, 0, 90, 180, 101],
    "deco-bl": [0, 440, 270, 360, 202],
    "deco-tl": [0, 0, 0, 90, 303],
    "deco-br": [440, 440, 180, 270, 404],
  };
  for (const [id, [cx, cy, a0, a1, seed]] of Object.entries(specs)) {
    const el = document.getElementById(id);
    if (el) el.innerHTML = mosaicSVG(cx, cy, a0, a1, seed);
  }
  requestAnimationFrame(() => document.querySelectorAll(".deco").forEach((d) => d.classList.add("in")));
}
paintDeco();

boot();

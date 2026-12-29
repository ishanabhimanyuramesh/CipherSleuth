"use strict";

const $ = (id) => document.getElementById(id);
const CID = Number(location.pathname.split("/").pop());
const SEV = { high: "HIGH", medium: "MEDIUM", low: "LOW", info: "INFO" };
let data = null;

async function load() {
  try {
    data = await api(`/api/challenges/${CID}`);
  } catch (e) {
    $("findings").textContent = e.message;
    return;
  }
  render();
  if (["queued", "running"].includes(data.challenge.status)) setTimeout(load, 1000);
}

function render() {
  const ch = data.challenge;
  const s = ch.summary || {};
  document.title = `CipherSleuth · ${ch.name}`;
  $("ch-name").textContent = ch.name;
  const roots = data.artifacts.filter((a) => a.origin === "original");
  const bytes = roots.reduce((n, a) => n + a.size, 0);
  const archives = s.archives !== undefined ? s.archives : 0;
  $("ch-files").textContent = `${roots.length} files · ${fmtSize(bytes)} · ${archives} archive${archives === 1 ? "" : "s"}`;

  const running = $("running");
  if (ch.status === "complete") {
    $("ch-modules").textContent = `${s.modules_complete} of ${s.modules.length} modules complete · ${s.elapsed_s} s`;
    running.hidden = true;
  } else if (ch.status === "failed") {
    $("ch-modules").textContent = "investigation failed";
    running.hidden = false;
    running.textContent = `Investigation failed: ${ch.error || "unknown error"}`;
  } else {
    const done = data.jobs.filter((j) => j.status !== "running").length;
    $("ch-modules").textContent = `${ch.status}… ${done} jobs finished`;
    running.hidden = false;
    running.textContent = `Investigation ${ch.status}. ${done} jobs finished so far; this page updates automatically.`;
  }

  renderArtifacts();
  renderModules(s);
  renderFlags();
  renderFindings();
  renderCorrelations();
  renderTimeline();
  renderProvenance(s);
}

function renderArtifacts() {
  const box = clear($("artifacts"));
  const byParent = {};
  for (const a of data.artifacts) (byParent[a.parent_id || 0] = byParent[a.parent_id || 0] || []).push(a);
  const worst = {};
  const rank = { high: 0, medium: 1, low: 2, info: 3 };
  for (const f of data.findings) {
    if (worst[f.artifact_id] === undefined || rank[f.severity] < rank[worst[f.artifact_id]]) worst[f.artifact_id] = f.severity;
  }
  const add = (a, level) => {
    const card = el("div", { class: `artifact sev-${worst[a.id] || "none"} ${level ? "derived" : ""}`, style: level ? `margin-left:${Math.min(level, 4) * 12}px` : null },
      el("div", { class: "mono a-name", text: level ? a.rel_path : a.display_path }),
      el("div", { class: "a-meta", text: `${a.detected_type || "pending"} · ${fmtSize(a.size)}` }),
      level ? el("div", { class: "a-meta small", text: a.transformation }) : null,
      a.finding_count ? el("div", { class: "a-meta", text: `${a.finding_count} finding${a.finding_count === 1 ? "" : "s"}` }) : null,
      el("div", { class: "mono a-hash", title: a.sha256, text: `sha256 ${shortHash(a.sha256)}` }));
    box.append(card);
    for (const c of byParent[a.id] || []) add(c, level + 1);
  };
  for (const a of byParent[0] || []) add(a, 0);
}

function renderModules(s) {
  const ul = clear($("modules"));
  const names = s.modules || [...new Set(data.jobs.map((j) => j.module))];
  const failed = new Set(s.modules_failed || []);
  for (const n of names) ul.append(el("li", { class: failed.has(n) ? "failed" : "", text: failed.has(n) ? `${n} (errors)` : n }));
}

function renderFlags() {
  const box = clear($("flag-panel"));
  const c = data.candidates;
  const verified = c.filter((x) => x.state === "verified").length;
  const cand = c.filter((x) => x.state === "candidate").length;
  const leads = data.findings.filter((f) => f.severity === "high" || f.severity === "medium").length;
  const head = el("div", { class: "flag-head" },
    el("div", {},
      el("div", { class: "flag-title", text: c.length ? `${c.length} flag candidate${c.length === 1 ? "" : "s"}` : "No flag candidates" }),
      el("div", { class: "muted", text: c.length
        ? "A pattern match is a candidate, not proof. Supply the flag's SHA-256 to verify."
        : `Pattern search found no match. ${leads} lead${leads === 1 ? "" : "s"} recorded below.` })),
    el("span", { class: "pill mono", text: `${verified} verified · ${cand} candidate` }));
  box.append(head);
  for (const x of c) {
    const chain = el("ol", { class: "chain mono" });
    for (const step of x.chain) {
      chain.append(el("li", {},
        el("span", { text: step.artifact }),
        el("span", { class: "muted", text: step.transformation ? `  ← ${step.transformation}` : "  (original file)" })));
    }
    box.append(el("div", { class: `candidate state-${x.state}` },
      el("div", {}, el("span", { class: `badge ${x.state}`, text: x.state.toUpperCase() }), " ",
        el("code", { class: "flag-value", text: x.value })),
      el("div", { class: "muted small", text: `pattern ${x.pattern}` }),
      chain));
  }
}

function renderFindings() {
  const box = clear($("findings"));
  if (!data.findings.length) {
    box.append(el("div", { class: "box muted", text: data.challenge.status === "complete" ? "No findings." : "Waiting for results…" }));
    return;
  }
  for (const f of data.findings) {
    const code = el("pre", { class: "evidence" });
    const width = Math.max(...f.evidence.map((e) => (e.line ? `${e.path}:${e.line}` : e.path).length));
    code.textContent = f.evidence.map((e) => `${(e.line ? `${e.path}:${e.line}` : e.path).padEnd(width)}  ${e.excerpt}`).join("\n");
    box.append(el("article", { class: `finding sev-${f.severity}` },
      el("h3", {}, el("span", { class: `badge ${f.severity}`, text: SEV[f.severity] || f.severity }), " ", f.title),
      el("p", { text: f.description }),
      code,
      el("div", { class: "meta mono" },
        el("span", { text: `${f.module} v${f.module_version}` }),
        el("span", { text: `rule ${f.rule}` }),
        f.label !== "observation" ? el("span", { text: f.label.replace("_", " ") }) : null,
        el("span", { title: data.confidence_note, text: `confidence ${f.confidence.toFixed(2)}` }))));
  }
}

function renderCorrelations() {
  const links = data.links.filter((l) => l.relation !== "same_content");
  $("correlations-box").hidden = !links.length;
  $("corr-count").textContent = links.length ? `${links.length}` : "";
  const ul = clear($("correlations"));
  for (const l of links) {
    const ev = l.evidence.map((e) => `${e.path}${e.line ? ":" + e.line : ""}  ${e.excerpt}`).join("\n");
    ul.append(el("li", {}, el("div", { text: l.description }),
      el("div", { class: "muted small mono", text: `${l.relation} · confidence ${l.confidence.toFixed(2)}` }),
      ev ? el("pre", { class: "evidence small", text: ev }) : null));
  }
  const notes = data.notes || [];
  $("notes-box").hidden = !notes.length;
  const nl = clear($("notes"));
  for (const n of notes) nl.append(el("li", { text: n }));
}

function renderTimeline() {
  const byId = Object.fromEntries(data.artifacts.map((a) => [a.id, a.display_path]));
  const tb = clear($("timeline"));
  $("tl-count").textContent = `${data.jobs.length} jobs`;
  for (const j of data.jobs) {
    const t = j.started && j.finished ? `${((j.finished - j.started) * 1000).toFixed(0)} ms` : "";
    tb.append(el("tr", { class: `st-${j.status}` },
      el("td", { text: `${j.module} ${j.version}` }), el("td", { text: byId[j.artifact_id] || "" }),
      el("td", { text: j.phase }), el("td", { text: j.status.replace("_", " ") }), el("td", { text: t }),
      el("td", { text: j.error || j.reason })));
  }
}

function renderProvenance(s) {
  const ul = clear($("provenance"));
  const items = [
    `Originals unchanged after analysis: ${s.originals_unchanged === undefined ? "pending" : s.originals_unchanged ? "yes (re-hashed)" : "NO"}`,
    `Module isolation: ${s.isolation === "process" ? "one restricted process per job, killed at its time limit" : s.isolation || "pending"}`,
    `Network isolation: ${data.network_isolated ? "enforced (no interfaces but loopback)" : "not enforced on this machine; modules make no network requests"}`,
    "Supplied scripts executed: none",
    `CipherSleuth ${data.tool.version}; external tools: ${Object.entries(data.tool.external_tools).map(([k, v]) => `${k} (${v})`).join(", ") || "none"}`,
    data.confidence_note,
  ];
  for (const i of items) ul.append(el("li", { text: i }));
  for (const e of data.events.filter((x) => ["limit", "skip", "error"].includes(x.kind))) ul.append(el("li", { class: "warn", text: e.message }));
}

$("export").addEventListener("click", () => { $("export-menu").hidden = !$("export-menu").hidden; });
document.querySelectorAll("#export-menu a").forEach((a) => a.addEventListener("click", async () => {
  $("export-menu").hidden = true;
  const fmt = a.dataset.format;
  const res = await api(`/api/challenges/${CID}/report?format=${fmt}${a.dataset.redact ? "&redact=true" : ""}`);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const ext = { story: "walkthrough.html", technical: "technical.html" }[fmt] || fmt;
  const link = el("a", { href: url, download: `${data.challenge.name}-report.${ext}` });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}));

$("rerun").addEventListener("click", async () => {
  const { id } = await api(`/api/challenges/${CID}/rerun`, { method: "POST", json: {} });
  location.href = `/results/${id}`;
});

$("delete").addEventListener("click", async () => {
  if (!confirm("Delete this investigation, its workspace copy and its records? The original files are not touched.")) return;
  try {
    await api(`/api/challenges/${CID}`, { method: "DELETE" });
    location.href = "/";
  } catch (e) { alert(e.message); }
});

load();

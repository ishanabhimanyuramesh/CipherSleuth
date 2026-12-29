"use strict";

const $ = (id) => document.getElementById(id);
let preview = null;
let info = null;
let browsePath = null;

async function init() {
  info = await api("/api/info");
  $("net-note").textContent = info.network_isolated
    ? "Outbound network is disabled. Originals are hashed and left untouched; all work happens on a copy."
    : "CipherSleuth makes no network requests, but OS-level network isolation is not enforced on this machine. "
      + "Originals are hashed and left untouched; all work happens on a copy.";
  const params = new URLSearchParams(location.search);
  if (params.get("path")) { $("path").value = params.get("path"); refresh(); }
  loadHistory();
}

let timer = null;
$("path").addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(refresh, 350); });
$("opt-archives").addEventListener("change", updateCount);

async function refresh() {
  const path = $("path").value.trim();
  $("pv-error").hidden = true;
  if (!path) { $("preview").hidden = true; preview = null; updateCount(); return; }
  try {
    preview = await api("/api/preview", { method: "POST", json: { path } });
    renderPreview();
  } catch (e) {
    preview = null;
    $("preview").hidden = true;
    $("pv-error").textContent = e.message;
    $("pv-error").hidden = false;
  }
  updateCount();
}

function renderPreview() {
  $("pv-count").textContent = `${preview.count} file${preview.count === 1 ? "" : "s"} found, ${preview.archives} archive${preview.archives === 1 ? "" : "s"}`;
  $("pv-size").textContent = `${fmtSize(preview.bytes)} total`;
  const list = clear($("pv-files"));
  const width = Math.min(28, Math.max(...preview.files.map((f) => f.name.length), 4) + 3);
  for (const f of preview.files) {
    list.append(el("div", { class: "pv-row" },
      el("span", { class: "pv-name", style: `width:${width}ch`, text: f.name }),
      el("span", { class: "pv-size", text: fmtSize(f.size) }),
      el("span", { class: "pv-type", text: f.type })));
  }
  if (preview.truncated) list.append(el("div", { class: "muted", text: `…and ${preview.count - preview.files.length} more` }));
  $("preview").hidden = false;
}

function updateCount() {
  const ok = preview && preview.count > 0;
  $("start").disabled = !ok;
  if (!ok) { $("mod-count").textContent = ""; return; }
  let n = info.core_modules;
  if (preview.archives > 0 && $("opt-archives").checked) n += 1;
  $("mod-count").textContent = `${n} modules will run`;
}

$("start").addEventListener("click", async () => {
  $("start").disabled = true;
  try {
    const { id } = await api("/api/challenges", { method: "POST", json: {
      path: preview.path,
      scope: {
        extract_archives: $("opt-archives").checked,
        flag_pattern: $("flag-pattern").value,
        flag_sha256: $("flag-sha").value,
      },
    } });
    location.href = `/results/${id}`;
  } catch (e) {
    $("pv-error").textContent = e.message;
    $("pv-error").hidden = false;
    $("start").disabled = false;
  }
});

// Upload: the archive is stored under the CipherSleuth home and analysed from there.
$("upload").addEventListener("change", async () => {
  const file = $("upload").files[0];
  if (!file) return;
  if (file.size > info.max_upload_mb * 1024 * 1024) { $("upload-status").textContent = "File too large."; return; }
  $("upload-status").textContent = "Uploading…";
  try {
    const res = await api(`/api/uploads?name=${encodeURIComponent(file.name)}`, {
      method: "POST", body: file, headers: { "Content-Type": "application/octet-stream" } });
    $("path").value = res.path;
    $("upload-status").textContent = `Uploaded ${fmtSize(res.size)}.`;
    refresh();
  } catch (e) { $("upload-status").textContent = e.message; }
});

// Server-side folder browser, confined to the configured root.
$("browse").addEventListener("click", () => { $("browser").showModal(); openFolder($("path").value.trim() || ""); });
$("br-close").addEventListener("click", () => $("browser").close());
$("br-up").addEventListener("click", () => { if (browsePath && browsePath.parent) openFolder(browsePath.parent); });
$("br-choose").addEventListener("click", () => {
  if (!browsePath) return;
  $("path").value = browsePath.path;
  $("browser").close();
  refresh();
});

async function openFolder(path) {
  try {
    browsePath = await api(`/api/browse?path=${encodeURIComponent(path)}`);
  } catch (e) {
    if (path) return openFolder("");
    $("br-path").textContent = e.message;
    return;
  }
  $("br-path").textContent = browsePath.path;
  $("br-up").disabled = !browsePath.parent;
  const list = clear($("br-list"));
  if (!browsePath.entries.length) list.append(el("div", { class: "muted", text: "Empty folder" }));
  for (const e of browsePath.entries) {
    list.append(el("button", {
      type: "button", class: `br-item ${e.dir ? "dir" : "file"}`,
      onclick: () => {
        if (e.dir) openFolder(e.path);
        else { $("path").value = e.path; $("browser").close(); refresh(); }
      },
    }, e.dir ? "▸ " : "  ", e.name));
  }
}

async function loadHistory() {
  const items = await api("/api/challenges");
  if (!items.length) return;
  const box = clear($("history-list"));
  for (const c of items.slice(0, 10)) {
    const s = c.summary || {};
    box.append(el("a", { class: "hist", href: `/results/${c.id}` },
      el("span", { class: "mono", text: c.name }),
      el("span", { class: "muted", text: c.status === "complete" ? `${s.files || 0} files · ${new Date(c.created * 1000).toLocaleString()}` : c.status })));
  }
  $("history").hidden = false;
}

init().catch((e) => { $("pv-error").textContent = e.message; $("pv-error").hidden = false; });

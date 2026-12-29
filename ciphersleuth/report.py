"""11. Reporting & provenance: JSON, Markdown and standalone HTML."""
from __future__ import annotations

import html
import re
from typing import Dict, List

from . import __version__, flags, tools
from .models import SEVERITIES
from .store import Store

SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


def build(store: Store, cid: int, redact: bool = False) -> Dict:
    ch = store.challenge(cid)
    if ch is None:
        raise KeyError(cid)
    arts = store.artifacts(cid)
    findings = sorted(store.findings(cid), key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["id"]))
    candidates = store.candidates(cid)
    for c in candidates:
        c["chain"] = flags.chain(store, c["artifact_id"]) if c["artifact_id"] else []
    by_art: Dict[int, int] = {}
    for f in findings:
        by_art[f["artifact_id"]] = by_art.get(f["artifact_id"], 0) + 1
    for a in arts:
        a["finding_count"] = by_art.get(a["id"], 0)
    facts = store.facts(cid)
    rep = {
        "tool": {"name": "CipherSleuth", "version": __version__,
                 "external_tools": {t: tools.version(t) for t in tools.ALLOWED if tools.which(t)}},
        "challenge": ch,
        "artifacts": arts,
        "jobs": store.jobs(cid),
        "findings": findings,
        "links": store.links(cid),
        "candidates": candidates,
        "facts": [f for f in facts if f["kind"] in ("tool_output", "crypto_import", "cipher_call", "key_derivation",
                                                     "cipher_family", "opens_file", "encrypted_archive")],
        "events": store.events(cid),
        "confidence_note": "Confidence values are fixed per rule or heuristic scores, not measured probabilities.",
    }
    missing = _missing_inputs(arts, facts)
    if missing:
        rep["notes"] = missing
    if redact:
        _redact(rep)
    return rep


def _missing_inputs(arts, facts) -> List[str]:
    names = {a["rel_path"].rsplit("/", 1)[-1] for a in arts}
    notes = []
    for f in facts:
        if f["kind"] == "opens_file":
            fn = f["data"]["file"].rsplit("/", 1)[-1]
            if fn not in names:
                notes.append(f"{f['data']['path']}:{f['data']['line']} reads {f['data']['file']}, which was not supplied.")
    return sorted(set(notes))


def _redact(obj):
    """Hide candidate key values and flag values in shared reports."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("value",) and isinstance(v, str) and len(v) > 2:
                obj[k] = v[:2] + "…[redacted]"
            else:
                _redact(v)
    elif isinstance(obj, list):
        for v in obj:
            _redact(v)


def markdown(rep: Dict) -> str:
    ch = rep["challenge"]
    s = ch.get("summary") or {}
    out = [f"# CipherSleuth report: {ch['name']}", "",
           f"- Source: `{ch['source_path']}`",
           f"- Status: {ch['status']}",
           f"- Files: {s.get('files', 0)} · {s.get('bytes', 0)} bytes · {s.get('archives', 0)} archives · "
           f"{s.get('derived', 0)} derived",
           f"- Modules: {s.get('modules_complete', 0)} of {len(s.get('modules', []))} complete "
           f"({', '.join(s.get('modules', []))}) in {s.get('elapsed_s', 0)} s",
           f"- Originals unchanged: {'yes' if s.get('originals_unchanged') else 'NO'}",
           f"- CipherSleuth {rep['tool']['version']}; external tools: "
           + (", ".join(f"{k} ({v})" for k, v in rep["tool"]["external_tools"].items()) or "none"), ""]
    out += ["## Flag candidates", ""]
    if not rep["candidates"]:
        out += ["No flag candidates. A pattern match would be a candidate, not proof of a solve.", ""]
    for c in rep["candidates"]:
        out.append(f"- **{c['state']}** `{c['value']}`")
        for step in c["chain"]:
            via = f" ({step['finding']['module']} {step['finding']['version']}, rule {step['finding']['rule']})" if step.get("finding") else ""
            out.append(f"  - {step['artifact']} — {step['transformation'] or 'original file'}{via}")
    out += ["", "## Findings", ""]
    for f in rep["findings"]:
        out += [f"### {f['severity'].upper()} {f['title']}", "", f["description"], "", "```"]
        out += [f"{e['path']}{':' + str(e['line']) if e.get('line') else ''}  {e['excerpt']}" for e in f["evidence"]]
        out += ["```", f"{f['module']} v{f['module_version']} · rule {f['rule']} · label {f['label']} · "
                       f"confidence {f['confidence']:.2f}", ""]
    if rep["links"]:
        out += ["## Correlations", ""]
        out += [f"- {l['description']} (confidence {l['confidence']:.2f})" for l in rep["links"]]
        out.append("")
    if rep.get("notes"):
        out += ["## Notes", ""] + [f"- {n}" for n in rep["notes"]] + [""]
    out += ["## Artifacts", "", "| Path | Type | Size | SHA-256 | Origin |", "|---|---|---|---|---|"]
    for a in rep["artifacts"]:
        out.append(f"| {_md(a['display_path'])} | {_md(a['detected_type'])} | {a['size']} | `{a['sha256'][:16]}…` | "
                   f"{_md(a['transformation'] or 'original')} |")
    out += ["", "## Timeline", "", "| Module | Artifact | Phase | Status | Reason |", "|---|---|---|---|---|"]
    art_by = {a["id"]: a["display_path"] for a in rep["artifacts"]}
    for j in rep["jobs"]:
        out.append(f"| {j['module']} {j['version']} | {_md(art_by.get(j['artifact_id'], ''))} | {j['phase']} | "
                   f"{j['status']} | {_md(j['error'] or j['reason'])} |")
    out += ["", f"_{rep['confidence_note']}_", ""]
    return "\n".join(out)


def _md(s: str) -> str:
    return re.sub(r"([|`*_<>\[\]])", r"\\\1", str(s or "")).replace("\n", " ")


def to_html(rep: Dict) -> str:
    md = markdown(rep)
    body = []
    in_code = in_table = False
    for line in md.splitlines():
        if line.startswith("```"):
            body.append("</pre>" if in_code else "<pre>")
            in_code = not in_code
            continue
        if in_code:
            body.append(html.escape(line))
            continue
        if line.startswith("|"):
            if set(line.replace("|", "").strip()) <= {"-"}:
                continue
            cells = [html.escape(_unmd(c.strip())) for c in line.strip("|").split(" | ")]
            if not in_table:
                body.append("<table><tr>" + "".join(f"<th>{c}</th>" for c in cells) + "</tr>")
                in_table = True
            else:
                body.append("<tr>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>")
            continue
        if in_table:
            body.append("</table>")
            in_table = False
        if line.startswith("### "):
            body.append(f"<h3>{html.escape(line[4:])}</h3>")
        elif line.startswith("## "):
            body.append(f"<h2>{html.escape(line[3:])}</h2>")
        elif line.startswith("# "):
            body.append(f"<h1>{html.escape(line[2:])}</h1>")
        elif line.startswith("  - "):
            body.append(f"<div class=step>↳ {html.escape(line[4:])}</div>")
        elif line.startswith("- "):
            body.append(f"<div class=li>{html.escape(line[2:])}</div>")
        elif line:
            body.append(f"<p>{html.escape(line)}</p>")
    if in_table:
        body.append("</table>")
    return ("<!DOCTYPE html><html><head><meta charset=utf-8>"
            "<meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<title>CipherSleuth report: {html.escape(rep['challenge']['name'])}</title><style>"
            "body{font:15px/1.5 -apple-system,Segoe UI,sans-serif;max-width:960px;margin:40px auto;padding:0 20px;color:#1d1d1b}"
            "pre{background:#f4f3f0;padding:10px 12px;overflow-x:auto;font:13px ui-monospace,Menlo,monospace}"
            "table{border-collapse:collapse;width:100%;font-size:13px}td,th{border:1px solid #ddd;padding:4px 6px;text-align:left;vertical-align:top}"
            "h3{margin-top:28px}.step{margin-left:20px;font-family:ui-monospace,Menlo,monospace;font-size:13px}"
            "</style></head><body>" + "\n".join(body) + "</body></html>")


def _unmd(s: str) -> str:
    return re.sub(r"\\([|`*_<>\[\]])", r"\1", s).replace("`", "")

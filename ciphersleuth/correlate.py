"""9. Cross-file correlation. Every link records its evidence and confidence."""
from __future__ import annotations

import os
from collections import defaultdict
from typing import Dict, List

from .store import Store


def _by_path(arts: List[Dict]) -> Dict[str, Dict]:
    return {a["display_path"]: a for a in arts}


def run(store: Store, cid: int) -> int:
    arts = store.artifacts(cid)
    by_id = {a["id"]: a for a in arts}
    by_path = _by_path(arts)
    facts = store.facts(cid)
    count = 0

    printed = defaultdict(list)  # source artifact -> printed facts
    for f in facts:
        if f["kind"] == "printed":
            printed[f["artifact_id"]].append(f["data"])
    outputs = defaultdict(list)  # output artifact -> assignment facts
    source_lists = defaultdict(list)
    for f in facts:
        d = f["data"]
        if f["kind"] == "assignment":
            (source_lists if d.get("in_source") else outputs)[f["artifact_id"]].append(d)

    # Output file produced by a script: names it prints appear as assignments.
    for src_id, prints in printed.items():
        names = {p["name"]: p for p in prints}
        for out_id, assigns in outputs.items():
            shared = [a for a in assigns if a["name"] in names]
            if not shared:
                continue
            ev = [{"path": by_id[src_id]["display_path"], "line": names[a["name"]]["line"],
                   "excerpt": f"prints {a['name']}"} for a in shared]
            ev += [{"path": a["path"], "line": a["line"], "excerpt": f"{a['name']} = …"} for a in shared]
            conf = min(0.95, 0.5 + 0.15 * len(shared))
            store.add_link(cid, src_id, out_id, "produces",
                           f"{by_id[out_id]['display_path']} looks like the output of {by_id[src_id]['display_path']}: "
                           f"it holds {', '.join(a['name'] for a in shared)}, which the script prints.", ev, conf)
            count += 1
            # Matching list lengths between script inputs and recorded outputs.
            for out_a in shared:
                if out_a.get("value_type") != "list":
                    continue
                for src_a in source_lists.get(src_id, []):
                    if src_a["length"] == out_a["length"] and src_a["length"] >= 2:
                        store.add_link(
                            cid, src_id, out_id, "count_match",
                            f"{out_a['name']} has {out_a['length']} entries, matching the {src_a['length']} entries of "
                            f"{src_a['name']} in the script: one output per input.",
                            [{"path": src_a["path"], "line": src_a["line"],
                              "excerpt": f"{src_a['name']}: {src_a['length']} entries"},
                             {"path": out_a["path"], "line": out_a["line"],
                              "excerpt": f"{out_a['name']}: {out_a['length']} entries"}], 0.8)
                        count += 1

    # Files a script reads, if they were supplied.
    names_index = defaultdict(list)
    for a in arts:
        names_index[os.path.basename(a["rel_path"])].append(a)
    for f in facts:
        if f["kind"] == "opens_file":
            d = f["data"]
            for target in names_index.get(os.path.basename(d["file"]), []):
                store.add_link(cid, f["artifact_id"], target["id"], "reads",
                               f"{d['path']} opens {d['file']}.",
                               [{"path": d["path"], "line": d["line"], "excerpt": f"open({d['file']!r})"}], 0.9)
                count += 1

    # Keys that unlocked other artifacts.
    for fnd in store.findings(cid):
        kf = fnd["data"].get("key_fact") if isinstance(fnd["data"], dict) else None
        if not kf:
            continue
        key_art = by_path.get(kf.get("path"))
        target = by_id.get(fnd["artifact_id"])
        if key_art and target:
            store.add_link(cid, key_art["id"], target["id"], "key_for",
                           f"Key from {kf['path']}:{kf.get('line')} decrypts {target['display_path']} ({fnd['title']}).",
                           [{"path": kf["path"], "line": kf.get("line"), "excerpt": f"{kf.get('name')} = {kf.get('value')}"},
                            {"path": target["display_path"], "line": None, "excerpt": fnd["title"]}], 0.9)
            count += 1

    # Script cipher family matches a solved artifact's method.
    fams = [(f["artifact_id"], f["data"]["family"]) for f in facts if f["kind"] == "cipher_family"]
    for fnd in store.findings(cid):
        method = fnd["data"].get("method") if isinstance(fnd["data"], dict) else None
        if not method:
            continue
        for src_id, fam in fams:
            if fam.lower().startswith(method.lower()[:4]) and src_id in by_id and fnd["artifact_id"] in by_id:
                store.add_link(cid, src_id, fnd["artifact_id"], "same_cipher",
                               f"{by_id[src_id]['display_path']} implements {fam}; "
                               f"{by_id[fnd['artifact_id']]['display_path']} was solved as {method}.",
                               [], 0.75)
                count += 1
    return count

"""Command line: `ciphersleuth scan <path>` and `ciphersleuth serve`."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__, config, report, writeups
from .models import Scope
from .workspace import safe_name
from .orchestrator import Investigation, new_challenge
from .store import Store

SEV_MARK = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"}


def _store() -> Store:
    return Store(config.home() / "ciphersleuth.db")


def cmd_scan(args) -> int:
    store = _store()
    if args.solve_target and not args.allow_network:
        print("error: --solve-target needs --allow-network (CipherSleuth stays offline otherwise)", file=sys.stderr)
        return 2
    scope = Scope(extract_archives=not args.no_archives, flag_pattern=args.flag_pattern,
                  flag_sha256=args.flag_sha256, allow_network=args.allow_network, solve_target=args.solve_target)
    cid = new_challenge(store, args.path, scope, args.name)
    Investigation(store, cid, isolation="inline" if args.inline else "process").run()
    rep = report.build(store, cid, redact=args.redact)
    if args.format == "json":
        print(json.dumps(rep, indent=2, default=str))
    elif args.format == "md":
        print(report.markdown(rep))
    elif args.format == "html":
        print(report.to_html(rep))
    else:
        _print_summary(rep)
    _emit_writeups(rep, args)
    return 0


def _emit_writeups(rep, args) -> None:
    """On a solved scan, drop the beginner and technical write-ups where the user can find them."""
    if args.no_writeups or not writeups.is_solved(rep):
        return
    out_dir = args.out_dir or "."
    stem = safe_name(rep["challenge"]["name"]) or "investigation"
    try:
        paths = writeups.write_pair(rep, out_dir, stem)
    except OSError as e:
        print(f"note: could not write reports to {out_dir}: {e}", file=sys.stderr)
        return
    if args.format == "text":
        print("Reports written:")
        print(f"  {paths[0]}   (beginner-friendly walkthrough)")
        print(f"  {paths[1]}   (technical & replication report)")


def _print_summary(rep) -> None:
    ch, s = rep["challenge"], rep["challenge"]["summary"]
    print(f"CipherSleuth {rep['tool']['version']}  ·  challenge {ch['name']} (id {ch['id']})")
    print(f"{s['files']} files · {s['bytes']} bytes · {s['archives']} archives · {s['derived']} derived")
    print(f"{s['modules_complete']} of {len(s['modules'])} modules complete · {s['elapsed_s']} s · "
          f"originals unchanged: {'yes' if s['originals_unchanged'] else 'NO'}")
    print()
    cands = rep["candidates"]
    states = [c["state"] for c in cands]
    print(f"Flag candidates: {states.count('verified')} verified · {states.count('candidate')} candidate"
          f"{' · ' + str(states.count('rejected')) + ' rejected' if 'rejected' in states else ''}")
    for c in cands:
        print(f"  [{c['state']}] {c['value']}")
        for step in c["chain"]:
            print(f"      ↳ {step['artifact']}  {step['transformation'] or '(original)'}")
    print()
    for f in rep["findings"]:
        print(f"{SEV_MARK.get(f['severity'], f['severity']):<7}{f['title']}")
        for e in f["evidence"]:
            loc = f"{e['path']}:{e['line']}" if e.get("line") else e["path"]
            print(f"       {loc}  {e['excerpt']}")
        print(f"       {f['module']} v{f['module_version']}  rule {f['rule']}  confidence {f['confidence']:.2f}")
        print()
    if rep["links"]:
        print("Correlations")
        for l in rep["links"]:
            print(f"  - {l['description']}")
    for n in rep.get("notes", []):
        print(f"Note: {n}")


def cmd_serve(args) -> int:
    from .web.api import serve
    serve(host=args.host, port=args.port)
    return 0


def _target_or_demo(args, playbook_name):
    """Resolve (host, port, connect, describe) from --demo or an authorized
    --target. Returns None on an error (message already printed)."""
    import queue
    import threading
    from .interactive.dispatch import PLAYBOOKS
    from .interactive.transport import TcpJsonLineTransport

    if args.demo:
        spec = PLAYBOOKS[playbook_name]
        flag = f"flag{{{playbook_name.replace('-', '_')}_demo}}"
        pq: "queue.Queue[int]" = queue.Queue()
        kw = dict(host="127.0.0.1", port=0, flag=flag, seed=args.seed, ready=pq.put)
        if spec.uses_bits:
            kw["bit_length"] = args.bits
        threading.Thread(target=spec.demo, kwargs=kw, daemon=True).start()
        port = pq.get(timeout=10)
        print(f"[demo] reference challenge for {playbook_name} on 127.0.0.1:{port}; "
              "the flag lives only in that process.")
        host = "127.0.0.1"
    else:
        if not args.allow_network:
            print("error: --target needs --allow-network. Only attack services you are authorized to "
                  "test (CTF practice servers, your own labs).", file=sys.stderr)
            return None
        host, _, port_s = args.target.rpartition(":")
        if not host or not port_s.isdigit():
            print("error: --target must be HOST:PORT", file=sys.stderr)
            return None
        port = int(port_s)
        print(f"[exploit] connecting to {host}:{port} — you have confirmed you are authorized to test it.")
    return host, port, (lambda: TcpJsonLineTransport(host, port)), f"{host}:{port}"


def _run_and_report(playbook_name, connect, target_desc, args) -> int:
    import random
    from .interactive.dispatch import run_playbook
    rng = random.Random(args.seed) if args.seed is not None else random.Random()
    flag = run_playbook(playbook_name, connect, bit_length=args.bits, rng=rng, log=lambda m: print("  " + m))
    print()
    if flag is None:
        print(f"No result from {target_desc} with the {playbook_name} playbook. The protocol may differ "
              "from the default; the matching Protocol dataclass in ciphersleuth.interactive adapts it.")
        return 1
    print(f"Recovered: {flag}")
    return 0


def cmd_exploit(args) -> int:
    """Run an interactive attack playbook against a challenge service.

    Only connects to a target you name explicitly and confirm you may attack
    (CTF practice servers, your own labs). It never scans or discovers hosts."""
    if not args.demo and not args.target:
        print("error: give --target HOST:PORT (with --allow-network) or --demo", file=sys.stderr)
        return 2
    resolved = _target_or_demo(args, args.playbook)
    if resolved is None:
        return 2
    _host, _port, connect, target_desc = resolved
    return _run_and_report(args.playbook, connect, target_desc, args)


def cmd_solve(args) -> int:
    """Phase 4 strategy loop: recognise the weakness in a challenge file, then run
    the matching playbook against the target (or a --demo of it)."""
    from .interactive.dispatch import PLAYBOOKS, recognize
    playbooks = recognize(args.file)
    if not playbooks:
        print(f"No automated playbook matched {args.file}. Run `ciphersleuth scan {args.file}` for the "
              "static diagnosis of the weakness and how to approach it by hand.")
        return 1
    print(f"Recognised weakness(es) in {args.file}: " +
          ", ".join(f"{n} ({PLAYBOOKS[n].summary})" for n in playbooks))
    for name in playbooks:
        resolved = _target_or_demo(args, name)
        if resolved is None:
            return 2
        _host, _port, connect, target_desc = resolved
        print(f"[solve] running {name} against {target_desc}…")
        rc = _run_and_report(name, connect, target_desc, args)
        if rc == 0:
            return 0
    return 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="ciphersleuth", description="Automated cryptanalysis & CTF investigation")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="investigate a challenge folder or archive")
    s.add_argument("path")
    s.add_argument("--name")
    s.add_argument("--format", choices=["text", "json", "md", "html"], default="text")
    s.add_argument("--flag-pattern", help="regular expression for flags, e.g. 'flag\\{[^}]+\\}'")
    s.add_argument("--flag-sha256", help="SHA-256 of the expected flag; marks a match as verified")
    s.add_argument("--no-archives", action="store_true", help="do not extract archives")
    s.add_argument("--allow-network", action="store_true",
                   help="permit outbound connections for interactive solving (off by default)")
    s.add_argument("--solve-target", metavar="HOST:PORT",
                   help="interactive challenge server to submit a forged input to (needs --allow-network)")
    s.add_argument("--redact", action="store_true", help="hide key and flag values in the report")
    s.add_argument("--out-dir", metavar="DIR",
                   help="where to write the beginner and technical write-ups on a solve (default: .)")
    s.add_argument("--no-writeups", action="store_true",
                   help="do not write the beginner/technical HTML reports")
    s.add_argument("--inline", action="store_true", help="run modules in-process (debugging only)")
    s.set_defaults(func=cmd_scan)
    v = sub.add_parser("serve", help="start the local web interface")
    v.add_argument("--host", default="127.0.0.1")
    v.add_argument("--port", type=int, default=8765)
    v.set_defaults(func=cmd_serve)
    playbook_names = ["chosen-modulus-forgery", "lets-decrypt", "padding-oracle", "length-extension", "lcg"]
    x = sub.add_parser("exploit", help="run an interactive attack playbook against a challenge service")
    x.add_argument("--playbook", default="chosen-modulus-forgery", choices=playbook_names,
                   help="which interactive attack to run")
    x.add_argument("--target", metavar="HOST:PORT", help="challenge service you are authorized to attack")
    x.add_argument("--allow-network", action="store_true", help="required to connect to a --target")
    x.add_argument("--demo", action="store_true",
                   help="solve a self-contained reference challenge over loopback (no external service)")
    x.add_argument("--bits", type=int, default=1024, help="signature modulus size in bits (default 1024)")
    x.add_argument("--seed", type=int, help="seed the RNG for a reproducible run")
    x.set_defaults(func=cmd_exploit)
    so = sub.add_parser("solve", help="recognise a challenge file's weakness and auto-run the right playbook")
    so.add_argument("file", help="the challenge source file to analyse")
    so.add_argument("--target", metavar="HOST:PORT", help="challenge service you are authorized to attack")
    so.add_argument("--allow-network", action="store_true", help="required to connect to a --target")
    so.add_argument("--demo", action="store_true", help="run against a self-contained reference of the recognised challenge")
    so.add_argument("--bits", type=int, default=1024, help="signature modulus size in bits (default 1024)")
    so.add_argument("--seed", type=int, help="seed the RNG for a reproducible run")
    so.set_defaults(func=cmd_solve)
    args = p.parse_args(argv)
    try:
        return args.func(args)
    except (FileNotFoundError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

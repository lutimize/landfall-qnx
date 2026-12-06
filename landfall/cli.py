"""Command line: landfall scan | verify | scaffold | explain."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .catalog import Catalog, load_catalog, load_ports
from .report import summary, to_html, to_json, to_markdown, to_sarif
from .probe import generate as generate_probe, load_facts
from .scaffold import write_scaffold
from .scanner import Scanner


def _scan(path: str, facts_path: str | None = None, exclude: list[str] | None = None):
    cat = Catalog(load_catalog())
    ports = load_ports().get("ports", [])
    facts = load_facts(facts_path) if facts_path else None
    return Scanner(cat, ports, facts).scan(path, exclude=exclude), load_catalog()


def _write(text: str, dest: str | None) -> None:
    if dest:
        Path(dest).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {dest}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def cmd_scan(a) -> int:
    res, meta = _scan(a.path, a.target_facts, a.exclude)
    fmt = a.format
    if fmt == "text":
        s = summary(res)
        print(f"landfall {__version__}: {res.root}")
        print(f"  {s['files']} files, {s['lines']} lines, build: {', '.join(res.build_systems) or '-'}")
        print(f"  blockers {s['blockers']}  warnings {s['warnings']}  advisories {s['info']}  "
              f"already guarded {s['guarded']}")
        for f in res.findings:
            if f.guard and not a.all:
                continue
            g = f"  [guarded: {f.guard}]" if f.guard else ""
            print(f"  {f.severity:8} {f.rule:16} {f.file}:{f.line}  {f.symbol}{g}")
        if res.link_plan:
            print("  link plan: " + "  ".join(f"{k} ({len(v)} APIs)" for k, v in sorted(res.link_plan.items())))
        ported = [d["name"] + "->" + d["qnx_port"] for d in res.dependencies if d.get("qnx_port")]
        if ported:
            print("  deps with a QNX port: " + ", ".join(ported))
    else:
        render = {"json": to_json, "md": to_markdown, "sarif": to_sarif, "html": to_html}[fmt]
        _write(render(res, meta) if fmt != "html" else to_html(res, meta, a.title), a.output)
    if a.html:
        Path(a.html).write_text(to_html(res, meta, a.title), encoding="utf-8", newline="\n")
        print(f"wrote {a.html}", file=sys.stderr)
    if a.fail_on:
        c = res.counts()
        bad = c["blocker"] + (c["warning"] if a.fail_on == "warning" else 0)
        return 1 if bad else 0
    return 0


def cmd_scaffold(a) -> int:
    res, _ = _scan(a.path, a.target_facts, a.exclude)
    out = a.out or str(Path(a.path) / "qnx")
    for p in write_scaffold(res, out):
        print(f"wrote {p}")
    return 0


def cmd_verify(a) -> int:
    from .verify import find_qcc, verify
    qcc = find_qcc(a.qcc)
    if not qcc:
        print("qcc not found: install QNX SDP 8.0 and run 'source ~/qnx800/qnxsdp-env.sh' "
              "(or pass --qcc). See https://qnx.software/en/developers/get-started/qnx-everywhere",
              file=sys.stderr)
        return 2
    res, _ = _scan(a.path, None, a.exclude)
    vr = verify(res, qcc, a.target, a.include, a.define, a.limit)
    data = {"summary": vr.summary(), "confirmed": vr.confirmed, "missed": vr.missed,
            "unconfirmed": vr.unconfirmed}
    _write(json.dumps(data, indent=2) + "\n", a.output)
    return 0


def cmd_probe(a) -> int:
    for p in generate_probe(a.out):
        print(f"wrote {p}")
    print("next: copy the folder to a QNX 8.0 host shell, run 'make', run ./landfall-probe on the target "
          "and save its output as facts.json", file=sys.stderr)
    return 0


def cmd_explain(a) -> int:
    cat = Catalog(load_catalog())
    name = a.api.rstrip("()")
    e = cat.get(name)
    if e:
        print(f"{name}: documented in the QNX 8.0 C Library Reference")
        for k in ("headers", "library", "source", "url"):
            if e.get(k):
                print(f"  {k}: {e[k]}")
        print(f"  link with: {cat.link_flag(name) or 'libc (default)'}")
        return 0
    sc = Scanner(cat)
    g = sc.api_rule.get(name)
    print(f"{name}: not in the QNX 8.0 C Library Reference ({cat.data.get('count')} APIs checked)")
    if g:
        print(f"  {g['id']}: {g['advice']}")
    return 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="landfall", description="Will your Linux C/C++ code land on QNX 8.0?")
    ap.add_argument("--version", action="version", version=f"landfall {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="audit a source tree")
    s.add_argument("path")
    s.add_argument("-f", "--format", choices=["text", "json", "md", "sarif", "html"], default="text")
    s.add_argument("-o", "--output")
    s.add_argument("--html", help="also write the HTML report here")
    s.add_argument("--title", help="project name shown in the HTML report")
    s.add_argument("--all", action="store_true", help="text mode: also list guarded findings")
    s.add_argument("--target-facts", help="JSON printed by landfall-probe on a real QNX target")
    s.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="skip paths matching this glob (relative, e.g. 'deps/*'); repeatable")
    s.add_argument("--fail-on", choices=["blocker", "warning"], help="exit 1 for CI when such findings exist")
    s.set_defaults(fn=cmd_scan)

    sc = sub.add_parser("scaffold", help="write qnx/ toolchain file, build script and checklist")
    sc.add_argument("path")
    sc.add_argument("--out")
    sc.add_argument("--target-facts")
    sc.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    sc.set_defaults(fn=cmd_scaffold)

    pg = sub.add_parser("probe-gen", help="write the C probe that reports what a QNX target really ships")
    pg.add_argument("out", nargs="?", default="landfall-probe")
    pg.set_defaults(fn=cmd_probe)

    v = sub.add_parser("verify", help="compile flagged files with qcc and compare (needs QNX SDP 8.0)")
    v.add_argument("path")
    v.add_argument("--qcc")
    v.add_argument("--target", default="gcc_ntox86_64", choices=["gcc_ntox86_64", "gcc_ntoaarch64le"])
    v.add_argument("-I", "--include", action="append", default=[])
    v.add_argument("-D", "--define", action="append", default=[])
    v.add_argument("--limit", type=int)
    v.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    v.add_argument("-o", "--output")
    v.set_defaults(fn=cmd_verify)

    e = sub.add_parser("explain", help="what QNX 8.0 documents about one API")
    e.add_argument("api")
    e.set_defaults(fn=cmd_explain)

    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())

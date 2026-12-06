#!/usr/bin/env python3
"""One command to check landfall against a real QNX SDP 8.0 install and record the result.

Run it in a shell where the QNX SDP environment is set (qnxsdp-env.sh / qnxsdp-env.bat):

    python tools/validate_on_qnx.py [--project path/to/other/project ...]

It
  1. records the qcc in use,
  2. builds landfall-probe with qcc for x86_64 (QEMU) and aarch64 (Raspberry Pi 5),
  3. runs `landfall verify` on the bundled Linux-flavoured fixture and on every --project,
  4. writes docs/VALIDATION.md with the numbers (and docs/validation/*.json with the details).

Running the probe on a target is the one manual step: copy build/probe/x86_64/landfall-probe to
the QEMU target, run it, save the output as facts.json and pass --facts facts.json to include it.
"""
from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from landfall.catalog import Catalog, load_catalog, load_ports  # noqa: E402
from landfall.probe import generate, load_facts  # noqa: E402
from landfall.scanner import Scanner  # noqa: E402
from landfall.verify import CREATE_NO_WINDOW, find_qcc, qcc_command, verify  # noqa: E402

VARIANTS = {"x86_64": "gcc_ntox86_64", "aarch64": "gcc_ntoaarch64le"}


def run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=True, text=True,
                          timeout=600, creationflags=CREATE_NO_WINDOW)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--qcc", help="qcc path or command (default: from PATH / QNX_HOST)")
    ap.add_argument("--project", action="append", default=[], help="extra source tree to verify")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    ap.add_argument("--facts", help="facts.json printed by landfall-probe on the target")
    ap.add_argument("--out", default=str(ROOT / "docs"))
    a = ap.parse_args()

    qcc = shlex.split(a.qcc) if a.qcc else find_qcc()
    if not qcc:
        print("qcc not found. Source the QNX SDP 8.0 environment first.", file=sys.stderr)
        return 2
    qcc = qcc_command(qcc)
    out = Path(a.out)
    (out / "validation").mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = ["# Validation on QNX SDP 8.0", "", f"Run: {now}", ""]

    ver = run([*qcc, "-V"])
    lines += ["## qcc", "", "```", (ver.stdout + ver.stderr).strip()[:1500], "```", ""]

    # probe build
    lines += ["## landfall-probe built with qcc", "", "| target | variant | result |", "|---|---|---|"]
    src = ROOT / "build" / "probe" / "src"
    generate(src)
    for arch, variant in VARIANTS.items():
        dest = ROOT / "build" / "probe" / arch
        dest.mkdir(parents=True, exist_ok=True)
        cp = run([*qcc, f"-V{variant}", "-O1", "-o", str(dest / "landfall-probe"),
                  str(src / "probe_main.c"), str(src / "probe_headers.c"), str(src / "probe_symbols.c"),
                  "-lsocket", "-lm"])
        ok = cp.returncode == 0 and (dest / "landfall-probe").exists()
        lines.append(f"| {arch} | `{variant}` | {'built' if ok else 'FAILED'} |")
        if not ok:
            lines += ["", "```", (cp.stdout + cp.stderr).strip()[:2000], "```", ""]
    lines.append("")

    # verify runs
    cat = Catalog(load_catalog())
    ports = load_ports().get("ports", [])
    facts = load_facts(a.facts) if a.facts else None
    trees = [("fixture: tests/fixtures/linuxy", ROOT / "tests" / "fixtures" / "linuxy")]
    trees += [(Path(p).name, Path(p)) for p in a.project]
    lines += ["## Predictions vs qcc (`landfall verify`, -fsyntax-only, gcc_ntox86_64)", "",
              "| source tree | files compiled | open findings checked | confirmed by qcc | "
              "hidden behind an earlier fatal error | not reproduced | qcc errors landfall missed |",
              "|---|---|---|---|---|---|---|"]
    for label, path in trees:
        res = Scanner(cat, ports, facts).scan(path, exclude=a.exclude)
        vr = verify(res, qcc, "gcc_ntox86_64")
        checked = len(vr.confirmed) + len(vr.unconfirmed)
        masked = sum(1 for u in vr.unconfirmed if u.get("note"))
        lines.append(f"| {label} | {vr.compiled} | {checked} | {len(vr.confirmed)} | {masked} | "
                     f"{len(vr.unconfirmed) - masked} | {len(vr.missed)} |")
        slug = "".join(c if c.isalnum() else "_" for c in label)[:60]
        (out / "validation" / f"{slug}.json").write_text(json.dumps(
            {"summary": vr.summary(), "confirmed": vr.confirmed, "unconfirmed": vr.unconfirmed,
             "missed": vr.missed}, indent=2), encoding="utf-8")
    lines.append("")
    if facts:
        u = facts.get("uname", {})
        lines += ["## Target facts (landfall-probe output)", "",
                  f"Target: {u.get('sysname', '?')} {u.get('release', '?')} {u.get('machine', '?')}", ""]
        for kind in ("headers", "constants", "symbols"):
            d = facts.get(kind, {})
            lines.append(f"- {kind}: {sum(1 for v in d.values() if v)} of {len(d)} present")
        lines.append("")
    lines += ["Details per tree: `docs/validation/*.json`."]
    (out / "VALIDATION.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {out / 'VALIDATION.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

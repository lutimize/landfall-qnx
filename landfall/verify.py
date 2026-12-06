"""Check landfall's predictions against the real QNX toolchain (qcc).

Needs an installed QNX SDP 8.0 (qcc on PATH, or QNX_HOST set, or --qcc). Each source
file is compiled with -fsyntax-only for the chosen target; compiler diagnostics are
mapped back to findings so you can see what was confirmed, what was missed and what
did not show up.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .scanner import SRC_EXT, ScanResult

CXX_EXT = {".cc", ".cpp", ".cxx", ".c++"}
DIAG_RE = re.compile(r"^(?P<file>.+?):(?P<line>\d+):(?:\d+:)?\s*(?P<kind>fatal error|error|warning):\s*(?P<msg>.*)$")
SYMBOL_RES = [
    re.compile(r"^(?P<sym>[\w./+-]+\.h(?:pp)?): No such file or directory"),
    re.compile(r"implicit declaration of function ['‘`](?P<sym>\w+)"),
    re.compile(r"['‘`](?P<sym>\w+)['’`] (?:was not declared|undeclared)"),
    re.compile(r"use of undeclared identifier ['‘`](?P<sym>\w+)"),
    re.compile(r"unknown type name ['‘`](?P<sym>\w+)"),
]
CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


@dataclass
class Diagnostic:
    file: str
    line: int
    kind: str
    message: str
    symbol: str | None


@dataclass
class VerifyResult:
    target: str
    compiled: int = 0
    failed_files: int = 0
    diagnostics: list[Diagnostic] = field(default_factory=list)
    confirmed: list[dict] = field(default_factory=list)
    missed: list[dict] = field(default_factory=list)
    unconfirmed: list[dict] = field(default_factory=list)

    def summary(self) -> dict:
        return {"target": self.target, "compiled": self.compiled, "files_with_errors": self.failed_files,
                "confirmed": len(self.confirmed), "missed": len(self.missed),
                "unconfirmed": len(self.unconfirmed)}


def find_qcc(explicit: str | None = None) -> str | None:
    if explicit:
        return explicit
    q = shutil.which("qcc")
    if q:
        return q
    host = os.environ.get("QNX_HOST")
    if host:
        for name in ("qcc", "qcc.exe"):
            p = Path(host) / "usr" / "bin" / name
            if p.exists():
                return str(p)
    return None


def parse_diagnostics(output: str, root: Path) -> list[Diagnostic]:
    diags = []
    for ln in output.splitlines():
        m = DIAG_RE.match(ln.strip())
        if not m:
            continue
        sym = None
        for rx in SYMBOL_RES:
            sm = rx.search(m.group("msg"))
            if sm:
                sym = sm.group("sym")
                break
        f = Path(m.group("file"))
        try:
            rel = f.resolve().relative_to(root).as_posix()
        except (ValueError, OSError):
            rel = m.group("file").replace("\\", "/")
        diags.append(Diagnostic(rel, int(m.group("line")), m.group("kind"), m.group("msg"), sym))
    return diags


def _norm(sym: str) -> str:
    return sym.strip("<>()\"")


def qcc_command(qcc: str | list[str]) -> list[str]:
    """'qcc', a path, or a full command prefix such as ['python', 'fake_qcc.py'] (used by tests)."""
    return list(qcc) if isinstance(qcc, (list, tuple)) else [qcc]


def verify(res: ScanResult, qcc: str | list[str], target: str = "gcc_ntox86_64", include_dirs: list[str] | None = None,
           defines: list[str] | None = None, limit: int | None = None, timeout: int = 120,
           max_stubs: int = 8) -> VerifyResult:
    root = Path(res.root)
    out = VerifyResult(target=target)
    files = sorted({f.file for f in res.findings if Path(f.file).suffix in SRC_EXT and Path(f.file).suffix not in (".h", ".hpp", ".hh", ".hxx")})
    if limit:
        files = files[:limit]
    incs = [f"-I{d}" for d in (include_dirs or [])] + [f"-I{root}"]
    defs = [f"-D{d}" for d in (defines or [])]
    fatal_files: set[str] = set()
    with tempfile.TemporaryDirectory(prefix="landfall-stubs-") as stub_root:
        for rel in files:
            src = root / rel
            variant = target + ("_cxx" if src.suffix in CXX_EXT and not target.endswith(("_cxx", "_gpp")) else "")
            # A missing header stops the compiler at the first #include. Stub each missing header with an
            # empty file and retry, so the calls behind it are checked too ("stub-and-retry").
            stub_dir = Path(stub_root) / str(len(out.diagnostics))
            stub_dir.mkdir()
            failed = False
            for _attempt in range(max_stubs + 1):
                cmd = [*qcc_command(qcc), f"-V{variant}", "-fsyntax-only", *defs, *incs, f"-I{stub_dir}", str(src)]
                try:
                    cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=str(root),
                                        creationflags=CREATE_NO_WINDOW)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    out.diagnostics.append(Diagnostic(rel, 0, "error", f"could not run qcc: {exc}", None))
                    failed = True
                    break
                diags = parse_diagnostics(cp.stdout + "\n" + cp.stderr, root)
                out.diagnostics.extend(diags)
                missing = [d.symbol for d in diags if d.kind == "fatal error" and d.symbol and d.symbol.endswith(".h")]
                if cp.returncode != 0:
                    failed = True
                if not missing or not max_stubs:
                    if any(d.kind == "fatal error" for d in diags):
                        fatal_files.add(rel)
                    break
                stub = stub_dir / missing[0]
                if stub.exists():  # the stub did not help; stop
                    fatal_files.add(rel)
                    break
                stub.parent.mkdir(parents=True, exist_ok=True)
                stub.write_text("/* empty stub written by landfall verify */\n", encoding="utf-8")
            else:
                fatal_files.add(rel)
            if failed:
                out.failed_files += 1
            out.compiled += 1

    diag_syms = {(d.file, _norm(d.symbol)) for d in out.diagnostics if d.symbol}
    predicted = {}
    for f in res.findings:
        if f.guard or f.severity == "info" or f.file not in files:
            continue
        predicted[(f.file, _norm(f.symbol))] = f
    for key, f in predicted.items():
        item = {"file": f.file, "line": f.line, "symbol": f.symbol, "rule": f.rule}
        if key in diag_syms:
            out.confirmed.append(item)
        elif f.file in fatal_files:
            item["note"] = "file stopped at an earlier fatal error"
            out.unconfirmed.append(item)
        else:
            out.unconfirmed.append(item)
    for d in out.diagnostics:
        if d.symbol and (d.file, _norm(d.symbol)) not in predicted and d.kind != "warning":
            out.missed.append({"file": d.file, "line": d.line, "symbol": d.symbol, "message": d.message})
    return out

"""Scan a C/C++ source tree for things that need attention before it builds on QNX 8.0."""
from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .catalog import Catalog
from .lexer import join_continuations, scrub
from .rules import (ADVISORIES, API_GROUPS, LARGE_STACK_BYTES, LINUX_HEADER_PREFIXES, LINUX_ONLY_HEADERS,
                    LINUX_PATH_PREFIXES, REF, SEVERITY_ORDER)

SRC_EXT = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".inl", ".ipp", ".c++", ".h++"}
BUILD_NAMES = {"CMakeLists.txt", "Makefile", "makefile", "GNUmakefile", "configure.ac", "configure.in",
               "meson.build", "Makefile.am", "Makefile.in", "BUILD", "BUILD.bazel", "SConstruct"}
BUILD_EXT = {".cmake", ".mk", ".mak"}
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "build", "out", ".cache", "__pycache__", "third_party_cache"}

C_KEYWORDS = {
    "if", "for", "while", "switch", "return", "sizeof", "alignof", "_Alignof", "case", "do", "else", "goto",
    "defined", "decltype", "typeof", "__typeof__", "static_assert", "_Static_assert", "catch", "new", "delete",
    "throw", "noexcept", "alignas", "__attribute__", "__declspec", "asm", "__asm__", "operator", "template",
}

INCLUDE_RE = re.compile(r'^\s*#\s*include\s*([<"])([^>"]+)[>"]', re.M)
CALL_RE = re.compile(r"(?<![\w.>:])([A-Za-z_]\w*)\s*\(")
MEMBER_CALL_RE = re.compile(r"(?:\.|->|::)\s*([A-Za-z_]\w*)\s*\(")
DEF_RE = re.compile(
    r"^[ \t]*(?:static\s+|inline\s+|extern\s+|__inline\s+|STATIC\s+)*[A-Za-z_][\w \t\*]*?[\s\*]"
    r"([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:const\s*)?\{", re.M)
MACRO_DEF_RE = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)", re.M)
ARRAY_RE = re.compile(r"\b(char|unsigned\s+char|uint8_t|int8_t|int|uint32_t|int32_t|short|uint16_t|"
                      r"long|uint64_t|int64_t|double|float|wchar_t)\s+([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]")
TYPE_SIZE = {"char": 1, "unsigned char": 1, "uint8_t": 1, "int8_t": 1, "short": 2, "uint16_t": 2, "int": 4,
             "uint32_t": 4, "int32_t": 4, "float": 4, "wchar_t": 4, "long": 8, "uint64_t": 8, "int64_t": 8,
             "double": 8}
PP_RE = re.compile(r"^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)$")
QUOTED_SRC_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*"([^"]+\.(?:c|cc|cpp|cxx|inc|inl))"', re.M)
ERROR_RE = re.compile(r"^\s*#\s*error\b(.*)$")
LINUX_GUARD_RE = re.compile(r"__linux__|__linux\b|\blinux\b|__gnu_linux__|__GLIBC__")
# other platforms: code under these is not compiled for QNX either
OTHER_OS_RE = re.compile(r"\b(?:__ANDROID__|__APPLE__|__MACH__|_WIN32|_WIN64|WIN32|_MSC_VER|__MINGW32__|__CYGWIN__|"
                         r"__FreeBSD__|__OpenBSD__|__NetBSD__|__DragonFly__|__sun|__HAIKU__|__EMSCRIPTEN__|"
                         r"__wasi__|__Fuchsia__)\b")
GCC_BRANCH_RE = re.compile(r"(?<!!)defined\s*\(?\s*(?:__GNUC__|__ATOMIC_RELAXED|__GCC_ATOMIC)|#?__GNUC__\s*[>=]")
QNX_RE = re.compile(r"__QNX__|__QNXNTO__|\bQNX\b")
HAVE_GUARD_RE = re.compile(r"\b(?:HAVE|USE|ENABLE|WITH)_[A-Z0-9_]+")
# find_path(VAR sys/epoll.h) / check_include_file(sys/epoll.h VAR) / AC_CHECK_HEADERS([sys/epoll.h]) /
# cc.has_header('sys/epoll.h')
HOST_PROBE_RE = re.compile(
    r"\b(find_path|find_file|check_include_files?|CHECK_INCLUDE_FILES?|AC_CHECK_HEADERS?|has_header)"
    r"\s*\(\s*\[?\s*(?:[A-Za-z_][\w${}]*\s+)?['\"\[]?([\w/]+\.h)")


@dataclass
class Finding:
    rule: str
    severity: str  # blocker | warning | info
    title: str
    file: str
    line: int
    symbol: str
    message: str
    refs: list[str] = field(default_factory=list)
    guard: str | None = None  # preprocessor condition protecting this line, if any

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    root: str
    files_scanned: int = 0
    lines_scanned: int = 0
    build_files: list[str] = field(default_factory=list)
    build_systems: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    link_plan: dict[str, list[str]] = field(default_factory=dict)  # flag -> apis
    qnx_apis_used: int = 0
    project_defined: list[str] = field(default_factory=list)  # Linux APIs the project implements itself
    dependencies: list[dict] = field(default_factory=list)
    has_qnx_branch: bool = False

    def counts(self) -> dict[str, int]:
        c = {"blocker": 0, "warning": 0, "info": 0}
        for f in self.findings:
            if f.guard and f.severity != "info":
                continue
            c[f.severity] += 1
        return c

    def guarded_count(self) -> int:
        return sum(1 for f in self.findings if f.guard and f.severity != "info")


def _guard_for_lines(code: str) -> list[str | None]:
    """For every line, the innermost Linux/other-OS/feature guard text in effect (or None)."""
    return _pp_info(code)[0]


def _pp_info(code: str) -> tuple[list[str | None], list[bool]]:
    """Per line: (guard text or None, True if the innermost #if/#elif chain is an OS switch without QNX)."""
    stack: list[tuple[str, bool]] = []  # (condition text, in_else)
    chains: list[str] = []  # all conditions of the current #if/#elif chain, per level
    out: list[str | None] = []
    os_chain: list[bool] = []
    for raw in code.split("\n"):
        m = PP_RE.match(raw)
        if m:
            kind, rest = m.group(1), m.group(2).strip()
            if kind in ("if", "ifdef", "ifndef"):
                cond = rest if kind == "if" else (("!" if kind == "ifndef" else "") + rest)
                stack.append((cond, False))
                chains.append(cond)
            elif kind == "elif" and stack:
                stack[-1] = (rest, False)
                chains[-1] += " " + rest
            elif kind == "else" and stack:
                stack[-1] = (stack[-1][0], True)
            elif kind == "endif" and stack:
                stack.pop()
                chains.pop()
            out.append(None)
            os_chain.append(False)
            continue
        chain = chains[-1] if chains else ""
        occ = _occurrences(LINUX_GUARD_RE, chain) + [o for o, m in zip(_occurrences(OTHER_OS_RE, chain), OTHER_OS_RE.findall(chain)) if m != "_MSC_VER"]
        top_negated_branch = bool(stack) and not stack[-1][1] and len(occ) == 1 and not occ[0]
        # an OS switch: some branch requires an OS (#if __linux__ ... #else), or "#ifndef __linux__ / #error"
        # a chain that also offers a GCC branch is a compiler switch; qcc is GCC-based, so QNX takes that branch
        os_chain.append((any(occ) or top_negated_branch) and not QNX_RE.search(chain)
                        and not GCC_BRANCH_RE.search(chain))
        guard = None
        for cond, in_else in reversed(stack):
            if _applies(QNX_RE, cond, in_else):
                break  # e.g. "#if defined(__linux__) || defined(__QNX__)": this code is meant for QNX too
            if _applies(LINUX_GUARD_RE, cond, in_else) or _applies(OTHER_OS_RE, cond, in_else) \
                    or _applies(HAVE_GUARD_RE, cond, in_else):
                c = cond.strip()
                guard = (c[1:] if c.startswith("!") else "not " + c) if in_else else c
                break
        out.append(guard)
    return out, os_chain


def _occurrences(rx: re.Pattern, cond: str) -> list[bool]:
    """For each match of rx in cond: True if it is tested positively, False if negated (!X / !defined(X))."""
    occ = []
    for m in rx.finditer(cond):
        before = cond[:m.start()].replace(" ", "")
        occ.append(not (before.endswith("!") or before.endswith("!defined(") or before.endswith("!defined")))
    return occ


def _applies(rx: re.Pattern, cond: str, in_else: bool) -> bool:
    """Does the branch require the macro family rx to be defined?"""
    occ = _occurrences(rx, cond)
    if not occ:
        return False
    if not in_else:
        return any(occ) and ("||" not in cond or all(occ))
    return len(occ) == 1 and not occ[0]  # "#ifndef _WIN32 ... #else": the else branch is Windows-only


def _iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            yield Path(dirpath) / fn


def _rel(root: Path, p: Path) -> str:
    try:
        return p.relative_to(root).as_posix()
    except ValueError:
        return p.as_posix()


class Scanner:
    def __init__(self, catalog: Catalog, ports: list[str] | None = None, facts: dict | None = None):
        self.cat = catalog
        self.ports = {p.lower(): p for p in (ports or [])}
        # what a real target reported through landfall-probe (overrides the documentation view)
        self.facts = facts or {}
        self.api_rule: dict[str, dict] = {}
        self.header_rule: dict[str, dict] = {}
        for g in API_GROUPS:
            for a in g["apis"]:
                self.api_rule[a] = g
            for h in g["headers"]:
                self.header_rule[h] = g
        self.advisory: dict[str, dict] = {a: g for g in ADVISORIES for a in g["apis"]}

    # ------------------------------------------------------------------ files
    def scan(self, root: str | Path, max_bytes: int = 2_000_000, exclude: list[str] | None = None) -> ScanResult:
        root = Path(root).resolve()
        res = ScanResult(root=str(root))
        defined: set[str] = set()
        calls: list[tuple[str, int, str, str | None]] = []  # (file, line, name, guard)
        sources: list[Path] = []
        for p in _iter_files(root):
            if exclude and any(fnmatch.fnmatch(_rel(root, p), pat) for pat in exclude):
                continue
            if p.suffix.lower() in SRC_EXT:
                sources.append(p)
            elif p.name in BUILD_NAMES or p.suffix.lower() in BUILD_EXT:
                res.build_files.append(_rel(root, p))
        # pass 1: definitions, so that a project's own shims are not reported
        parsed = []
        included_under: dict[str, str] = {}
        for p in sources:
            try:
                if p.stat().st_size > max_bytes:
                    continue
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            code, strings = scrub(text)
            code = join_continuations(code)
            defined.update(DEF_RE.findall(code))
            defined.update(MACRO_DEF_RE.findall(code))
            guards, os_chain = _pp_info(code)
            parsed.append((p, text, code, strings, guards, os_chain))
            if "__QNX__" in code or "__QNXNTO__" in code:
                res.has_qnx_branch = True
            # a source file pulled in with #include "x.c" under a guard inherits that guard
            # (e.g. Redis/Valkey: #ifdef HAVE_EPOLL / #include "ae_epoll.c")
            for m in QUOTED_SRC_INCLUDE_RE.finditer(text):  # raw text: scrub() blanks the quoted name
                ln = text.count("\n", 0, m.start())
                g = guards[ln] if ln < len(guards) else None
                if g:
                    included_under.setdefault(Path(m.group(1)).name, g)
        # pass 2: findings
        for p, text, code, strings, guards, os_chain in parsed:
            rel = _rel(root, p)
            res.files_scanned += 1
            res.lines_scanned += text.count("\n") + 1
            inherited = included_under.get(p.name)
            if inherited:
                guards = [g or f"included under {inherited}" for g in guards]
            self._scan_includes(res, rel, code, guards)
            self._scan_calls(res, rel, code, guards, defined, calls)
            self._scan_strings(res, rel, strings, guards)
            self._scan_stack(res, rel, code, guards)
            self._scan_constants(res, rel, code, guards)
            self._scan_errors(res, rel, code, text, guards, os_chain)
        self._scan_build_files(res, root)
        res.project_defined = sorted(a for a in defined if a in self.api_rule and not self.cat.has(a))
        res.findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.guard is not None, f.rule, f.file, f.line))
        return res

    # ------------------------------------------------------------- per file
    def _add(self, res: ScanResult, **kw) -> None:
        res.findings.append(Finding(**kw))

    def _scan_includes(self, res, rel, code, guards):
        for m in INCLUDE_RE.finditer(code):
            if m.group(1) != "<":
                continue
            hdr = m.group(2).strip()
            line = code.count("\n", 0, m.start()) + 1
            guard = self._guard_at(guards, line)
            if self.cat.documents_header(hdr):
                continue
            on_target = self._fact("headers", hdr)
            if on_target is True:
                continue  # the real target ships it
            g = self.header_rule.get(hdr)
            if on_target is False:
                self._add(res, rule=g["id"] if g else "LF-LINUX-HEADER", severity="blocker",
                          title=g["title"] if g else "Header missing on target", file=rel, line=line,
                          symbol=f"<{hdr}>", guard=guard,
                          message=f"<{hdr}> is missing on the QNX target (confirmed by landfall-probe). "
                                  + (g["advice"] if g else "Guard it and add a __QNX__ branch."),
                          refs=[REF[r] for r in (g["refs"] if g else ["deep"])])
                continue
            if g:
                self._add(res, rule=g["id"], severity="blocker", title=g["title"], file=rel, line=line,
                          symbol=f"<{hdr}>", guard=guard,
                          message=f"<{hdr}> is not used by any API in the QNX 8.0 C Library Reference. "
                                  + g["advice"], refs=[REF[r] for r in g["refs"]])
            elif hdr.startswith(LINUX_HEADER_PREFIXES):
                self._add(res, rule="LF-LINUX-HEADER", severity="blocker", title="Linux kernel / glibc internal header",
                          file=rel, line=line, symbol=f"<{hdr}>", guard=guard,
                          message=f"<{hdr}> belongs to the Linux kernel or glibc tree. Guard it with "
                                  "#ifdef __linux__ and add a __QNX__ branch.",
                          refs=[REF["deep"]])
            elif hdr in LINUX_ONLY_HEADERS:
                self._add(res, rule="LF-HEADER-CHECK", severity="warning", title="Header to check on QNX",
                          file=rel, line=line, symbol=f"<{hdr}>", guard=guard,
                          message=f"<{hdr}> is common on Linux but no API page in the QNX 8.0 C Library Reference "
                                  "lists it. Check it exists in $QNX_TARGET/usr/include before relying on it.",
                          refs=[REF["libref"]])

    def _scan_calls(self, res, rel, code, guards, defined, calls):
        for m in CALL_RE.finditer(code):
            name = m.group(1)
            if name in C_KEYWORDS:
                continue
            line = code.count("\n", 0, m.start()) + 1
            # skip the line if it is a definition of this very name
            if name in defined and self._is_definition_line(code, m.start()):
                continue
            guard = self._guard_at(guards, line)
            if self.cat.has(name):
                res.qnx_apis_used += 1
                flag = self.cat.link_flag(name)
                if flag:
                    res.link_plan.setdefault(flag, [])
                    if name not in res.link_plan[flag]:
                        res.link_plan[flag].append(name)
                adv = self.advisory.get(name)
                if adv and name not in defined:
                    self._add(res, rule=adv["id"], severity=adv["severity"], title=adv["title"], file=rel,
                              line=line, symbol=name + "()", guard=guard, message=adv["advice"],
                              refs=[REF[r] for r in adv["refs"]])
                continue
            g = self.api_rule.get(name)
            if not g:
                continue
            if name in defined:
                continue  # the project ships its own implementation (a shim)
            on_target = self._fact("symbols", name)
            if on_target is True:
                self._add(res, rule="LF-UNDOCUMENTED", severity="info", title="Present on target, not documented",
                          file=rel, line=line, symbol=name + "()", guard=guard,
                          message=f"{name}() resolved on the QNX target (landfall-probe) but has no page in the "
                                  "QNX 8.0 C Library Reference. Check its semantics before relying on it.",
                          refs=[REF["libref"]])
                continue
            confirmed = " Confirmed absent on the target (landfall-probe)." if on_target is False else ""
            self._add(res, rule=g["id"], severity="blocker", title=g["title"], file=rel, line=line,
                      symbol=name + "()", guard=guard,
                      message=f"{name}() is not in the QNX 8.0 C Library Reference.{confirmed} " + g["advice"],
                      refs=[REF[r] for r in g["refs"]])

    @staticmethod
    def _is_definition_line(code: str, pos: int) -> bool:
        ls = code.rfind("\n", 0, pos) + 1
        le = code.find("\n", pos)
        line = code[ls: le if le >= 0 else len(code)]
        before = code[ls:pos].strip()
        return bool(before) and not before.endswith(("=", "(", ",", "return", "!", "&&", "||")) and \
            re.match(r"^[\w\s\*]+$", before) is not None and ";" not in line.split(")")[-1][:2]

    def _scan_strings(self, res, rel, strings, guards):
        for s in strings:
            v = s.value
            for pre in LINUX_PATH_PREFIXES:
                if v.startswith(pre) or (pre.endswith("/") and v == pre[:-1]):
                    self._add(res, rule="LF-PROCFS", severity="warning", title="Linux procfs / sysfs path",
                              file=rel, line=s.line, symbol=f'"{v[:60]}"', guard=self._guard_at(guards, s.line),
                              message="This path follows the Linux /proc or /sys layout. QNX has a /proc "
                                      "filesystem but not the Linux files under it; read the value through "
                                      "a documented API instead.", refs=[REF["deep"]])
                    break

    def _scan_stack(self, res, rel, code, guards):
        depth_at = _brace_depths(code)
        for m in ARRAY_RE.finditer(code):
            size = int(m.group(3)) * TYPE_SIZE.get(re.sub(r"\s+", " ", m.group(1)), 1)
            if size < LARGE_STACK_BYTES:
                continue
            line = code.count("\n", 0, m.start()) + 1
            prefix = code[code.rfind("\n", 0, m.start()) + 1:m.start()]
            if depth_at[m.start()] == 0 or "static" in prefix or "extern" in prefix:
                continue  # file-scope or static storage, not on the stack
            self._add(res, rule="LF-STACK", severity="warning", title="Large stack buffer",
                      file=rel, line=line, symbol=f"{m.group(2)}[{m.group(3)}]", guard=self._guard_at(guards, line),
                      message=f"{size // 1024} KiB local array. QNX's porting guide warns that qcc binaries get a much "
                              "smaller default stack than Linux GCC's 8 MB; raise it with "
                              "-Wl,-z,stack-size,<bytes> or move the buffer to the heap.",
                      refs=[REF["issues"]])

    def _scan_constants(self, res, rel, code, guards):
        for name, info in self.cat.constants.items():
            if info.get("mentioned") or self._fact("constants", name) is True:
                continue
            for m in re.finditer(r"\b" + re.escape(name) + r"\b", code):
                ls = code.rfind("\n", 0, m.start()) + 1
                if code[ls:m.start()].lstrip().startswith("#"):
                    continue  # #ifdef O_PATH style checks are fine
                line = code.count("\n", 0, m.start()) + 1
                self._add(res, rule="LF-CONSTANT", severity="warning", title="Flag not documented for QNX",
                          file=rel, line=line, symbol=name, guard=self._guard_at(guards, line),
                          message=f"{name} does not appear on the QNX 8.0 reference page of the function it "
                                  "belongs to. Check it is defined, or guard it with #ifdef.",
                          refs=[info["url"]])

    def _scan_errors(self, res, rel, code, text, guards, os_chain):
        raw_lines = text.split("\n")
        for i, raw in enumerate(code.split("\n"), start=1):
            if not ERROR_RE.match(raw) or i > len(raw_lines) or self._guard_at(guards, i):
                continue  # an #error inside another platform's branch does not stop QNX
            # only the fallback of an OS switch (#if __linux__ ... #elif __APPLE__ ... #else #error) matters;
            # compiler/word-size checks like "Unsupported bitmap size" are not about QNX
            if os_chain[i - 1]:
                self._add(res, rule="LF-PLATFORM-GATE", severity="warning", title="Platform gate (#error)",
                          file=rel, line=i, symbol="#error", guard=None,
                          message="An #error stops unknown platforms. Add a __QNX__ branch before it.",
                          refs=[REF["deep"]])

    def _fact(self, kind: str, name: str) -> bool | None:
        v = self.facts.get(kind, {}).get(name)
        return v if isinstance(v, bool) else None

    @staticmethod
    def _guard_at(guards, line):
        return guards[line - 1] if 0 < line <= len(guards) else None

    # -------------------------------------------------------- build files
    def _scan_build_files(self, res: ScanResult, root: Path) -> None:
        systems = set()
        deps: dict[str, dict] = {}
        for rel in res.build_files:
            p = root / rel
            name = p.name
            if name == "CMakeLists.txt" or p.suffix == ".cmake":
                systems.add("CMake")
            elif name in ("configure.ac", "configure.in", "Makefile.am"):
                systems.add("Autotools")
            elif name == "meson.build":
                systems.add("Meson")
            elif name in ("BUILD", "BUILD.bazel"):
                systems.add("Bazel")
            elif name.lower().endswith("makefile") or p.suffix in (".mk", ".mak"):
                systems.add("Make")
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            all_lines = text.split("\n")
            for i, ln in enumerate(all_lines, start=1):
                if "-fsplit-stack" in ln:
                    self._add(res, rule="LF-SPLIT-STACK", severity="blocker", title="-fsplit-stack",
                              file=rel, line=i, symbol="-fsplit-stack", guard=None,
                              message="QNX's porting guide: applications that rely on a growing stack "
                                      "(-fsplit-stack) may not be compiled by qcc.", refs=[REF["issues"]])
                probe = HOST_PROBE_RE.search(ln)
                # a QNX exclusion on this line or the next three (e.g. "if (HAVE_X AND NOT QNX)") is enough
                if probe and probe.group(2) in self.header_rule and \
                        not any("QNX" in x for x in all_lines[i - 1:i + 3]):
                    hdr = probe.group(2)
                    self._add(res, rule="LF-HOST-PROBE", severity="warning", title="Header probe can see the build host",
                              file=rel, line=i, symbol=f"{probe.group(1)}({hdr})", guard=None,
                              message=f"This build check turns on a {hdr} code path when the header is found. In a "
                                      "cross build it can find the Linux host's copy. Exclude QNX explicitly "
                                      "(e.g. 'AND NOT QNX') or search the sysroot only "
                                      "(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY).",
                              refs=[REF["deep"]])
                for dep in _deps_in_line(name, p.suffix, ln):
                    key = dep.lower()
                    d = deps.setdefault(key, {"name": dep, "file": rel, "line": i})
                    port = self._match_port(key)
                    if port:
                        d["qnx_port"] = port
        res.build_systems = sorted(systems)
        res.dependencies = sorted(deps.values(), key=lambda d: d["name"].lower())

    def _match_port(self, key: str) -> str | None:
        k = key.lower()
        cands = [k, k.removeprefix("lib"), "lib" + k, k.replace("_", "-"), k.replace("-", "_")]
        for c in cands:
            if c in self.ports:
                return self.ports[c]
        squash = {p.replace("-", "").replace("_", ""): v for p, v in self.ports.items()}
        for c in cands:
            c2 = c.replace("-", "").replace("_", "")
            if c2 in squash:
                return squash[c2]
        return None


FIND_PKG_RE = re.compile(r"find_package\s*\(\s*([A-Za-z0-9_\-+]+)", re.I)
PKG_CHECK_RE = re.compile(r"pkg_(?:check|search)_modules?\s*\(\s*\w+\s+(?:REQUIRED\s+|QUIET\s+|IMPORTED_TARGET\s+)*([^)]*)\)", re.I)
AC_LIB_RE = re.compile(r"AC_CHECK_LIB\s*\(\s*\[?([A-Za-z0-9_\-+]+)")
MESON_DEP_RE = re.compile(r"dependency\s*\(\s*'([^']+)'")
LFLAG_RE = re.compile(r"(?<![\w-])-l([A-Za-z][A-Za-z0-9_\-+]*)")
LINK_VAR_RE = re.compile(r"LDFLAGS|LDLIBS|LIBS|_LIBS|LDADD|_LIBADD")
SKIP_LIBS = {"c", "m", "pthread", "dl", "rt", "stdc++", "gcc", "gcc_s", "util", "socket", "threads",
             "pkgconfig", "git", "doxygen", "python", "python3", "pythoninterp", "perl", "bison", "flex",
             "sphinx", "cmake"}


def _deps_in_line(name: str, suffix: str, ln: str):
    s = ln.strip()
    if s.startswith("#") and not s.startswith("#include"):
        return
    for rx in (FIND_PKG_RE, AC_LIB_RE, MESON_DEP_RE):
        for m in rx.finditer(ln):
            dep = m.group(1)
            if dep.lower() not in SKIP_LIBS and not dep.startswith("$"):
                yield dep
    for m in PKG_CHECK_RE.finditer(ln):
        for tok in re.split(r"\s+", m.group(1).replace('"', " ").replace("'", " ")):
            tok = re.split(r"[<>=]", tok)[0]
            if tok and tok.upper() not in ("REQUIRED", "QUIET", "IMPORTED_TARGET") and not tok.startswith("$")                     and re.match(r"^[A-Za-z][\w.+-]*$", tok):
                yield tok
    if (name.lower().endswith("makefile") or suffix in (".mk", ".mak", ".am")) and LINK_VAR_RE.search(ln):
        for m in LFLAG_RE.finditer(ln):
            if m.group(1).lower() not in SKIP_LIBS:
                yield m.group(1)


def _brace_depths(code: str) -> list[int]:
    """1 where the position is inside a function body, else 0 (namespaces, structs, extern "C")."""
    inside = [0] * (len(code) + 1)
    stack: list[bool] = []
    for i, c in enumerate(code):
        inside[i] = 1 if (stack and stack[-1]) else 0
        if c == "{":
            in_fn = bool(stack and stack[-1])
            if not in_fn:
                j = i - 1
                while j >= 0 and code[j].isspace():
                    j -= 1
                tail = code[max(0, j - 12): j + 1]
                in_fn = code[j:j + 1] == ")" or tail.endswith(("const", "noexcept", "override"))
            stack.append(in_fn)
        elif c == "}" and stack:
            stack.pop()
    inside[len(code)] = 1 if (stack and stack[-1]) else 0
    return inside

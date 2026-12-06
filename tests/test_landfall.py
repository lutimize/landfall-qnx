import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from landfall import verify as verify_mod  # noqa: E402
from landfall.catalog import Catalog  # noqa: E402
from landfall.lexer import join_continuations, scrub  # noqa: E402
from landfall.report import to_html, to_json, to_markdown, to_sarif  # noqa: E402
from landfall.scaffold import write_scaffold  # noqa: E402
from landfall.scanner import Scanner, _guard_for_lines  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures"
MINI = json.loads((FIX / "mini_catalog.json").read_text(encoding="utf-8"))


def scan_fixture():
    return Scanner(Catalog(MINI), ["zlib", "libuv", "epoll"]).scan(FIX / "linuxy")


class LexerTests(unittest.TestCase):
    def test_comments_and_strings_are_blanked_but_lines_kept(self):
        src = 'a(); // b();\n/* c();\n d(); */ e("f();");\n'
        code, strings = scrub(src)
        self.assertEqual(code.count("\n"), src.count("\n"))
        self.assertIn("a()", code)
        self.assertNotIn("b()", code)
        self.assertNotIn("d()", code)
        self.assertNotIn("f()", code)
        self.assertEqual([s.value for s in strings], ["f();"])
        self.assertEqual(strings[0].line, 3)

    def test_digit_separator_is_not_a_char_literal(self):
        code, _ = scrub("int x = 1'000'000; foo();\n")
        self.assertIn("foo()", code)

    def test_continuations_keep_line_count(self):
        src = "#define X a \\\n  b\nint y;\n"
        out = join_continuations(src)
        self.assertEqual(out.count("\n"), src.count("\n"))
        self.assertTrue(out.split("\n")[0].startswith("#define X a"))
        self.assertEqual(out.split("\n")[2], "int y;")

    def test_guard_tracking(self):
        code = "#ifdef __linux__\nA\n#else\nB\n#endif\n#ifndef __linux__\nC\n#endif\n#if HAVE_EPOLL\nD\n#endif\n"
        g = _guard_for_lines(code)
        self.assertEqual(g[1], "__linux__")      # A
        self.assertIsNone(g[3])                  # B (else of linux)
        self.assertIsNone(g[6])                  # C (not linux)
        self.assertEqual(g[9], "HAVE_EPOLL")     # D


class ScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = scan_fixture()
        cls.by_symbol = {}
        for f in cls.res.findings:
            cls.by_symbol.setdefault(f.symbol, []).append(f)

    def test_epoll_calls_and_header_are_blockers(self):
        for sym in ("epoll_create1()", "epoll_wait()", "<sys/epoll.h>"):
            self.assertIn(sym, self.by_symbol, sym)
            self.assertEqual(self.by_symbol[sym][0].severity, "blocker")
            self.assertEqual(self.by_symbol[sym][0].rule, "LF-EPOLL")

    def test_comment_and_string_mentions_are_ignored(self):
        lines = [f.line for f in self.by_symbol["epoll_wait()"]]
        self.assertEqual(lines, [31])

    def test_eventfd_and_linux_header(self):
        self.assertEqual(self.by_symbol["eventfd()"][0].rule, "LF-FD-OBJECTS")
        self.assertEqual(self.by_symbol["<linux/limits.h>"][0].rule, "LF-LINUX-HEADER")

    def test_linux_guarded_code_is_marked_not_counted(self):
        f = self.by_symbol["inotify_add_watch()"][0]
        self.assertEqual(f.guard, "__linux__")
        counted = self.res.counts()
        open_blockers = [x for x in self.res.findings if x.severity == "blocker" and not x.guard]
        self.assertEqual(counted["blocker"], len(open_blockers))

    def test_project_shim_is_not_reported(self):
        self.assertNotIn("timerfd_create()", self.by_symbol)
        self.assertIn("timerfd_create", self.res.project_defined)

    def test_link_plan_has_socket(self):
        self.assertEqual(self.res.link_plan.get("-lsocket"), ["socket"])

    def test_fork_is_an_advisory(self):
        self.assertEqual(self.by_symbol["fork()"][0].severity, "info")

    def test_stack_buffer_only_inside_function(self):
        stack = [f for f in self.res.findings if f.rule == "LF-STACK"]
        self.assertEqual([f.symbol for f in stack], ["scratch[1048576]"])

    def test_procfs_path_and_constant(self):
        self.assertIn('"/proc/self/exe"', self.by_symbol)
        self.assertEqual(self.by_symbol["O_PATH"][0].rule, "LF-CONSTANT")
        self.assertNotIn("O_CLOEXEC", self.by_symbol)

    def test_platform_gate_and_split_stack(self):
        # only the fallback of the OS switch; the #error inside "#ifdef _WIN32" never fires on QNX
        self.assertEqual([(f.file, f.line) for f in self.by_symbol["#error"]], [("src/platform.h", 6)])
        self.assertEqual(self.by_symbol["-fsplit-stack"][0].severity, "blocker")

    def test_host_header_probe(self):
        probes = [f for f in self.res.findings if f.rule == "LF-HOST-PROBE"]
        # line 8 is followed by "if (HAVE_SYS_EPOLL_H AND NOT QNX)", so only the eventfd probe is reported
        self.assertEqual([(f.line, f.symbol) for f in probes], [(16, "check_include_file(sys/eventfd.h)")])

    def test_with_guard_is_recognised(self):
        g = _guard_for_lines("#ifdef WITH_EPOLL\nx\n#endif\n")
        self.assertEqual(g[1], "WITH_EPOLL")

    def test_dependencies_matched_to_qnx_ports(self):
        deps = {d["name"]: d.get("qnx_port") for d in self.res.dependencies}
        self.assertEqual(deps.get("ZLIB"), "zlib")
        self.assertEqual(deps.get("libuv"), "libuv")
        self.assertIn("CMake", self.res.build_systems)


class OutputTests(unittest.TestCase):
    def setUp(self):
        self.res = scan_fixture()

    def test_all_formats_render(self):
        j = json.loads(to_json(self.res, MINI))
        self.assertGreater(j["summary"]["blockers"], 0)
        sarif = json.loads(to_sarif(self.res, MINI))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), len(self.res.findings))
        self.assertIn("LF-EPOLL", to_markdown(self.res, MINI))
        h = to_html(self.res, MINI, "linuxy")
        self.assertIn("landfall · linuxy", h)
        self.assertIn("epoll_create1()", h)

    def test_html_escapes_untrusted_text(self):
        self.res.findings[0].symbol = "<script>x</script>"
        h = to_html(self.res, MINI, "<b>p</b>")
        self.assertNotIn("<script>x</script>", h)
        self.assertNotIn("<b>p</b>", h)

    def test_scaffold(self):
        with tempfile.TemporaryDirectory() as d:
            paths = write_scaffold(self.res, d)
            names = {p.name for p in paths}
            self.assertEqual(names, {"qnx-toolchain.cmake", "build-qnx.sh", "PORTING-CHECKLIST.md"})
            tc = (Path(d) / "qnx-toolchain.cmake").read_text(encoding="utf-8")
            self.assertIn("set(CMAKE_SYSTEM_NAME QNX)", tc)
            self.assertIn("gcc_ntox86_64", tc)
            self.assertIn("link_libraries(socket)", tc)
            self.assertIn("-Wl,-z,stack-size,8388608", tc)
            cl = (Path(d) / "PORTING-CHECKLIST.md").read_text(encoding="utf-8")
            self.assertIn("ZLIB: reuse qnx-ports build-files/ports/zlib", cl)


class VerifyTests(unittest.TestCase):
    def test_diagnostics_are_mapped_to_findings(self):
        res = scan_fixture()
        root = Path(res.root)
        fake_err = (
            f"{root / 'src' / 'loop.c'}:3:10: fatal error: sys/epoll.h: No such file or directory\n"
            "compilation terminated.\n")

        def fake_run(cmd, **kw):
            self.assertIn("-Vgcc_ntox86_64", cmd)
            self.assertIn("-fsyntax-only", cmd)
            return subprocess.CompletedProcess(cmd, 1, "", fake_err if cmd[-1].endswith("loop.c") else "")

        with mock.patch.object(verify_mod.subprocess, "run", side_effect=fake_run):
            vr = verify_mod.verify(res, "qcc")
        self.assertEqual(vr.compiled, 1)  # only loop.c has source findings outside headers
        self.assertEqual([c["symbol"] for c in vr.confirmed], ["<sys/epoll.h>"])
        self.assertTrue(all(u.get("note") for u in vr.unconfirmed))
        self.assertEqual(vr.missed, [])

    def test_stub_and_retry_against_a_toolchain_without_linux_headers(self):
        """End to end with tests/fake_qcc.py run as a real subprocess (no mocking)."""
        res = scan_fixture()
        fake = [sys.executable, str(Path(__file__).resolve().parent / "fake_qcc.py")]
        vr = verify_mod.verify(res, fake)
        confirmed = {c["symbol"] for c in vr.confirmed}
        # headers are stubbed one after another, then the calls behind them are reached
        self.assertTrue({"<sys/epoll.h>", "<sys/eventfd.h>", "<linux/limits.h>", "epoll_create1()",
                         "epoll_wait()", "eventfd()"} <= confirmed, confirmed)
        self.assertEqual(vr.missed, [])

    def test_without_stubs_only_the_first_header_is_confirmed(self):
        res = scan_fixture()
        fake = [sys.executable, str(Path(__file__).resolve().parent / "fake_qcc.py")]
        vr = verify_mod.verify(res, fake, max_stubs=0)
        self.assertEqual([c["symbol"] for c in vr.confirmed], ["<sys/epoll.h>"])

    def test_missed_symbols_are_reported(self):
        res = scan_fixture()
        root = Path(res.root)
        out = f"{root / 'src' / 'loop.c'}:20:5: error: 'mystery_call' was not declared in this scope\n"
        with mock.patch.object(verify_mod.subprocess, "run",
                               return_value=subprocess.CompletedProcess([], 1, "", out)):
            vr = verify_mod.verify(res, "qcc")
        self.assertEqual(vr.missed[0]["symbol"], "mystery_call")


class ProbeTests(unittest.TestCase):
    def test_probe_generation(self):
        from landfall.probe import generate
        with tempfile.TemporaryDirectory() as d:
            names = {p.name for p in generate(d)}
            self.assertEqual(names, {"probe_headers.c", "probe_symbols.c", "probe_main.c", "Makefile", "checks.json"})
            sym = (Path(d) / "probe_symbols.c").read_text(encoding="utf-8")
            self.assertIn("extern void epoll_create1(void) __attribute__((weak));", sym)
            self.assertNotIn("#include <sys", sym)  # no real prototypes in the weak-symbol unit
            hdr = (Path(d) / "probe_headers.c").read_text(encoding="utf-8")
            self.assertIn("#if __has_include(<sys/epoll.h>)", hdr)
            self.assertIn("#ifdef O_PATH", hdr)
            mk = (Path(d) / "Makefile").read_text(encoding="utf-8")
            self.assertIn("qcc -V$(VARIANT)", mk)

    def test_target_facts_override_the_documentation_view(self):
        facts = {"landfall_probe": 1, "symbols": {"epoll_create1": True, "eventfd": False},
                 "headers": {"sys/epoll.h": True}, "constants": {"O_PATH": True}}
        res = Scanner(Catalog(MINI), [], facts).scan(FIX / "linuxy")
        by = {}
        for f in res.findings:
            by.setdefault(f.symbol, []).append(f)
        self.assertEqual(by["epoll_create1()"][0].rule, "LF-UNDOCUMENTED")
        self.assertEqual(by["epoll_create1()"][0].severity, "info")
        self.assertNotIn("<sys/epoll.h>", by)
        self.assertNotIn("O_PATH", by)
        self.assertIn("Confirmed absent", by["eventfd()"][0].message)
        self.assertEqual(by["epoll_wait()"][0].severity, "blocker")  # not probed: documentation view stays


class RealCatalogTests(unittest.TestCase):
    """Runs only when data/qnx80_libc_catalog.json has been built."""

    def setUp(self):
        p = ROOT / "landfall" / "data" / "qnx80_libc_catalog.json"
        if not p.exists():
            self.skipTest("catalog not built")
        self.cat = Catalog(json.loads(p.read_text(encoding="utf-8")))

    def test_catalog_has_core_posix_and_qnx_apis(self):
        for name in ("open", "read", "pthread_create", "MsgSend", "ChannelCreate", "socket"):
            self.assertTrue(self.cat.has(name), name)
        self.assertGreater(self.cat.data["count"], 1500)

    def test_socket_links_libsocket(self):
        self.assertEqual(self.cat.link_flag("socket"), "-lsocket")

    def test_epoll_is_not_documented(self):
        self.assertFalse(self.cat.has("epoll_create1"))


if __name__ == "__main__":
    unittest.main()

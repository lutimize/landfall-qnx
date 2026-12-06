# landfall

**Will your Linux C/C++ code land on QNX 8.0?** landfall is a host-side porting auditor for
[QNX SDP 8.0](https://qnx.software/en/developers/get-started/qnx-everywhere). Point it at a source
tree and it tells you, file by file and line by line, what will stop that code from building on
QNX OS 8.0, what is already safely fenced off behind `#ifdef __linux__`, which `-l` flags `qcc`
will need, and which of your dependencies already have a QNX port. Then it writes the QNX
toolchain file and a porting checklist, and checks its own predictions against the real `qcc`
and a real QNX target.

Category: **Developer Tooling & Host Tools** (QNX Global Hackathon 2026).

```
$ python -m landfall scan ../mosquitto-2.0.15
landfall 0.1.0: /src/mosquitto-2.0.15
  298 files, 70490 lines, build: CMake, Make
  blockers 0  warnings 1  advisories 1  already guarded 13
  warning  LF-HOST-PROBE    src/CMakeLists.txt:80  find_path(sys/epoll.h)
  info     LF-FORK          src/mosquitto.c:148  fork()
  link plan: -lm (2 APIs)  -lsocket (22 APIs)
  deps with a QNX port: cares->c-ares, cJSON->cJSON, cunit->cunit, libwebsockets->libwebsockets, websockets->libwebsockets
```

That one warning is the exact line the [qnx-ports](https://github.com/qnx-ports/mosquitto/compare/v2.0.15...qnx_v2.0.15)
maintainers had to change to port mosquitto 2.0.15 (`if (HAVE_SYS_EPOLL_H AND NOT QNX)`): in a
cross build, `find_path()` can find the Linux host's `sys/epoll.h` and switch on the epoll backend
that QNX does not have.

## Why

QNX's own [Porting Guide](https://www.qnx.com/developers/docs/qnxeverywhere/com.qnx.doc.qpg/topic/porting_Deep_analysis.html)
tells you to audit a Linux component before porting it: system libraries (glibc vs QNX libc),
kernel features such as `epoll()`, `fork()`/`vfork()`, Linux-only calls like `eventfd()`,
`signalfd()` and `timerfd()`, stack size, and feature macros. Today that audit is grep and
guesswork. landfall makes it a repeatable command with a report you can hand to a team or run in CI.

## What it checks

| Rule | What | Source of truth |
|---|---|---|
| `LF-EPOLL`, `LF-FD-OBJECTS`, `LF-INOTIFY`, `LF-ZEROCOPY`, `LF-ASYNCIO`, `LF-NAMESPACES`, `LF-AFFINITY`, `LF-SYSINFO`, `LF-RAWSYSCALL`, `LF-GLIBC`, `LF-PORTIO` | Linux-only APIs and headers that have **no page in the QNX SDP 8.0 C Library Reference** | `landfall/data/qnx80_libc_catalog.json`, built from the public reference (see below) |
| `LF-LINUX-HEADER`, `LF-HEADER-CHECK` | `<linux/...>`, `<asm/...>`, `<bits/...>` and other Linux headers no QNX API page uses | catalog header index |
| `LF-CONSTANT` | Flags such as `O_PATH`, `MAP_POPULATE`, `CLOCK_BOOTTIME` that are not on the QNX page of the function they belong to | the `open()`, `mmap()`, `clock_gettime()` pages |
| `LF-PROCFS` | Linux `/proc` and `/sys` file paths | Porting Guide |
| `LF-STACK` | Local arrays of 64 KiB or more (qcc's default stack is much smaller than GCC-on-Linux's 8 MB) | Porting Guide, "Differences in process's stack size" |
| `LF-SPLIT-STACK` | `-fsplit-stack` in build files | Porting Guide |
| `LF-HOST-PROBE` | Header probes (`find_path`, `check_include_file`, `AC_CHECK_HEADERS`, `has_header`) for Linux-only headers without a QNX exclusion | cross-build behaviour, mosquitto port |
| `LF-PLATFORM-GATE` | `#error` at the end of an OS switch that has no `__QNX__` branch | Porting Guide |
| `LF-FORK` (advisory) | `fork()`/`vfork()`: QNX's guide prefers `spawn()`/`posix_spawn()` | Porting Guide |

Everything inside a branch that QNX never compiles (`#ifdef __linux__`, `#ifdef __APPLE__`,
`#ifdef HAVE_EPOLL`, `#ifdef WITH_EPOLL`, a `.c` file that is `#include`d under such a guard) is
reported as **already guarded** and not counted. A project's own shim (for example its own
`timerfd_create()`) is recognised and not reported.

It also produces:

- **Link plan for qcc**: every documented QNX API the code calls, grouped by the library the
  reference says to link (for example socket APIs need `-l socket`).
- **Dependencies vs qnx-ports**: `find_package`, `pkg_check_modules`, `AC_CHECK_LIB`, meson
  `dependency()` and `-l` flags matched against the ports in
  [qnx-ports/build-files](https://github.com/qnx-ports/build-files/tree/main/ports).

## Install and run (host: Windows, macOS or Linux)

Python 3.10+ and nothing else (standard library only).

```sh
git clone https://github.com/lutimize/landfall-qnx && cd landfall-qnx
python -m landfall scan path/to/project                         # summary in the terminal
python -m landfall scan path/to/project --html report.html     # the report shown in the demo
python -m landfall scan path/to/project -f sarif -o landfall.sarif   # GitHub code scanning
python -m landfall scan path/to/project --exclude "deps/*" --fail-on blocker   # CI gate
python -m landfall scaffold path/to/project                     # writes path/to/project/qnx/
python -m landfall explain epoll_wait                           # what QNX 8.0 documents
python -m unittest discover -s tests                            # test suite
```

New to it? Follow the 20-minute [codelab](docs/CODELAB.md).

`scaffold` writes:

- `qnx/qnx-toolchain.cmake`: CMake's QNX cross-compile recipe with the `gcc_ntox86_64` /
  `gcc_ntoaarch64le` switch from the QNX Porting Guide, plus `link_libraries(socket)` and an
  8 MB stack flag when the scan says they are needed.
- `qnx/build-qnx.sh`: sources `qnxsdp-env.sh` and cross-builds with CMake.
- `qnx/PORTING-CHECKLIST.md`: every open finding as a checkbox, grouped by file.

## Closing the loop on real QNX 8.0

The catalog says what QNX *documents*. Two commands check what QNX *actually does*:

**`landfall verify`** runs `qcc -V<target> -fsyntax-only` on every flagged file and maps the
compiler's diagnostics back to the findings: confirmed, missed, or not reproduced.

```sh
source ~/qnx800/qnxsdp-env.sh
python -m landfall verify path/to/project --target gcc_ntox86_64 -o verify.json
```

**`landfall probe-gen`** writes a small C program (`landfall-probe`) that you build with `qcc`
and run on the target (QEMU or Raspberry Pi 5). It reports which headers exist
(`__has_include`), which flags are defined (`#ifdef`) and which functions resolve at run time
(weak symbol references), as JSON. Feed it back and the scan uses the target's answer instead
of the documentation's:

```sh
python -m landfall probe-gen probe && cd probe && make            # QNX SDP environment
# copy landfall-probe to the target, then on the target:
./landfall-probe > facts.json
# back on the host:
python -m landfall scan path/to/project --target-facts facts.json --html report.html
```

An API that resolves on the target but has no reference page is reported as
`LF-UNDOCUMENTED` (info) instead of a blocker; one that is missing on the target is marked
"confirmed absent".

## Build and run on QNX (what the judges asked for)

- QNX version: QNX SDP 8.0 (QNX Everywhere, non-commercial licence)
- Targets: QEMU x86_64 (QNX quick start target image), Raspberry Pi 5 (aarch64)
- Toolchain: `qcc` with `-Vgcc_ntox86_64` or `-Vgcc_ntoaarch64le`, CMake toolchain file from `landfall scaffold`
- Host tool: Python 3.10+, runs on Windows, macOS and Linux hosts

## How QNX is used (where to look)

- `landfall/data/qnx80_libc_catalog.json`: 2,153 QNX SDP 8.0 C library entries with header, link
  library and classification, built by `tools/build_catalog.py` from the public
  [C Library Reference](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/about.html).
  It stores facts only (names, headers, `-l` flag, classification, URL), no documentation text.
- `landfall/verify.py`: drives `qcc -V<variant>` from QNX SDP 8.0.
- `landfall/probe.py`: generates the on-target probe (built with `qcc`, run on QNX 8.0).
- `landfall/scaffold.py`: QNX CMake toolchain file and `qnxsdp-env.sh` build script.
- `landfall/data/qnx_ports_snapshot.json`: the port list of qnx-ports/build-files.

## Validation

- 29 unit tests (`python -m unittest discover -s tests`), including an end-to-end `verify` run
  against `tests/fake_qcc.py`, a stand-in toolchain without the Linux headers, and checks that
  the tests fail when a guard in the scanner is removed.
- Real projects, scanned with the shipped catalog:

| project | lines | blockers | warnings | already guarded | note |
|---|---|---|---|---|---|
| mosquitto 2.0.15 | 70,490 | 0 | 1 | 13 | the warning is the CMake line the qnx-ports port changed |
| valkey 8.0.1 | 295,910 | 17 | 13 | 52 | all 17 blockers are in vendored `deps/jemalloc`; with `--exclude "deps/*"`: 0 blockers |
| nghttp2 1.64.0 | 148,675 | 2 | 2 | 0 | blockers are in the Linux-only eBPF helper `bpf/`; the real port's one source change (`<sys/time.h>`) is not detected |

- On QNX SDP 8.0: `python tools/validate_on_qnx.py` builds `landfall-probe` with `qcc` for
  x86_64 and aarch64, runs `verify` and writes the numbers to `docs/VALIDATION.md`.

## Limits (read before trusting a report)

- "Not documented" means "no page in the QNX 8.0 C Library Reference". It is a strong signal,
  not proof; `verify` and the probe turn it into proof.
- It is a lexical scanner, not a compiler. It does not expand macros or follow `#include`
  chains into system headers. It does not know which `HAVE_*` macros your build system will
  define on QNX; that is why guarded findings are listed separately instead of hidden.
- Type-level differences are out of scope. Example: the nghttp2 1.64.0 port only needed
  `#include <sys/time.h>` for `struct timeval`; landfall does not catch that.

## Rebuilding the data

```sh
python tools/build_catalog.py --cache .cache/libref     # ~1,500 pages, cached, polite rate
python tools/snapshot_ports.py
```

## Acknowledgements

Built with help from Claude Code (AI coding assistant). Rules and facts come from the public QNX
SDP 8.0 documentation and QNX Porting Guide; each finding links to its source.

## License

MIT, see [LICENSE](LICENSE). QNX is a trademark of BlackBerry Limited; this project is not
affiliated with or endorsed by BlackBerry or QNX.

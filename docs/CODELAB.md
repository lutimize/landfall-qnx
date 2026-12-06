# Codelab: is this Linux library ready for QNX 8.0? (about 20 minutes)

You have a C or C++ project that builds on Linux and you want to know what it will take to build
it for QNX OS 8.0. In this codelab you audit a real project (Eclipse Mosquitto 2.0.15), read the
report, generate the QNX build files, and check the predictions with the QNX toolchain.

What you need:

- Python 3.10 or newer (Windows, macOS or Linux)
- for steps 5 and 6: QNX SDP 8.0 from [QNX Everywhere](https://qnx.software/en/developers/get-started/qnx-everywhere)
  (free non-commercial licence, myQNX account required)

## 1. Get landfall and a project to audit

```sh
git clone https://github.com/lutimize/landfall-qnx
cd landfall-qnx
curl -L -o mosquitto-2.0.15.tar.gz https://github.com/eclipse-mosquitto/mosquitto/archive/refs/tags/v2.0.15.tar.gz
tar -xzf mosquitto-2.0.15.tar.gz
```

## 2. Run the audit

```sh
python -m landfall scan mosquitto-2.0.15 --html mosquitto.html
```

```
  298 files, 70490 lines, build: CMake, Make
  blockers 0  warnings 1  advisories 1  already guarded 13
  warning  LF-HOST-PROBE    src/CMakeLists.txt:80  find_path(sys/epoll.h)
  info     LF-FORK          src/mosquitto.c:148  fork()
  link plan: -lm (2 APIs)  -lsocket (22 APIs)
  deps with a QNX port: cares->c-ares, cJSON->cJSON, cunit->cunit, libwebsockets->libwebsockets, websockets->libwebsockets
```

How to read it:

- **blockers** are APIs or headers with no page in the QNX SDP 8.0 C Library Reference, outside
  any `#ifdef` that QNX skips. Zero here.
- **already guarded** (13) are Linux-only lines that sit behind a guard QNX never enables. Open the
  HTML report: they are the epoll backend in `src/mux_epoll.c`, behind `#ifdef WITH_EPOLL`.
- The one **warning** explains why that guard still matters: `src/CMakeLists.txt:80` turns
  `WITH_EPOLL` on whenever `find_path()` finds `sys/epoll.h`. In a cross build that search can find
  the Linux host's header. This is the line the qnx-ports maintainers changed to
  `if (HAVE_SYS_EPOLL_H AND NOT QNX)` when they ported this version.
- The **link plan** lists the QNX libraries the reference names for the APIs the code calls.
  Socket APIs are in libsocket on QNX, so the link line needs `-l socket`.

## 3. Ask about a single API

```sh
python -m landfall explain epoll_wait
python -m landfall explain inotify_add_watch
```

`epoll_wait` has no QNX 8.0 reference page; the QNX porting guide points to `poll()`, `select()`
or `devctl()`. `inotify_add_watch` does exist on QNX 8.0, in libfsnotify, and needs the `fsevmgr`
service on the target.

## 4. Generate the QNX build files

```sh
python -m landfall scaffold mosquitto-2.0.15
```

This writes `mosquitto-2.0.15/qnx/`:

- `qnx-toolchain.cmake`: CMake's QNX cross-compile recipe (`qcc`, `q++`,
  `gcc_ntox86_64` or `gcc_ntoaarch64le`) plus `link_libraries(m socket)` from the link plan
- `build-qnx.sh`: sources `qnxsdp-env.sh` and runs CMake with that toolchain file
- `PORTING-CHECKLIST.md`: each open finding as a checkbox

Fix the warning the way the port did:

```cmake
find_path(HAVE_SYS_EPOLL_H sys/epoll.h)
if (HAVE_SYS_EPOLL_H AND NOT QNX)
	add_definitions("-DWITH_EPOLL")
endif()
```

Run the scan again: the warning is gone.

## 5. Check the predictions with qcc

In a shell with the QNX SDP environment (`source ~/qnx800/qnxsdp-env.sh` on Linux,
`qnxsdp-env.bat` on Windows):

```sh
python -m landfall verify path/to/project --target gcc_ntox86_64 -o verify.json
```

`verify` compiles every file that has an open finding with `qcc -fsyntax-only`. When a Linux
header is missing it writes an empty stub for it and compiles again, so the calls behind the
include are checked too. `verify.json` lists the findings qcc confirmed, the ones it did not
reproduce, and any qcc errors landfall missed.

## 6. Ask the target itself

```sh
python -m landfall probe-gen probe
cd probe && make            # builds landfall-probe with qcc -Vgcc_ntox86_64
```

Copy `landfall-probe` to your QNX 8.0 target (QEMU image or Raspberry Pi 5), run it and save
its output:

```sh
./landfall-probe > facts.json
```

The probe checks headers with `__has_include`, flags with `#ifdef` and functions with weak
symbol references that the dynamic linker resolves at run time. Back on the host:

```sh
python -m landfall scan path/to/project --target-facts facts.json --html report.html
```

Now an API that exists on the target but has no reference page shows up as `LF-UNDOCUMENTED`
(info), and one that the target lacks is marked "confirmed absent".

## 7. Keep it in CI

```sh
python -m landfall scan . --exclude "third_party/*" -f sarif -o landfall.sarif --fail-on blocker
```

Upload `landfall.sarif` with GitHub's code scanning action and every pull request that adds a
Linux-only call gets a review comment before it breaks the QNX build.

"""A stand-in for qcc used by the tests: a toolchain that lacks the Linux headers and functions.

-V            prints a target list
-o out ...    writes an empty output file (pretends to link)
-fsyntax-only stops with 'fatal error: X: No such file or directory' at the first Linux-only include
              that no -I directory provides; otherwise warns about implicit declarations of Linux-only
              functions, like GCC does for C.
"""
import os
import re
import sys

LINUX_ONLY_HEADERS = {"sys/epoll.h", "sys/eventfd.h", "sys/inotify.h", "sys/signalfd.h", "sys/timerfd.h"}
LINUX_ONLY_FUNCS = {"epoll_create1", "epoll_wait", "epoll_ctl", "eventfd", "signalfd", "timerfd_create"}

args = sys.argv[1:]
if args == ["-V"]:
    print("gcc_ntoaarch64le\ngcc_ntox86_64 (default)")
    sys.exit(0)
if "-o" in args:
    open(args[args.index("-o") + 1], "wb").close()
    sys.exit(0)
inc_dirs = [a[2:] for a in args if a.startswith("-I")]
src = args[-1]
lines = open(src, encoding="utf-8", errors="replace").read().split("\n")
# like the real compiler for QNX, skip "#ifdef __linux__" blocks (simple, non-nested fixture case)
skip = False
for i, line in enumerate(lines):
    s = line.strip()
    if s.startswith("#ifdef __linux__"):
        skip = True
    elif skip and s.startswith("#endif"):
        skip = False
        lines[i] = ""
    if skip:
        lines[i] = ""
for i, line in enumerate(lines, start=1):
    m = re.match(r'\s*#\s*include\s*<([^>]+)>', line)
    if m:
        h = m.group(1)
        if (h in LINUX_ONLY_HEADERS or h.startswith("linux/")) and \
                not any(os.path.exists(os.path.join(d, h)) for d in inc_dirs):
            print(f"{src}:{i}:10: fatal error: {h}: No such file or directory", file=sys.stderr)
            print("compilation terminated.", file=sys.stderr)
            sys.exit(1)
warned = set()
for i, line in enumerate(lines, start=1):
    code = line.split("//")[0]
    if code.lstrip().startswith(("/*", "*")) or '"' in code and "(" not in code.split('"')[0]:
        continue
    for m in re.finditer(r"\b(\w+)\s*\(", code):
        name = m.group(1)
        if name in LINUX_ONLY_FUNCS and name not in warned:
            warned.add(name)
            print(f"{src}:{i}:{m.start() + 1}: warning: implicit declaration of function '{name}' "
                  f"[-Wimplicit-function-declaration]", file=sys.stderr)
sys.exit(0)

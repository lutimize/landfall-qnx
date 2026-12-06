"""Porting rules for Linux -> QNX 8.0.

Every rule points at a public QNX source. Whether an API is *documented* on QNX 8.0
is never hard-coded here: the scanner asks the catalog built from the QNX SDP 8.0
C Library Reference (landfall/data/qnx80_libc_catalog.json). The rule text only adds the
porting advice that QNX's own Porting Guide gives.
"""
from __future__ import annotations

QPG = "https://www.qnx.com/developers/docs/qnxeverywhere/com.qnx.doc.qpg/topic/"
DOC80 = "https://www.qnx.com/developers/docs/8.0/"
REF = {
    "deep": QPG + "porting_Deep_analysis.html",
    "shim": QPG + "sysarch_Create_shim.html",
    "issues": QPG + "sysarch_Issues.html",
    "existing": QPG + "port_Existing_ports.html",
    "multiarch": QPG + "porting_Multi-arch.html",
    "crossenv": QPG + "porting_QNX_cross_env.html",
    "linking": DOC80 + "com.qnx.doc.neutrino.prog/topic/devel_LINKINGYOUR.html",
    "qcc": DOC80 + "com.qnx.doc.neutrino.utilities/topic/q/qcc.html",
    "libref": DOC80 + "com.qnx.doc.neutrino.lib_ref/topic/about.html",
    "epoll_port": "https://github.com/qnx-ports/build-files/tree/main/ports/epoll",
    "inotify": DOC80 + "com.qnx.doc.neutrino.lib_ref/topic/i/inotify_init.html",
    "threadctl": DOC80 + "com.qnx.doc.neutrino.lib_ref/topic/t/threadctl.html",
}

# Groups of Linux-specific APIs. "advice" is shown when the API is missing from the
# QNX 8.0 C Library Reference; "advice_present" (optional) when it is documented
# but QNX's porting guide still recommends a look.
API_GROUPS: list[dict] = [
    {
        "id": "LF-EPOLL",
        "title": "epoll event loop",
        "apis": ["epoll_create", "epoll_create1", "epoll_ctl", "epoll_wait", "epoll_pwait", "epoll_pwait2"],
        "headers": ["sys/epoll.h"],
        "advice": "QNX's porting guide lists epoll() among the kernel features to audit and points to poll(), "
                  "select() or devctl() for event handling. A community epoll port also exists in qnx-ports.",
        "refs": ["deep", "epoll_port"],
    },
    {
        "id": "LF-FD-OBJECTS",
        "title": "Linux fd-based event objects (eventfd / signalfd / timerfd)",
        "apis": ["eventfd", "eventfd_read", "eventfd_write", "signalfd", "timerfd_create",
                 "timerfd_settime", "timerfd_gettime"],
        "headers": ["sys/eventfd.h", "sys/signalfd.h", "sys/timerfd.h"],
        "advice": "QNX's porting guide names eventfd(), signalfd() and timerfd() as Linux calls without direct "
                  "QNX equivalents and recommends a shim file that emulates them.",
        "refs": ["shim"],
    },
    {
        "id": "LF-INOTIFY",
        "title": "inotify / fanotify file watching",
        "apis": ["inotify_init", "inotify_init1", "inotify_add_watch", "inotify_rm_watch",
                 "fanotify_init", "fanotify_mark"],
        "headers": ["sys/inotify.h", "sys/fanotify.h"],
        "advice": "QNX 8.0 documents inotify (in libfsnotify) but not every Linux call around it. Keep the "
                  "documented inotify subset, or give QNX its own backend.",
        "refs": ["inotify"],
    },
    {
        "id": "LF-ZEROCOPY",
        "title": "Linux zero-copy and file-space calls",
        "apis": ["splice", "tee", "vmsplice", "sendfile", "copy_file_range", "fallocate", "memfd_create",
                 "userfaultfd", "readahead", "sync_file_range"],
        "headers": ["sys/sendfile.h"],
        "advice": "Provide a portable fallback path (read()/write() loop, posix_fallocate(), shm_open()) "
                  "behind a compile-time switch.",
        "refs": ["deep"],
    },
    {
        "id": "LF-ASYNCIO",
        "title": "io_uring / Linux AIO",
        "apis": ["io_uring_setup", "io_uring_enter", "io_uring_register", "io_uring_queue_init",
                 "io_uring_get_sqe", "io_uring_submit", "io_setup", "io_submit", "io_getevents", "io_destroy"],
        "headers": ["liburing.h", "libaio.h", "linux/io_uring.h", "linux/aio_abi.h"],
        "advice": "Keep the synchronous or POSIX path for QNX and leave the io_uring/libaio backend Linux-only.",
        "refs": ["deep"],
    },
    {
        "id": "LF-NAMESPACES",
        "title": "Linux process model calls (clone, namespaces, prctl, capabilities)",
        "apis": ["clone", "clone3", "unshare", "setns", "personality", "prctl", "capget", "capset",
                 "pidfd_open", "pidfd_send_signal", "pivot_root"],
        "headers": ["sys/prctl.h", "sys/personality.h", "sys/capability.h"],
        "advice": "These are Linux kernel interfaces. Thread naming has a QNX API (pthread_setname_np()); "
                  "process creation should use posix_spawn()/spawn().",
        "refs": ["deep"],
    },
    {
        "id": "LF-AFFINITY",
        "title": "CPU affinity",
        "apis": ["sched_setaffinity", "sched_getaffinity", "pthread_setaffinity_np", "pthread_getaffinity_np"],
        "headers": [],
        "advice": "QNX sets CPU affinity with ThreadCtl() and its _NTO_TCTL_RUNMASK commands "
                  "(documented in the C Library Reference) instead of the Linux affinity calls.",
        "refs": ["threadctl"],
    },
    {
        "id": "LF-SYSINFO",
        "title": "Linux system information calls",
        "apis": ["sysinfo", "get_nprocs", "get_nprocs_conf", "get_phys_pages", "get_avphys_pages", "getauxval"],
        "headers": ["sys/sysinfo.h"],
        "advice": "Use sysconf() where it covers the value, or a QNX-specific source (the OpenCV port in the "
                  "QNX porting guide uses <sys/auxv.h> differently on QNX).",
        "refs": ["deep"],
    },
    {
        "id": "LF-RAWSYSCALL",
        "title": "Raw Linux system calls",
        "apis": ["syscall"],
        "headers": ["sys/syscall.h", "asm/unistd.h"],
        "advice": "syscall(SYS_...) numbers are Linux ABI. Replace each one with the libc call it stands for.",
        "refs": ["deep"],
    },
    {
        "id": "LF-GLIBC",
        "title": "glibc-only helpers",
        "apis": ["backtrace", "backtrace_symbols", "backtrace_symbols_fd", "mallinfo", "mallinfo2", "malloc_trim",
                 "malloc_usable_size", "malloc_stats", "mcheck", "gnu_get_libc_version", "error", "error_at_line",
                 "program_invocation_name", "program_invocation_short_name", "argp_parse", "canonicalize_file_name",
                 "secure_getenv", "pthread_tryjoin_np", "pthread_timedjoin_np", "pthread_getattr_np"],
        "headers": ["execinfo.h", "mcheck.h", "gnu/libc-version.h", "error.h", "argp.h"],
        "advice": "QNX's porting guide says to audit system libraries (glibc vs QNX libc). Guard these with "
                  "#ifdef __GLIBC__ or provide a fallback.",
        "refs": ["deep"],
    },
    {
        "id": "LF-PORTIO",
        "title": "x86 port I/O and ptrace",
        "apis": ["ioperm", "iopl", "ptrace"],
        "headers": ["sys/io.h", "sys/ptrace.h", "sys/user.h", "sys/reg.h"],
        "advice": "Hardware and debugger access go through different interfaces on QNX; see the QNX porting "
                  "guide chapter on drivers and the C Library Reference.",
        "refs": ["deep"],
    },
]

# APIs that QNX documents, but where QNX's own guide recommends a review.
ADVISORIES: list[dict] = [
    {
        "id": "LF-INOTIFY-QNX",
        "title": "inotify on QNX needs libfsnotify and fsevmgr",
        "apis": ["inotify_init", "inotify_init1", "inotify_add_watch", "inotify_rm_watch"],
        "severity": "info",
        "advice": "QNX 8.0 provides these in libfsnotify (link with -l fsnotify). They talk to the filesystem "
                  "event manager service, fsevmgr, which must be running on the target.",
        "refs": ["inotify"],
    },
    {
        "id": "LF-FORK",
        "title": "fork()/vfork() process creation",
        "apis": ["fork", "vfork"],
        "severity": "info",
        "advice": "QNX's porting guide: replace Linux-style fork()/vfork() with QNX equivalents; spawn() "
                  "(or posix_spawn()) is often preferred.",
        "refs": ["deep"],
    },
]

# Linux-only header prefixes: any include under these is Linux kernel/glibc internal.
LINUX_HEADER_PREFIXES = ("linux/", "asm/", "asm-generic/", "gnu/", "bits/")
LINUX_ONLY_HEADERS = {
    "features.h", "mntent.h", "sys/vfs.h", "sys/fsuid.h", "sys/klog.h", "sys/kd.h", "sys/vt.h",
    "sys/sysmacros.h", "sys/xattr.h", "sys/random.h", "byteswap.h", "endian.h",
    "malloc.h", "pty.h", "sys/auxv.h", "elf.h", "link.h", "sys/epoll.h", "sys/inotify.h",
}

# Strings that point at Linux pseudo-file systems.
LINUX_PATH_PREFIXES = ("/proc/self/", "/proc/meminfo", "/proc/cpuinfo", "/proc/stat", "/proc/loadavg",
                       "/proc/sys/", "/proc/net/", "/proc/mounts", "/proc/%d/", "/proc/%u/", "/sys/class/",
                       "/sys/devices/", "/sys/bus/", "/sys/fs/cgroup", "/dev/shm/")

# Constants checked against the QNX reference page of the function they belong to
# (filled in by tools/build_catalog.py into catalog["constants"]).
CONSTANT_CHECKS = {
    "o/open.html": ["O_PATH", "O_TMPFILE", "O_NOATIME", "O_DIRECT", "O_DIRECTORY", "O_CLOEXEC", "O_LARGEFILE"],
    "m/mmap.html": ["MAP_POPULATE", "MAP_HUGETLB", "MAP_LOCKED", "MAP_NORESERVE", "MAP_ANONYMOUS",
                    "MAP_ANON", "MAP_GROWSDOWN", "MAP_STACK"],
    "c/clock_gettime.html": ["CLOCK_MONOTONIC_RAW", "CLOCK_BOOTTIME", "CLOCK_REALTIME_COARSE",
                             "CLOCK_MONOTONIC_COARSE", "CLOCK_MONOTONIC", "CLOCK_PROCESS_CPUTIME_ID",
                             "CLOCK_THREAD_CPUTIME_ID"],
}

# Stack: the QNX porting guide warns that qcc binaries get a much smaller default stack
# than Linux GCC's 8 MB. Local arrays at or above this size are reported.
LARGE_STACK_BYTES = 64 * 1024

SEVERITY_ORDER = {"blocker": 0, "warning": 1, "info": 2}

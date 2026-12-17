#!/usr/bin/env python3
"""fwe's benchmarks: startup, system calls, fork/exec, threads, a C
project's build and programs' realistic workloads, under fwe, natively on
macOS and natively on Linux.

    run.py linux --bench BENCH --cache DIR --roots DIR --xvfb XVFB --out linux.json
        On arm64 Linux: BENCH (guests/c/bench.c, built static-pie) runs
        natively; Lua is built, and the workloads run, in an Alpine 3.24
        container (docker).

    run.py macos --fwe FWE --bench BENCH --bench-4k BENCH4K --native NATIVE
                 --brew PREFIX --cache DIR --roots DIR --xvfb XVFB
                 [--linux linux.json] [--history DIR] [--no-build] --out macos.json
        On macOS: BENCH (the Linux build) runs under FWE; NATIVE (the same
        source built for macOS) runs natively; BENCH4K (the Linux build
        linked for 4 KiB pages) runs under FWE beside NATIVE (MICRO_4K).
        Lua is built with clang under FWE in an Alpine root
        (guests/alpine/fetch/clang.txt, fetched into the --cache DIR and
        unpacked in the --roots DIR, which no cache keeps), and natively
        with Homebrew's clang of the same release (under PREFIX). The
        workloads (tools/bench/workloads: Lua, Python, SQLite, git and xz)
        run under FWE in an Alpine root (guests/alpine/fetch/workloads.txt)
        and natively with Homebrew's builds, each side's output checked
        against the other's. `--linux-vm` adds the same benchmarks run in a
        Linux VM on the same Mac (tools/bench/vm.sh), with fwe's ratio to
        them; `--fwe-vm` those of a run under fwe's VM backend (`fwe --vm`).
        With the Linux results, a table of all three is printed (and
        appended to $GITHUB_STEP_SUMMARY); `--history DIR`
        (tools/bench/history.py's) adds beside each row the range of its
        ratio to macOS in earlier runs on main, and which of them held
        their budgets. `--no-build` leaves the build and the workloads out
        (Alpine's programs run only in CI). It fails when a figure of fwe's
        exceeds its budget against macOS's (BUDGETS), its own limit
        (LIMITS) or its ratio to another of fwe's (RATIOS), or a computing
        program's share exceeds its budget (SHARE_BUDGETS).

    run.py runsc --runsc DIR --cache DIR --roots DIR [--fwe FWE] [--linux runsc.json]
                 --out runsc.json
        gVisor's runsc (DIR: tools/gvisor/build.py's output) running the
        JDK workload: Podman, with runsc as its runtime, runs a container
        whose root is the JDK's Alpine root (`--rootfs`), in which `javac`
        compiles the application and `java` runs it. On arm64 Linux
        natively (`sudo podman`) with upstream runsc; with FWE, under fwe
        in an Alpine root of Podman's with runsc's 16 KiB port, and, given
        the Linux results, a table of the two. A failed run keeps its
        output and runsc's logs in bench-runsc-<side>-failed.

The X benchmarks talk to one X server run here (XVFB, an Xvfb), for
both fwe's side and the native one.

Each figure is the median of several rounds: the machines are shared, and
one round sped up or slowed down moves the median little. Where fwe's
rounds and the native ones are taken in turn, the row's ratio, which its
budget judges, is the median of each round's ratio (fwe's round over the
native one beside it): a runner whose speed drifts slows both sides of a
round alike. Such a row takes its least rounds, then more until its ratio
is known within 5% either way (at 95%, from the rounds' order), or its
most. The table gives each such row's rounds and how well its ratio is
known. A row of fwe's judged against another of fwe's (RATIOS) has its
rounds taken in turn with that one's, and is judged by the median of
their ratios, the same way.
"""

import argparse
import atexit
import bisect
import collections
import contextlib
import ctypes
import glob
import hashlib
import io
import json
import math
import os
import re
import resource
import shlex
import shutil
import signal
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import hostmem  # noqa: E402

ROUNDS = 9
# The micro-benchmarks', each a fraction of a second: more rounds, so a
# runner's passing load moves their median little.
MICRO_ROUNDS = 21
# The most rounds a row whose rounds under fwe and natively are taken in
# turn takes ([`rounds_in_turn`]) until its median is steady: a
# micro-benchmark's, a program's at work, a browser's.
MICRO_MOST = 61
WORKLOAD_MOST = 21
BROWSER_MOST = 11

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))

# The C project built: Lua 5.4.7's source.
LUA = (
    [
        "https://www.lua.org/ftp/lua-5.4.7.tar.gz",
        "https://www.tecgraf.puc-rio.br/lua/ftp/lua-5.4.7.tar.gz",
    ],
    "9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30",
)


def fetch(urls, sha256, cache):
    """The file at the first of `urls` (one URL, or a list of mirrors) that
    serves it, into `cache`, checked against `sha256`."""
    urls = [urls] if isinstance(urls, str) else urls
    url = urls[0]
    path = os.path.join(cache, os.path.basename(url))
    if not os.path.exists(path):
        os.makedirs(cache, exist_ok=True)
        # A name of this process's own until whole: another fetching the
        # same file at once (tests side by side) writes its own.
        part = f"{path}.{os.getpid()}.part"
        for u in urls:
            r = subprocess.run(
                ["curl", "-sSfL", "--retry", "5", "--retry-all-errors", "-o", part, u]
            )
            if r.returncode == 0:
                url = u
                break
        else:
            sys.exit(f"could not fetch {urls}")
        os.replace(part, path)
    with open(path, "rb") as f:
        got = hashlib.sha256(f.read()).hexdigest()
    if got != sha256:
        os.unlink(path)
        sys.exit(f"{url}: SHA-256 {got}, not {sha256}")
    return path


def removed(path):
    """`path` gone, whatever it is: its read-only directories (a root's
    `/proc`, `/sys`) made writable first, which would stop a removal
    halfway."""
    if os.path.lexists(path):
        subprocess.run(["chmod", "-R", "u+rwX", path], check=True)
        shutil.rmtree(path)


def made_whole(dest, make):
    """`dest` as `make(part)` makes it in `part`, put in place only once
    whole (a run stopped halfway leaves no `dest` to be taken for it)."""
    part = dest + ".part"
    removed(part)
    make(part)
    removed(dest)
    os.rename(part, dest)
    return dest


def roots_made(roots, name, lines):
    """The root `name` in `roots` if it was made from `lines` (a manifest's
    text, kept in it as `.fwe-made`), else None and nothing there. The
    roots are apart from the downloads' cache, which CI keeps: a cache
    restored over what is there can leave half of it."""
    root = os.path.join(roots, name)
    made = os.path.join(root, ".fwe-made")
    if os.path.exists(made) and open(made).read() == lines:
        return root
    removed(root)
    return None


def alpine_root(manifest, cache, roots):
    """The root filesystem `manifest` (under guests/alpine/fetch) lists,
    fetched into `cache` and unpacked in order in `roots`, as the
    end-to-end tests make theirs."""
    lines = open(os.path.join(REPO, "guests/alpine/fetch", manifest + ".txt")).read()
    name = "alpine-root-" + manifest
    return roots_made(roots, name, lines) or made_whole(
        os.path.join(roots, name), lambda root: unpack_alpine(lines, cache, root))


def unpack_alpine(lines, cache, root):
    os.makedirs(root)
    for line in lines.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        path, sha256 = line.split()
        f = fetch("https://dl-cdn.alpinelinux.org/alpine/" + path, sha256, cache)
        excludes = [".PKGINFO", ".SIGN.*", ".pre-*", ".post-*", ".trigger"]
        args = [x for e in excludes for x in ("--exclude", e)]
        # `-p`: the modes as the archive has them (`/tmp`'s 1777), not
        # narrowed by the umask.
        subprocess.run(["tar", "--xattrs", "-xpzf", f] + args + ["-C", root], check=True)
    with open(os.path.join(root, ".fwe-made"), "w") as f:
        f.write(lines)

def debian_system(manifest, cache, roots):
    """The root filesystem of a whole Debian system `manifest` (under
    guests/debian/fetch) lists, its own C library and shell among them,
    fetched into `cache` and unpacked in `roots` as the end-to-end tests
    make theirs: base-files first, whose links (`/lib` to `/usr/lib`) the
    others' files go through."""
    lines = open(os.path.join(REPO, "guests/debian/fetch", manifest + ".txt")).read()
    name = "debian-root-" + manifest
    return roots_made(roots, name, lines) or made_whole(
        os.path.join(roots, name), lambda root: unpack_debian(lines, cache, roots, root))


def unpack_debian(lines, cache, roots, root):
    os.makedirs(root)
    # The snapshot of the archive the files are in, for those
    # deb.debian.org has replaced since (tools/debian-manifest.py).
    snapshot = next(l.split(": ", 1)[1].strip() for l in lines.splitlines() if l.startswith("# snapshot: "))
    debs = []
    for line in lines.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        pool, sha256 = line.split()
        urls = [
            "https://deb.debian.org/debian/" + pool,
            "https://snapshot.debian.org/archive/debian/" + snapshot + "/" + pool,
        ]
        debs.append(fetch(urls, sha256, cache))
    debs.sort(key=lambda d: not os.path.basename(d).startswith("base-files_"))
    for deb in debs:
        # A .deb is an `ar` archive whose data.tar.* holds the files.
        with tempfile.TemporaryDirectory(dir=roots) as unpack:
            # (Run where it unpacks, so the archive by its full path.)
            subprocess.run(["ar", "x", os.path.abspath(deb)], cwd=unpack, check=True)
            data = next(f for f in os.listdir(unpack) if f.startswith("data.tar"))
            subprocess.run(["tar", "xpf", os.path.join(unpack, data), "-C", root], check=True)
    os.makedirs(os.path.join(root, "tmp"), exist_ok=True)
    with open(os.path.join(root, ".fwe-made"), "w") as f:
        f.write(lines)


def unzipped_mac(archive, name, a):
    """A macOS app's archive (`archive`: its URL and SHA-256), fetched into
    the cache and unpacked by `ditto` (its links and attributes as the
    archive has them) in `name` in the roots."""
    dest = os.path.join(a.roots, name)
    if os.path.isdir(dest):
        return dest
    zipped = fetch(archive[0], archive[1], a.cache)
    return made_whole(dest, lambda part: subprocess.run(["ditto", "-x", "-k", zipped, part],
                                                        check=True))


# name, arguments to bench, unit
MICRO = [
    ("getpid", ["getpid", "200000"], "ns"),
    ("getppid", ["syscall", "200000"], "ns"),
    # Calls made by 3 threads at once (the macOS runners have 3 cores): the
    # time per call of each, the same as one thread's when they run side
    # by side.
    ("getppid, 3 threads", ["par", "getppid", "3", "100000"], "ns"),
    ("fstat, 3 threads", ["par", "fstat", "3", "100000"], "ns"),
    ("thread create+join", ["thread", "2000"], "us"),
    ("fork+exit+wait", ["fork", "200"], "us"),
    # The calls programs at work make most (a database's reads, a
    # repository's lookups, an allocator's mappings).
    ("pread 4 KiB", ["file", "pread", "100000"], "ns"),
    ("stat", ["file", "stat", "100000"], "ns"),
    # A name looked for and not there (a program's search along a path, as
    # Python's imports make), and a file looked at through an image's
    # layers (an overlay of two, the root of a program a child process
    # starts in a user and mount namespace of its own, as a container's
    # command; macOS, which has none, looks at the file in its layer).
    ("stat of an absent name", ["file", "absent", "100000"], "ns"),
    ("stat through an image's layers", ["file", "layer", "20000"], "ns"),
    ("open+close", ["file", "open", "50000"], "ns"),
    ("mmap+munmap", ["file", "mmap", "50000"], "ns"),
    # A fault the program's own handler steps past (a JIT's implicit null
    # check), there and back.
    ("SIGSEGV handled", ["fault", "50000"], "us"),
    # Code made at run time (fwe runs it by translation, macOS as it is):
    # the same machine code each way, at work and as it is made.
    ("JIT code: calls and returns", ["jit", "calls", "200"], "ns"),
    ("JIT code: a switch through br", ["jit", "indirect", "500000"], "ns"),
    ("JIT code: calls through a register", ["jit", "pointers", "5000000"], "ns"),
    ("JIT code: a loop", ["jit", "loop", "10000000"], "ns"),
    ("JIT code: 4096 functions in turn", ["jit", "functions", "2000000"], "ns"),
    ("JIT code: a function made and run", ["jit", "made", "2000"], "us"),
    # A graphical program's traffic with its X server ([`x_server`]): a
    # request waited for, and a window's frame drawn through shared memory.
    ("X request round trip", ["x11", "rtt", "20000"], "us"),
    ("X frame through shared memory", ["x11", "shm", "300"], "us"),
    # System V IPC, which programs that share memory between processes use
    # (databases, X's MIT-SHM): a semaphore raised and lowered, a message
    # sent and received, a segment's life (made, attached, written,
    # detached, removed).
    ("System V semaphore up+down", ["ipc", "sem", "10000"], "ns"),
    ("System V message send+receive", ["ipc", "msg", "10000"], "ns"),
    ("System V segment made and removed", ["ipc", "shm", "1000"], "ns"),
    # A small file's life on the disk (fwe's /tmp is the host's): made,
    # 4 KiB written and read back, closed and removed; and a file used as
    # shared memory there (made, sized to 64 KiB, mapped, written,
    # removed), as a program that keeps its shared memory in a file does.
    ("file's life in /tmp", ["mem", "life", "/tmp", "2000"], "us"),
    ("shared memory file's life in /tmp", ["mem", "segment", "/tmp", "2000"], "us"),
]

# Micro-benchmarks of a program linked for 4 KiB pages, which fwe runs
# with them on the Mac's 16 KiB ones (its memory read and written by fwe
# through a second view, and each 16 KiB page whose 4 KiB parts differ
# kept by fwe): under fwe, against the same rows of the program natively
# on macOS. Its system calls hold the system calls' budget.
MICRO_4K = [
    ("getpid", ["getpid", "200000"], "ns"),
    ("pread 4 KiB", ["file", "pread", "100000"], "ns"),
    ("mmap+munmap", ["file", "mmap", "50000"], "ns"),
    ("fork+exit+wait", ["fork", "200"], "us"),
    ("SIGSEGV handled", ["fault", "50000"], "us"),
]

# Micro-benchmarks of what macOS has no counterpart of: under fwe and on
# Linux only.
MICRO_LINUX = [
    ("eventfd write+read", ["ipc", "eventfd", "200000"], "ns"),
    # A wake of a futex in memory processes share, no one waiting.
    ("shared futex wake", ["ipc", "futex", "200000"], "ns"),
    # A pipe in an edge-triggered epoll set (an event loop's): a byte
    # written, the wait reporting it, the byte read.
    ("epoll wait of a pipe, edge-triggered", ["ipc", "epollet", "100000"], "ns"),
    # A file opened and closed while an inotify watch is kept on another
    # directory (a browser keeps some).
    ("open+close beside an inotify watch", ["file", "watched", "50000"], "ns"),
    # A program's own mappings read whole (/proc/self/maps), 2000 of them.
    ("/proc/self/maps read, 2000 mappings", ["file", "maps", "2000"], "us"),
    # A synthetic file (/proc/self/stat) opened, read whole and closed.
    ("/proc file open+read+close", ["file", "proc", "20000"], "ns"),
    # TCP between two processes in network namespaces of their own: over
    # a namespace's loopback, and between two namespaces joined through
    # veth pairs and a bridge (ROADMAP.md M8), a byte's round trip and a
    # MiB streamed.
    ("TCP round trip over loopback in a namespace", ["net", "lo-rtt", "20000"], "us"),
    ("TCP round trip over veth and a bridge", ["net", "veth-rtt", "20000"], "us"),
    ("TCP stream over loopback in a namespace", ["net", "lo-stream", "256"], "us/MiB"),
    ("TCP stream over veth and a bridge", ["net", "veth-stream", "256"], "us/MiB"),
    # Files in memory (fwe's store; Linux's tmpfs), beside the same on the
    # disk above: a small file's life in /dev/shm, a POSIX shared memory
    # object's (made, sized to 64 KiB, mapped, written, removed: as
    # `shm_open` makes one there), and a memfd's (made, 4 KiB written and
    # read back, closed).
    ("file's life in /dev/shm", ["mem", "life", "/dev/shm", "3000"], "us"),
    ("shared memory object's life in /dev/shm", ["mem", "segment", "/dev/shm", "3000"], "us"),
    ("memfd's life", ["mem", "memfd", "-", "3000"], "us"),
]

# What only macOS is measured at: the host's own cost of what fwe does for
# a Linux call, beside the row of that call.
MICRO_NATIVE = [
    # A segment of its own (a POSIX shared memory object made, mapped and
    # removed): what each System V segment costs the host under fwe.
    ("POSIX shared memory object made and removed", ["ipc", "pshm", "3000"], "ns"),
    # A guest's mapping as fwe makes it and gives it back (over a place of
    # the guest's room, then the room again over it): alone in its
    # last-level page table, which the host makes and frees with it, and
    # beside a page mapped there, which keeps it (fwe's first mappings lie
    # beside a page of its own, `fwe_kernel::room::ANCHOR`).
    ("64 KiB mapping made and given back, alone in its page table", ["tables", "alone", "20000"],
     "ns"),
    ("64 KiB mapping made and given back, beside a mapped page", ["tables", "beside", "20000"],
     "ns"),
]


# How many times native macOS's figure fwe's is allowed to be, on the same
# runner (PLAN.md, "Native speed"): system calls 1.5x, thread calls and
# start-up 3x, fork 2x, but fork + exec 3x (each execve in a fork child
# starts a fresh fwe, as macOS's libraries work only in a process exec'd
# since its fork).
BUDGETS = {
    # On macOS 26 fwe starts twice: the host's allocator there takes part
    # of the guest's room before fwe runs, so fwe starts again under the
    # one that does not (`fwe_kernel::room::HOST_ALLOCATOR_ENV`), about
    # 5 ms. fwe's own start is held at 3x by the row with that allocator
    # chosen beforehand.
    "startup (ms)": 4.0,
    "startup, the host's allocator chosen beforehand (ms)": 3.0,
    "getpid (ns)": 1.5,
    "getpid, 4 KiB pages (ns)": 1.5,
    "pread 4 KiB, 4 KiB pages (ns)": 1.5,
    "getppid (ns)": 1.5,
    "getppid, 3 threads (ns)": 1.5,
    "fstat, 3 threads (ns)": 1.5,
    "pread 4 KiB (ns)": 1.5,
    "stat (ns)": 1.5,
    "stat of an absent name (ns)": 1.5,
    # A lookup through an overlay's layers looks in each layer, kept in
    # shared memory, where macOS's stat makes one host call (CI measures
    # 1.8-1.9x).
    "stat through an image's layers (ns)": 2.5,
    # fwe opens a file non-blocking (a FIFO would wait for its other end)
    # and looks at it (`fstat`): two host calls where macOS makes one.
    "open+close (ns)": 1.5,
    # Each guest mapping is made over, and given back as, a place reserved
    # in the guest's room: two host mappings replaced where macOS makes
    # one and removes one. A place's host tag, which tells the room from
    # guest memory, changes only with a new mapping, so a protection
    # change cannot stand in for either.
    "mmap+munmap (ns)": 2.5,
    "thread create+join (us)": 3.0,
    # macOS copies each region of the forking process and marks its written
    # pages copy-on-write, and tears them down at the child's end: fwe's
    # process holds 90 regions where a native one holds 36, the room's
    # pieces, its allocator's zone and the guards beside its shared memory
    # among them, and its child faults on 40 pages more (CI measures 1.8-2.0x).
    "fork+exit+wait (us)": 2.2,
    "fork+exec+wait (us)": 3.0,
    # A fault the program's own handler steps past, held as a system call
    # is: a host signal each way.
    "SIGSEGV handled (us)": 2.0,
    # A small file's life on the disk, held as a call is; and a file used
    # as shared memory there, whose life holds a mapping made and let go
    # ("mmap+munmap"'s budget is 2.5x; CI measures 1.2-1.4x).
    "file's life in /tmp (us)": 1.5,
    "shared memory file's life in /tmp (us)": 2.0,
    # Programs at work that are mostly system calls (a database on disk, a
    # repository), as a call is.
    "SQLite (s)": 1.5,
    # A database server and its clients, processes that share memory and
    # wake one another (CI measures 1.35-2.2x).
    "PostgreSQL (s)": 2.5,
    # git runs its commands by fork and exec, as a fork's and an exec's
    # budgets hold them (CI measures 1.2-1.4x).
    "git (s)": 1.5,
    # Its status in a tree of many files: a stat of each, from git's
    # threads side by side (CI measures 1.4-2.5x, by runner).
    "git status in a large tree (ms)": 3.0,
    # A Python's start, its interpreter and modules looked up and mapped
    # (CI measures 1.1-1.5x), and the same start in a container, its root
    # an image's layers (0.9-1.1x).
    "Python start-up (ms)": 2.0,
    "Python started in a container (ms)": 1.5,
    # JIT runtimes at work (OpenJDK compiling, then running, a
    # multi-threaded application; Node.js and LuaJIT running a script),
    # against the same releases built for macOS. javac makes about 50,000
    # translated blocks, each on an exit from translated code into fwe,
    # and Node.js's run is translated too: both held at 2x (CI's medians:
    # 1.1-1.8x, 1.0-1.7x) until generated code runs natively (ROADMAP.md
    # M6 PR 3).
    "JDK (s)": 2.0,
    "Node.js (s)": 2.0,
    "LuaJIT (s)": 1.5,
    # Code made at run time at work, against the same code run from the
    # program's file (the same machine code, natively).
    "JIT code: calls and returns (ns)": 1.3,
    "JIT code: a switch through br (ns)": 1.3,
    "JIT code: calls through a register (ns)": 1.3,
    "JIT code: a loop (ns)": 1.3,
    # A graphical program's calls to its X server, as a system call is.
    "X request round trip (us)": 1.5,
    # Vulkan on the GPU: fwe's Vulkan driver, its commands run by MoltenVK
    # in fwe's process, against the same program on MoltenVK natively
    # (ROADMAP.md M7 PR 2).
    "vkcube frame (ms)": 1.5,
    # A submission's round trip waits on the GPU through MoltenVK, whose
    # time for the same host calls (4.7 a submission) moves with the
    # runner: 1.0-1.7x on CI's.
    "Vulkan submission round trip (us)": 2.0,
    "Vulkan frame made and read (us)": 1.5,
    "Vulkan pass of 100 draws recorded and drawn (us)": 1.5,
    "X frame through shared memory (us)": 1.5,
    # A browser and an application framework at work (ROADMAP.md M7 PR 3):
    # Alpine's Chromium against Chrome for Testing of the same release on
    # macOS, loading a page and decoding and drawing video frames, as a
    # computing workload is; Electron's start-up, as a program's start is.
    # The page load is held at 4x until Chromium's code beyond its stubs'
    # reach runs natively (ROADMAP.md M6 PR 8): that code runs by
    # translation, each process taking the translations earlier runs kept
    # as it first reaches them. CI measures 1.2-4.0x.
    "Chromium page load (ms)": 4.0,
    # A video frame is held at 3x until where fwe's time goes is found and
    # cut (ROADMAP.md M6 PR 8): fwe takes 1.4-1.8 ms a frame on every
    # runner, macOS 0.56-1.27 ms by runner (1.3-2.6x).
    "Chromium video frame (ms)": 3.0,
    "Electron start-up (ms)": 3.0,
    # Kernel state every process shares, kept in memory as a kernel keeps
    # it (ROADMAP.md M6 PR 2).
    "System V semaphore up+down (ns)": 3.0,
    "System V message send+receive (ns)": 3.0,
    # Each segment is a host shared memory object of its own (one MIT-SHM
    # shares without a copy, freed when removed): the host's own cycle of
    # one ("POSIX shared memory object made and removed", natively) is
    # 1.2-1.5x macOS's System V segment, and fwe's four calls come on top
    # (docs/linux-on-macos.md). CI measures 2.5-3.1x, by runner.
    "System V segment made and removed (ns)": 3.5,
    # A sound stream's latency on the Mac's PulseAudio server ([`sound`]),
    # as a program's system calls are.
    "sound stream latency (ms)": 1.5,
}

# The most fwe's figure is allowed to be, in the row's own unit, for what
# native code has no counterpart of: making a translation (a function made
# and run: its block made, placed and linked). Its first run takes a
# fault, whose cost moves with the runner: 1.5-7.6 us on CI's runners
# (median 2.1-2.3 us), 0.8 us on an M-series Mac outside a VM.
LIMITS = {
    "JIT code: a function made and run (us)": 4.0,
}

# How many times another of fwe's own figures (the second) a figure of
# fwe's is allowed to be: what a link between namespaces costs over a
# namespace's loopback, which carries the same host sockets (ROADMAP.md
# M8: "at loopback speed within 1.5x").
RATIOS = {
    "TCP round trip over veth and a bridge (us)":
        ("TCP round trip over loopback in a namespace (us)", 1.5),
    "TCP stream over veth and a bridge (us/MiB)":
        ("TCP stream over loopback in a namespace (us/MiB)", 1.5),
}

# How much longer than its own code fwe is allowed to make a computing
# program take: its share ([`pcs`]), all of a run's samples over those in
# the program's own code. Its time against macOS's stays in the table, but
# that also measures the builds' differences (Alpine's compiler and C
# library against Homebrew's), not only fwe.
SHARE = "fwe's share"
# The runs a share is counted over ([`profile`]).
SHARE_RUNS = 5
# Which of fwe's backends ran each benchmark's programs ([`backends`]).
BACKEND = "fwe's backend"
# The results of the same benchmarks in a Linux VM on the same Mac
# (tools/bench/vm.sh): what fwe competes with.
VM = "Linux VM"
# The same benchmarks under fwe with its VM backend (`fwe --vm`, vm.sh).
FWE_VM = "fwe VM"
SHARE_BUDGETS = {
    # A C build's, by one compile of it (one process; its starts and forks
    # keep their own budgets above).
    "build Lua (s)": 1.2,
    "Lua script (s)": 1.2,
    "Python script (s)": 1.2,
    "xz (s)": 1.2,
}

# The same browser and framework built for macOS ([`browsers`]): Chrome for
# Testing of the release Alpine's Chromium is (guests/alpine/fetch/
# browsers.txt), and Electron's own build of the release the application
# tests run (guests/apps/fetch/upstream.txt).
CHROME_MAC = (
    "https://storage.googleapis.com/chrome-for-testing-public/158.0.8127.107/mac-arm64/"
    "chrome-mac-arm64.zip",
    "e4d6b2ed13ff288fc7500bb6e7398a20c173e74457f8514c0fb930811952f300",
)
ELECTRON_MAC = (
    "https://github.com/electron/electron/releases/download/v45.3.0/"
    "electron-v45.3.0-darwin-arm64.zip",
    "b0c7cbb70f98ff72beffa98b4c449a7d92d8b51d3d25817cfcdcb6ee2d61711a",
)
# The pages the browser loads (guests/apps/pages), and the Electron app.
PAGES = os.path.join(REPO, "guests/apps/pages")
ELECTRON_APP = os.path.join(REPO, "guests/apps/electron")
# Each browser figure's median of so many runs: a run starts a browser.
BROWSER_ROUNDS = 5
# Unmeasured browser rounds after a row's, each watched for a stall
# ([`stalled`]).
STALL_ROUNDS = 6

# The workloads (tools/bench/workloads).
WORKLOADS = os.path.join(REPO, "tools/bench/workloads")

# Homebrew's builds the native side runs, under `--brew`: the clang release
# Alpine's root has, and the programs of the workloads.
BREW = {
    "clang": "opt/llvm@22/bin/clang",
    "python": "opt/python@3.14/bin/python3.14",
    "sqlite": "opt/sqlite/bin/sqlite3",
    "git": "opt/git/bin/git",
    "xz": "opt/xz/bin/xz",
    "jdk": "opt/openjdk@25/bin",
    "node": "opt/node@24/bin/node",
    "luajit": "opt/luajit/bin/luajit",
    "postgres": "opt/postgresql@18/bin",
}



def backends(cmd, fresh=()):
    """Which of fwe's backends ran the programs of `cmd` (fwe, or `env -i`
    and fwe), by the `backend:` marks of `FWE_TIMING` (every program a run
    starts, in every process): "native", "VM", or both with how many of
    each. `fresh` is emptied first. A run that does not end is reported as
    any other ([`run_limited`])."""
    for d in fresh:
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    if cmd[0] == "env":
        cmd, env = cmd[:2] + ["FWE_TIMING=1"] + cmd[2:], None
    else:
        env = dict(os.environ, FWE_TIMING="1")
    r = run_limited(cmd, f"{os.path.basename(cmd[0])} backends", env)
    n = collections.Counter(re.findall(r"timing: backend: (native|vm) ", r.stderr))
    if not n:
        return "unknown"
    if len(n) == 1:
        return "native" if "native" in n else "VM"
    return f"native {n['native']}, VM {n['vm']}"


def x_server(xvfb):
    """A headless X server (`xvfb`, an Xvfb) for the X benchmarks, at a
    display of its own on its Unix socket only: `DISPLAY` names it to every
    program run here. Stopped when this ends. Never reset (`-noreset`): a
    reset as the last client goes would close connections being made and
    compile its keymap again, inside a measurement."""
    n = 57
    p = subprocess.Popen([xvfb, f":{n}", "-screen", "0", "1024x768x24", "-nolisten", "tcp",
                          "-noreset"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    atexit.register(lambda: (p.terminate(), p.wait()))
    deadline = time.monotonic() + 30
    while not os.path.exists(f"/tmp/.X11-unix/X{n}"):
        if p.poll() is not None or time.monotonic() > deadline:
            sys.exit(f"{xvfb} :{n} did not start")
        time.sleep(0.1)
    os.environ["DISPLAY"] = f":{n}"


GEARS = "glxgears frame (ms)"
# Mesa's software renderer, on one thread: the runners' cores differ.
GEARS_ENV = {"LIBGL_ALWAYS_SOFTWARE": "1", "GALLIUM_DRIVER": "llvmpipe", "LP_NUM_THREADS": "1"}


# The display glxgears draws on: Alpine's Xvfb, an X server with GLX
# (Homebrew's has none), beside it in its root or container.
GEARS_DISPLAY = 9
GEARS_CMD = f"DISPLAY=:{GEARS_DISPLAY} exec /usr/bin/glxgears -geometry 300x300+0+0"


def gears_ms(cmd, env=None):
    """glxgears' time per frame as `cmd` runs it, from its second
    5-second report (the first includes its start)."""
    err = tempfile.TemporaryFile()
    p = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=err, text=True)
    timer = threading.Timer(120, p.kill)
    timer.start()
    rates = []
    try:
        for line in p.stdout:
            m = re.search(r"= ([0-9.]+) FPS", line)
            if m:
                rates.append(float(m.group(1)))
            if len(rates) == 2:
                break
    finally:
        timer.cancel()
        p.kill()
        p.wait()
    if len(rates) < 2 or rates[1] <= 0:
        err.seek(0)
        said = err.read().decode(errors="replace")[-4000:]
        sys.exit(f"glxgears gave no frame rate: {rates}, exit {p.returncode}; it said:\n{said}")
    return 1000.0 / rates[1]


def gears_fwe(a, fwe, guest_env):
    """glxgears under fwe, on Alpine's Xvfb run by fwe in the same root;
    compared with the same two programs in a Linux container, as macOS has
    no build of them."""
    root = alpine_root("display", a.cache, a.roots)
    in_root = guest_env + fwe + ["--root", root]
    x11 = os.path.join(root, "tmp/.X11-unix")
    os.makedirs(x11, exist_ok=True)
    os.chmod(x11, 0o1777)
    # The X server's fonts' indexes, as their package's trigger makes them.
    for prog in ("mkfontscale", "mkfontdir"):
        subprocess.run(in_root + [os.path.join(root, "usr/bin", prog), "/usr/share/fonts/misc"],
                       check=True, capture_output=True)
    sock = os.path.join(x11, f"X{GEARS_DISPLAY}")
    for stale in (sock, os.path.join(root, f"tmp/.X{GEARS_DISPLAY}-lock")):
        if os.path.lexists(stale):
            os.remove(stale)
    err = tempfile.TemporaryFile()
    xvfb = subprocess.Popen(
        in_root + [os.path.join(root, "usr/bin/Xvfb"), f":{GEARS_DISPLAY}",
                   "-screen", "0", "1024x768x24", "-nolisten", "tcp", "-noreset"],
        stdout=subprocess.DEVNULL, stderr=err)
    try:
        deadline = time.monotonic() + 120
        while not os.path.exists(sock):
            if xvfb.poll() is not None or time.monotonic() > deadline:
                err.seek(0)
                sys.exit("Xvfb under fwe did not start: " + err.read().decode(errors="replace")[-4000:])
            time.sleep(0.2)
        return gears_ms(guest_env + [f"{k}={v}" for k, v in GEARS_ENV.items()] + fwe
                        + ["--root", root, os.path.join(root, "bin/sh"), "-c", GEARS_CMD])
    finally:
        xvfb.kill()
        xvfb.wait()


VKCUBE = "vkcube frame (ms)"
# Frames as fast as they are made, the same size on both sides. A runner's
# display still paces MoltenVK's frames natively (16.7 ms, its refresh),
# while under fwe they are copied to Xvfb, which paces nothing: the GPU's
# work is compared by VK_FRAME (the same frame unpaced on both sides) and
# VK_SUBMIT (a submission's round trip).
VKCUBE_ARGS = ["--present_mode", "0", "--width", "300", "--height", "300"]
# Two runs' frames: their times' difference is the frames' alone.
VKCUBE_FRAMES = (200, 1200)
# fwe's Vulkan driver, the guest's only one, on MoltenVK (the native side's
# driver), for fwe's environment and the guest's.
def gpu_env(brew):
    return ["VK_DRIVER_FILES=/etc/vulkan/icd.d/fwe_icd.aarch64.json",
            "FWE_VULKAN_DRIVER=" + os.path.join(brew, "etc/vulkan/icd.d/MoltenVK_icd.json")]


def vkcube_ms(cmd, env=None):
    """vkcube's time per frame as `cmd` runs it, a round: the time of its
    VKCUBE_FRAMES' more frames."""
    def timed(n):
        start = time.monotonic()
        p = subprocess.run(cmd + ["--c", str(n)], env=env, capture_output=True, timeout=600)
        if p.returncode != 0:
            said = (p.stdout + p.stderr).decode(errors="replace")[-4000:]
            sys.exit(f"vkcube ended with {p.returncode}; it said:\n{said}")
        return time.monotonic() - start
    few, many = VKCUBE_FRAMES
    return (timed(many) - timed(few)) * 1000 / (many - few)


VK_SUBMIT = "Vulkan submission round trip (us)"
VK_FRAME = "Vulkan frame made and read (us)"
VK_DRAWS = "Vulkan pass of 100 draws recorded and drawn (us)"
VK_DRAWS_LAST = "Vulkan pass of 100 draws, flat from the last vertex (us)"
VK_DRAWS_XFB = "Vulkan pass of 100 draws, captured by transform feedback (us)"
# Each row's mode of tools/bench/vkbench.c, and its count.
VKBENCH = {VK_SUBMIT: ("submit", "3000"), VK_FRAME: ("frame", "1000"),
           VK_DRAWS: ("draws", "1000")}
# fwe's own on MoltenVK, which has neither natively: under fwe alone,
# beside VK_DRAWS (the same pass without them), the difference fwe's
# compute prologue and capture draws.
VK_MOVE = "fork child's first GPU open, its move into a fresh fwe (us)"
VKBENCH_FWE = {VK_DRAWS_LAST: ("draws-last", "1000"), VK_DRAWS_XFB: ("draws-xfb", "1000"),
               VK_MOVE: ("fork-open", "50")}


def vulkan(a, fwe, guest_env, results):
    """Vulkan on the GPU: a submission's round trip and a frame's work
    (tools/bench/vkbench.c), and vkcube's frames. Under fwe, Alpine's
    programs on fwe's Vulkan driver (MoltenVK in fwe's process), vkcube at
    the X server here; natively, the same on MoltenVK (Homebrew's vkcube in
    a window of macOS's)."""
    root = alpine_root("display", a.cache, a.roots)
    icd = dict(os.environ, VK_ICD_FILENAMES=os.path.join(a.brew, "etc/vulkan/icd.d/MoltenVK_icd.json"))
    shutil.copy(a.vkbench, os.path.join(root, "tmp/vkbench"))
    guest = guest_env + gpu_env(a.brew) + fwe + ["--root", root, os.path.join(root, "tmp/vkbench")]
    for row, args in VKBENCH.items():
        # Rounds under fwe and natively in turn: the virtual GPU's speed
        # drifts over minutes (a native round trip of 29 us in one run, 45
        # in another), and each side's median is taken from the same span.
        results["fwe"][row], results["macOS"][row] = rounds_in_turn(
            row,
            lambda args=args: run_bench(guest[:-1], guest[-1], list(args)),
            lambda args=args: float(subprocess.run(
                [a.vkbench_native, *args, os.path.join(a.brew, "lib/libvulkan.1.dylib")],
                env=icd, check=True, capture_output=True, text=True).stdout.split()[-1]),
            ROUNDS, WORKLOAD_MOST)
        # Where its time goes: the Vulkan commands and their time.
        r = subprocess.run(guest[:2] + ["FWE_TIMING=1"] + guest[2:] + list(args),
                           capture_output=True, text=True, errors="replace", timeout=600)
        for line in r.stderr.splitlines():
            if "timing: exit:" in line:
                print(f"{row}: {line}", flush=True)
    for row, args in VKBENCH_FWE.items():
        results["fwe"][row] = median(lambda: run_bench(guest[:-1], guest[-1], list(args)))
        r = subprocess.run(guest[:2] + ["FWE_TIMING=1"] + guest[2:] + list(args),
                           capture_output=True, text=True, errors="replace", timeout=600)
        for line in r.stderr.splitlines():
            if "timing: exit:" in line:
                print(f"{row}: {line}", flush=True)
    ours = (guest_env + [f"DISPLAY={os.environ['DISPLAY']}"] + gpu_env(a.brew) + fwe
            + ["--root", root, os.path.join(root, "usr/bin/vkcube"), "--wsi", "xcb"] + VKCUBE_ARGS)
    # The program itself: Homebrew's `vkcube` command opens its app with
    # `open`, which takes no arguments for it.
    theirs = [os.path.join(a.brew, "opt/vulkan-tools/cube/vkcube.app/Contents/MacOS/vkcube")] + VKCUBE_ARGS
    results["fwe"][VKCUBE], results["macOS"][VKCUBE] = rounds_in_turn(
        VKCUBE, lambda: vkcube_ms(ours), lambda: vkcube_ms(theirs, icd), 3, BROWSER_MOST)
    # Where its time goes: the Vulkan commands, and fwe's other calls
    # (FWE_TIMING's last mark).
    timed = ours[:2] + ["FWE_TIMING=1"] + ours[2:] + ["--c", "300"]
    r = subprocess.run(timed, capture_output=True, text=True, errors="replace", timeout=600)
    for line in r.stderr.splitlines():
        if "timing: exit:" in line:
            print(f"vkcube: {line}", flush=True)


def median(f, rounds=ROUNDS):
    """The median of `rounds` of measurement `f`."""
    return statistics.median(f() for _ in range(rounds))


# The ratio of each row whose rounds under fwe and natively were taken in
# turn: the median of the rounds' own ratios ([`in_turn`]), which the table
# shows and the budget judges (a runner whose speed drifts over the run
# moves both sides of a round alike, the ratio of the two medians not).
BY_ROUND = "fwe / macOS, round by round"
ROUND_RATIOS = {}
# The same of each row of fwe's whose rounds were taken in turn with those
# of the row of fwe's its budget names ([`RATIOS`]): the median of the
# rounds' own ratios, which the budget judges.
BY_BASE = "fwe / its RATIOS row, round by round"
BASE_RATIOS = {}
# How well each such row's ratio is known: its rounds, and how far either
# way of it its true median lies at 95% ([`median_within`]), a fraction of
# it.
SPREAD = "rounds, and the ratio within"
ROUND_SPREAD = {}
# Rounds stop once the ratio is known within this ([`rounds_in_turn`]).
STEADY = 0.05


def median_within(ratios):
    """How far either way of the median of `ratios` the true median lies,
    at 95%, a fraction of it: from their order alone, whatever their
    distribution (the `k`-th from each end, `k` as the binomial's normal
    approximation gives it). Infinite for too few to tell."""
    xs = sorted(ratios)
    n = len(xs)
    k = math.floor((n - 1.96 * math.sqrt(n)) / 2)
    if k < 0:
        return math.inf
    return (xs[n - 1 - k] - xs[k]) / 2 / statistics.median(xs)


def in_turn(row, ours, theirs, fmt="{:.4g}", base=None):
    """Row `row`'s rounds under fwe (`ours`) and natively (`theirs`), taken
    in turn: logged, the median of their ratios and how well it is known
    kept ([`BY_ROUND`], [`SPREAD`]), and each side's median returned.
    With `base`, `theirs` are the rounds of that row of fwe's instead, and
    the median of the ratios is kept in [`BY_BASE`]."""
    other = ", natively " if base is None else f", of {base} "
    print(f"{row}: rounds under fwe " + ", ".join(fmt.format(t) for t in ours)
          + other + ", ".join(fmt.format(t) for t in theirs), file=sys.stderr)
    ratios = [a / b for a, b in zip(ours, theirs)]
    (ROUND_RATIOS if base is None else BASE_RATIOS)[row] = statistics.median(ratios)
    within = median_within(ratios)
    ROUND_SPREAD[row] = (len(ratios), within if math.isfinite(within) else None)
    return statistics.median(ours), statistics.median(theirs)


def rounds_in_turn(row, ours, theirs, least, most, fmt="{:.4g}", base=None):
    """Row `row`'s rounds under fwe (`ours`, a function giving one round's
    figure) and natively (`theirs`), taken in turn, so both sides see the
    same span of a machine whose speed drifts: `least` of them, then more
    until the median of their ratios is known within [`STEADY`], or there
    are `most` ([`in_turn`], which `base` goes to)."""
    a, b = [], []
    while len(a) < most:
        a.append(ours())
        b.append(theirs())
        if len(a) >= least and median_within([x / y for x, y in zip(a, b)]) <= STEADY:
            break
    return in_turn(row, a, b, fmt, base)


def run_bench(prefix, bench, args):
    out = subprocess.run(prefix + [bench] + args, capture_output=True, text=True)
    if out.returncode != 0:
        # What it said, for the failure's report.
        sys.stderr.write(out.stderr[-4000:])
        out.check_returncode()
    return float(out.stdout.split()[-1])


def startup_ms(cmd, n=30):
    def once():
        start = time.perf_counter()
        for _ in range(n):
            subprocess.run(cmd, check=True)
        return (time.perf_counter() - start) / n * 1e3

    return median(once)


def micro(prefix, bench):
    """The micro-benchmarks, with `prefix` (fwe and its options, or none)."""
    r = {"startup (ms)": startup_ms(prefix + [bench, "exit"])}
    for name, args, unit in MICRO + MICRO_LINUX:
        r[f"{name} ({unit})"] = median(lambda: run_bench(prefix, bench, args))
    # fork + exec of the benchmark itself (under fwe without a root, the
    # guest sees host paths).
    r["fork+exec+wait (us)"] = median(lambda: run_bench(prefix, bench, ["forkexec", "100", bench]))
    return r


def micro_4k(fwe, guest, native):
    """MICRO_4K's rows: `guest`, linked for 4 KiB pages, under fwe (`fwe`
    its command) and `native` natively, their rounds taken in turn."""
    ours, theirs = {}, {}
    for name, args, unit in MICRO_4K:
        row = f"{name}, 4 KiB pages ({unit})"
        ours[row], theirs[row] = rounds_in_turn(
            row, lambda args=args: run_bench(fwe, guest, args),
            lambda args=args: run_bench([], native, args), MICRO_ROUNDS, MICRO_MOST)
    return ours, theirs


def micro_pair(fwe, guest, native):
    """The micro-benchmarks under fwe (`fwe` its command, `guest` the Linux
    build) and natively (`native`), their rounds taken in turn: a runner's
    load comes and goes, and so it falls on both alike."""
    runs = [("startup (ms)", lambda p, b: startup_ms_once(p + [b, "exit"]))]
    # The same with macOS's allocator chosen before fwe starts: where the
    # host's own allocator takes part of the guest's room as a process
    # starts (macOS 26), fwe starts again under the one that does not
    # (`fwe_kernel::room::HOST_ALLOCATOR_ENV`); this row has it chosen
    # already, so the two rows' difference is that second start.
    runs.append(("startup, the host's allocator chosen beforehand (ms)",
                 lambda p, b: startup_ms_once(p + [b, "exit"], env=HOST_ALLOCATOR_ENV)))
    for name, args, unit in MICRO:
        runs.append((f"{name} ({unit})", lambda p, b, args=args: run_bench(p, b, args)))
    # fork + exec of the benchmark itself (under fwe without a root, the
    # guest sees host paths).
    runs.append(
        ("fork+exec+wait (us)", lambda p, b: run_bench(p, b, ["forkexec", "100", b]))
    )
    ours, theirs = {}, {}
    for name, f in runs:
        ours[name], theirs[name] = rounds_in_turn(
            name, lambda: f(fwe, guest), lambda: f([], native), MICRO_ROUNDS, MICRO_MOST)
    # What macOS has no counterpart of, under fwe alone; a row whose budget
    # is its ratio to another of these (RATIOS) with its rounds and that
    # row's taken in turn.
    linux = {f"{name} ({unit})": args for name, args, unit in MICRO_LINUX}
    bases = {RATIOS[row][0] for row in linux if row in RATIOS}
    for row, args in linux.items():
        if row in RATIOS and RATIOS[row][0] in linux:
            base = RATIOS[row][0]
            ours[row], ours[base] = rounds_in_turn(
                row, lambda args=args: run_bench(fwe, guest, args),
                lambda args=linux[base]: run_bench(fwe, guest, args),
                MICRO_ROUNDS, MICRO_MOST, base=base)
        elif row not in bases:
            took = [run_bench(fwe, guest, args) for _ in range(MICRO_ROUNDS)]
            print(f"{row}: rounds under fwe " + ", ".join(f"{t:.4g}" for t in took),
                  file=sys.stderr)
            ours[row] = statistics.median(took)
    for name, args, unit in MICRO_NATIVE:
        took = [run_bench([], native, args) for _ in range(MICRO_ROUNDS)]
        print(f"{name} ({unit}): rounds natively " + ", ".join(f"{t:.4g}" for t in took),
              file=sys.stderr)
        theirs[f"{name} ({unit})"] = statistics.median(took)
    return ours, theirs


def startup_ms_once(cmd, n=30, env=None):
    """The mean time of `n` runs of `cmd`, in milliseconds, with `env` (a
    dict) added to the environment."""
    full = dict(os.environ, **env) if env else None
    start = time.perf_counter()
    for _ in range(n):
        subprocess.run(cmd, check=True, env=full)
    return (time.perf_counter() - start) / n * 1e3


# The host allocator fwe starts under on a host whose default one takes part
# of the guest's room (`fwe_kernel::room::HOST_ALLOCATOR_ENV`).
HOST_ALLOCATOR_ENV = {"MallocZeroOnFree": "0"}


def unpack_lua(tarball, into):
    subprocess.run(["tar", "-xzf", tarball, "-C", into], check=True)
    return os.path.join(into, "lua-5.4.7")


def checked(cmd, retrace=None):
    """Run `cmd`; on failure, show the end of its output and, with
    `retrace` (the command made to trace itself), run it once more that
    way, then stop."""
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if r.returncode == 0:
        return
    print(f"failed ({r.returncode}): {' '.join(cmd)}", file=sys.stderr)
    print((r.stdout + r.stderr)[-4000:], file=sys.stderr)
    if retrace:
        subprocess.run(retrace(cmd), capture_output=True)
        print("traced", file=sys.stderr)
    sys.exit(1)


def lua_build_s(cmd_for, src, retrace=None):
    """Seconds to build Lua from clean with `cmd_for(make_args)`, the
    median of three."""
    # Alpine's clang, in the container.
    return median(lambda: lua_build_once(cmd_for, "clang", retrace), 3)


def lua_build_once(cmd_for, cc, retrace=None):
    """Seconds to build Lua from clean once with `cmd_for(make_args)`, with
    compiler `cc`."""
    checked(cmd_for(["clean"]))
    start = time.perf_counter()
    checked(cmd_for(["-j4", "posix", f"CC={cc}"]), retrace)
    return time.perf_counter() - start


def linux(a):
    x_server(a.xvfb)
    r = micro([], a.bench)
    lua = fetch(*LUA, a.cache)
    with tempfile.TemporaryDirectory() as d:
        src = unpack_lua(lua, d)
        # Docker's official Alpine image from its AWS mirror (Docker Hub
        # refuses anonymous pulls from CI runners' shared addresses for
        # longer), pulled as tools/pull-image.sh asks again.
        image = "public.ecr.aws/docker/library/alpine:3.24"
        subprocess.run([os.path.join(REPO, "tools", "pull-image.sh"), image], check=True)
        # The toolchain installed once, in a container kept for the builds.
        name = f"fwe-bench-{os.getpid()}"
        subprocess.run(
            ["docker", "run", "-d", "--name", name, "-v", f"{src}:/src", image, "sleep", "3600"],
            check=True,
            capture_output=True,
        )
        try:
            subprocess.run(
                ["docker", "exec", name, "apk", "add", "-q", "clang22", "gcc", "make", "musl-dev"],
                check=True,
            )
            r["build Lua (s)"] = lua_build_s(
                lambda args: ["docker", "exec", "-w", "/src", name, "make"] + args, src
            )
            # The workloads, with the Lua just built and Alpine's programs.
            shutil.copytree(WORKLOADS, os.path.join(src, "wl"))
            subprocess.run(
                ["docker", "exec", name, "apk", "add", "-q", "sqlite", "git", "xz", "python3",
                 "postgresql18", "postgresql18-client"],
                check=True,
            )

            def timed(cmd):
                full = ["docker", "exec", name, "sh", "-c", f"rm -rf /tmp/w && mkdir /tmp/w && cd /tmp/w && {cmd}"]
                start = time.perf_counter()
                subprocess.run(full, check=True, capture_output=True)
                return time.perf_counter() - start

            # glxgears and Xvfb, Alpine's, in a container of their own,
            # removed after (killing `docker run` leaves it running).
            env = [x for k, v in GEARS_ENV.items() for x in ("-e", f"{k}={v}")]
            sock = f"/tmp/.X11-unix/X{GEARS_DISPLAY}"
            try:
                r[GEARS] = gears_ms(
                    ["docker", "run", "--rm", "--name", "fwe-gears"] + env + [image, "sh", "-c",
                     # Mesa as the root fwe runs it in has it: 3.25's.
                     "apk add -q -X https://dl-cdn.alpinelinux.org/alpine/v3.25/main"
                     " xvfb font-misc-misc mesa-utils mesa-dri-gallium"
                     f" && (Xvfb :{GEARS_DISPLAY} -screen 0 1024x768x24 -nolisten tcp -noreset"
                     " >/dev/null 2>&1 &)"
                     f" && while [ ! -e {sock} ]; do sleep 0.1; done && {GEARS_CMD}"]
                )
            finally:
                subprocess.run(["docker", "rm", "-f", "fwe-gears"], capture_output=True)
            for row, cmd in (
                ("Lua script (s)", "/src/src/lua /src/wl/bench.lua"),
                ("Python script (s)", "python3 /src/wl/bench.py"),
                ("SQLite (s)", "sqlite3 /tmp/w/db '.read /src/wl/bench.sql'"),
                ("git (s)", "sh /src/wl/git.sh /src/src /usr/bin/git"),
                ("xz (s)", "sh /src/wl/xz.sh /src/src /usr/bin/xz"),
                # As PostgreSQL's own user: it refuses to run as root.
                ("PostgreSQL (s)", "chown postgres /tmp/w && su -s /bin/sh -c "
                 "'cd /tmp/w && sh /src/wl/postgres.sh /usr/libexec/postgresql18' postgres"),
            ):
                r[row] = median(lambda cmd=cmd: timed(cmd), 3)
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    write(a.out, r)


def macos(a):
    # The host's memory watched throughout (tools/hostmem.py): short of it,
    # the run says what holds it, ends fwe's processes and fails.
    def short(why):
        print(f"\n{why}", flush=True)
        hostmem.report()
        ended = hostmem.end_processes("^" + re.escape(a.fwe) + " ")
        print(f"ended {ended} fwe processes; the run stops here", flush=True)
        os._exit(3)

    hostmem.Guard(short).start()
    x_server(a.xvfb)
    fwe = [a.fwe]
    # Where a start's time goes (FWE_TIMING), for the log.
    for args in (["exit"], ["forkexec", "2", a.bench]):
        env = dict(os.environ, FWE_TIMING="1")
        r = subprocess.run(fwe + [a.bench] + args, env=env, capture_output=True, text=True)
        print(r.stderr, file=sys.stderr)
    ours, theirs = micro_pair(fwe, a.bench, a.native)
    small_ours, small_theirs = micro_4k(fwe, a.bench_4k, a.native)
    ours.update(small_ours)
    theirs.update(small_theirs)
    # Where the file calls' time goes under fwe, for the log: the host
    # calls each guest call makes and the path lookups by kind
    # (`FWE_TIMING`'s counts as the process ends), and samples.
    for name, args, _ in MICRO:
        if args[0] == "file":
            n = int(args[2])
            env = dict(os.environ, FWE_TIMING="1")
            r = subprocess.run(fwe + [a.bench, "file", args[1], str(n // 10)], env=env,
                               capture_output=True, text=True, errors="replace")
            counts = [l.split("exit: ", 1)[1] for l in r.stderr.splitlines()
                      if "system calls, by number" in l]
            print(f"{name} (micro): fwe's counts: " + "; ".join(counts), file=sys.stderr)
            sampled(f"{name} (micro)", fwe + [a.bench, "file", args[1], str(30 * n)])
            pcs(f"{name} (micro)", fwe + [a.bench, "file", args[1], str(3 * n)])
    # And calls made side by side by threads: where they wait, under fwe
    # and natively.
    par = ["par", "fstat", "3", "300000"]
    pcs("fstat, 3 threads (micro)", fwe + [a.bench] + par)
    pcs("fstat, 3 threads (micro) natively", [a.native] + par,
        execname=os.path.basename(a.native)[:16])
    # And a fork's: its steps in fwe, the host's calls and the kernel's
    # work in both processes, under fwe and natively.
    phases("fork+exit+wait (micro)", fwe + [a.bench, "fork", "300"])
    fork_parts("fork+exit+wait (micro)", fwe + [a.bench, "forkparts", "300"],
               [a.native, "forkparts", "300"])
    fork_costs("fork+exit+wait (micro)", [a.native])
    fork_timeline("fork+exit+wait (micro)", fwe + [a.bench, "fork", "60"])
    fork_timeline("fork+exit+wait (micro) natively", [a.native, "fork", "60"],
                  execname=os.path.basename(a.native)[:16])
    fork_copies("fork+exit+wait (micro)", fwe + [a.bench, "fork", "50"])
    faulted("fork+exit+wait (micro)", fwe + [a.bench, "fork", "300"])
    faulted("fork+exit+wait (micro) natively", [a.native, "fork", "300"],
            execname=os.path.basename(a.native)[:16])
    footprint("fork+exit+wait (micro)", fwe + [a.bench, "fork", "100000"],
              [a.native, "fork", "100000"])
    pcs("fork+exit+wait (micro)", fwe + [a.bench, "fork", "2000"])
    # And an X frame drawn through shared memory: where the program spends
    # its time, under fwe and natively.
    shm = ["x11", "shm", "2000"]
    pcs("X frame through shared memory (micro)", fwe + [a.bench] + shm)
    pcs("X frame through shared memory (micro) natively", [a.native] + shm,
        execname=os.path.basename(a.native)[:16])
    pcs("fork+exit+wait (micro) natively", [a.native, "fork", "2000"],
        execname=os.path.basename(a.native)[:16])
    # And a fork and exec's (a program that runs others, a shell, git):
    # its steps in fwe (the host's exec of fwe and what runs before its
    # `main` among them), and the host's work in both, under fwe and
    # natively.
    phases("fork+exec+wait (micro)", fwe + [a.bench, "forkexec", "100", a.bench])
    pcs("fork+exec+wait (micro)", fwe + [a.bench, "forkexec", "300", a.bench])
    pcs("fork+exec+wait (micro) natively", [a.native, "forkexec", "300", a.native],
        execname=os.path.basename(a.native)[:16])
    # And a System V segment's cycle: the host's calls under fwe, and
    # natively for macOS's own segment and for a shared memory object.
    seg = ["ipc", "shm", "20000"]
    pcs("System V segment made and removed (micro)", fwe + [a.bench] + seg)
    pcs("System V segment made and removed (micro) natively", [a.native] + seg,
        execname=os.path.basename(a.native)[:16])
    pcs("POSIX shared memory object made and removed (micro) natively",
        [a.native, "ipc", "pshm", "20000"], execname=os.path.basename(a.native)[:16])
    results = {"fwe": ours, "macOS": theirs}
    # The benchmark program alone, and forking and running itself.
    ran = backends(fwe + [a.bench, "forkexec", "2", a.bench])
    results[BACKEND] = {row: ran for row in ours}
    if not a.no_build:
        build(a, fwe, results)
        browsers(a, fwe, results)
        sound(a, fwe, results)
    if a.linux:
        with open(a.linux) as f:
            results["Linux"] = json.load(f)
    if a.linux_vm:
        with open(a.linux_vm) as f:
            results[VM] = json.load(f)
    if a.fwe_vm:
        with open(a.fwe_vm) as f:
            results[FWE_VM] = json.load(f)["fwe"]
    results[BY_ROUND] = ROUND_RATIOS
    results[BY_BASE] = BASE_RATIOS
    results[SPREAD] = ROUND_SPREAD
    write(a.out, results)
    table = render(results, read_history(a.history) if a.history else ())
    over = over_budget(results)
    if over:
        table += "\n\nOver budget: " + ", ".join(over)
    print(table)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(table + "\n")
    if over:
        sys.exit("over budget: " + ", ".join(over))


def fwe_ratio(results, row, against):
    """Row `row`'s fwe / `against` ratio: against macOS, round by round
    where the rounds were taken in turn ([`BY_ROUND`]); else of the two
    figures."""
    if against == "macOS" and row in results.get(BY_ROUND, {}):
        return results[BY_ROUND][row]
    return results["fwe"][row] / results[against][row]


def over_budget(results):
    """The benchmarks whose fwe / macOS ratio exceeds its budget, whose
    figure exceeds its limit, or whose share of fwe's exceeds its share
    budget. A missing figure is one: the budget is not shown to hold."""
    over = []
    shares = results.get(SHARE, {})
    for row, budget in SHARE_BUDGETS.items():
        if row not in results["fwe"]:
            continue
        share = shares.get(row)
        if share is None:
            over.append(f"{row}: no share of fwe's")
        elif share > budget:
            over.append(f"{row} fwe's share {share:.2f}x > {budget}x")
    for row, budget in BUDGETS.items():
        fwe, mac = results["fwe"].get(row), results["macOS"].get(row)
        if fwe is None:
            continue
        if not mac:
            over.append(f"{row}: no macOS figure")
        elif fwe_ratio(results, row, "macOS") > budget:
            over.append(f"{row} {fwe_ratio(results, row, 'macOS'):.1f}x > {budget}x")
    for row, limit in LIMITS.items():
        fwe = results["fwe"].get(row)
        if fwe is not None and fwe > limit:
            over.append(f"{row} {fwe:.2f} > {limit}")
    for row, (base, ratio) in RATIOS.items():
        fwe, of = results["fwe"].get(row), results["fwe"].get(base)
        if fwe is None:
            continue
        if not of:
            over.append(f"{row}: no figure of {base}")
        elif (by := results.get(BY_BASE, {}).get(row, fwe / of)) > ratio:
            over.append(f"{row} {by:.2f}x {base} > {ratio}x")
    return over


def build(a, fwe, results):
    """Lua built with clang under fwe, in an Alpine root's /tmp (the guest
    given only its own environment), and natively with Homebrew's clang of
    the same release, so the two differ by fwe, not by the compiler
    (Apple's clang is another, faster build of it). Then the workloads,
    the Lua script with the Lua each side built."""
    lua = fetch(*LUA, a.cache)
    root = alpine_root("clang", a.cache, a.roots)
    tmp = os.path.join(root, "tmp")
    os.makedirs(tmp, exist_ok=True)
    shutil.rmtree(os.path.join(tmp, "lua-5.4.7"), ignore_errors=True)
    src = unpack_lua(lua, tmp)
    guest_env = ["env", "-i", "PATH=/usr/bin:/bin", "HOME=/root"]
    make = guest_env + fwe + ["--root", root, os.path.join(root, "usr/bin/make")]
    make += ["-C", "/tmp/lua-5.4.7"]
    trace = os.path.abspath("bench-trace.txt")
    i = len(guest_env) + 1  # after fwe itself

    def traced(cmd):
        # The compiler alone, its messages and fwe's shown, then the build.
        alone = guest_env + fwe + ["--strace", "--root", root, os.path.join(root, "usr/bin/clang")]
        r = subprocess.run(alone + ["--version"], capture_output=True, text=True, errors="replace")
        with open("bench-clang.txt", "w") as f:
            f.write(r.stdout + r.stderr)
        print(f"clang --version: {r.returncode}\n{(r.stdout + r.stderr)[-6000:]}", file=sys.stderr)
        return cmd[:i] + ["--strace", f"--strace-file={trace}"] + cmd[i:]

    native = tempfile.mkdtemp()
    native_src = unpack_lua(lua, native)
    # Each round under fwe, then natively, three times: the runner's load
    # falls on both alike. (Its budget is fwe's share, [`SHARE_BUDGETS`].)
    results["fwe"]["build Lua (s)"], results["macOS"]["build Lua (s)"] = rounds_in_turn(
        "build Lua (s)",
        # Alpine's clang, in its root under fwe.
        lambda: lua_build_once(lambda args: make + args, "clang", traced),
        lambda: lua_build_once(lambda args: ["make", "-C", native_src] + args,
                               os.path.join(a.brew, BREW["clang"])),
        3, 3, "{:.2f}")
    checked(make + ["clean"])
    results.setdefault(BACKEND, {})["build Lua (s)"] = backends(
        make + ["-j4", "posix", "CC=clang"])
    # Where one compile's time goes: fwe's marks (start-up, the code pages
    # written as they first ran), and what it and the native one cost the
    # host.
    one = ["-O2", "-c", "-o", "/tmp/one.o", "/tmp/lua-5.4.7/src/lvm.c"]
    clang = guest_env + fwe + ["--root", root, os.path.join(root, "usr/bin/clang")] + one
    timed = clang[:2] + ["FWE_TIMING=1"] + clang[2:]
    r = subprocess.run(timed, capture_output=True, text=True, errors="replace")
    marks = [l.split("timing: ", 1)[1] for l in r.stderr.splitlines() if "timing: " in l]
    print("clang -c lvm.c: fwe's marks: " + "; ".join(marks), file=sys.stderr)
    native_one = [os.path.join(a.brew, BREW["clang"]), "-O2", "-c", "-o",
                  os.path.join(native, "one.o"), os.path.join(native_src, "src/lvm.c")]
    rusage("clang -c lvm.c", "fwe", clang, ())
    rusage("clang -c lvm.c", "macOS", native_one, ())
    sampled("clang -c lvm.c", clang)
    # fwe's share of one compile: the build's budget.
    mine = pcs("clang -c lvm.c", clang, True)
    if mine:
        results.setdefault(SHARE, {})["build Lua (s)"] = mine[1] / max(mine[0], 1)
    # Its memory as it compiles, by kind of region.
    proc = subprocess.Popen(clang, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.25)
    v = subprocess.run(["vmmap", "-summary", str(proc.pid)], capture_output=True, text=True,
                       errors="replace").stdout
    proc.wait()
    table = v[v.find("REGION TYPE"):v.find("TOTAL, minus")]
    print("clang -c lvm.c under fwe, its memory:\n" + table, file=sys.stderr)
    # Its system calls, and how much memory it maps and unmaps.
    trace = os.path.abspath("bench-clang-one.trace")
    subprocess.run(clang[:i] + ["--strace", f"--strace-file={trace}"] + clang[i:],
                   capture_output=True)
    calls = collections.Counter()
    sizes = collections.Counter()
    with open(trace, errors="replace") as f:
        for line in f:
            m = re.search(r"\] ([a-z_0-9]+)\(([^,)]*)(?:, ([^,)]*))?", line)
            if m:
                calls[m.group(1)] += 1
                if m.group(1) in ("mmap", "munmap") and m.group(3):
                    sizes[m.group(1)] += int(m.group(3), 16)
    top = ", ".join(f"{c} {n}" for n, c in calls.most_common(12))
    mib = {k: v >> 20 for k, v in sizes.items()}
    print(f"clang -c lvm.c: {sum(calls.values())} system calls: {top}; MiB {mib}", file=sys.stderr)
    # The Lua it built runs.
    out = subprocess.run(
        fwe + ["--root", root, os.path.join(src, "src/lua"), "-e", "print(6*7)"],
        check=True,
        capture_output=True,
        text=True,
    )
    if out.stdout.strip() != "42":
        sys.exit(f"the Lua fwe built printed {out.stdout!r}")
    # The Lua script, in the build's root.
    shutil.copytree(WORKLOADS, os.path.join(tmp, "wl"), dirs_exist_ok=True)
    workload(
        results,
        "Lua script (s)",
        guest_env + fwe + ["--root", root, os.path.join(src, "src/lua"), "/tmp/wl/bench.lua"],
        [os.path.join(native_src, "src/lua"), os.path.join(WORKLOADS, "bench.lua")],
        (),
        len(guest_env) + 1,
        profiled=True,
        share=True,
    )
    workloads(a, fwe, guest_env, os.path.join(native_src, "src"), results)
    postgres(a, fwe, guest_env, results)
    results["fwe"][GEARS] = gears_fwe(a, fwe, guest_env)
    if not a.no_gpu:
        vulkan(a, fwe, guest_env, results)
    jdk(a, fwe, guest_env, results)
    host_costs()
    # (Node.js's threads compile and collect beside its script; LuaJIT's
    # one runs it.)
    for name, manifest, program, script, cpu in [
            ("Node.js", "nodejs", "/usr/bin/node", "bench.js", True),
            ("LuaJIT", "luajit", "/usr/bin/luajit", "bench.lua", False)]:
        jit_runtime(a, fwe, guest_env, results, name, manifest, program, script, cpu)
    shutil.rmtree(native, ignore_errors=True)


def host_costs():
    """What the host's work behind a translator costs, natively
    (tools/bench/host.c): a fault, a fetch from a page that is not
    executable (as native code's jump into a JIT's code reaches fwe) and a
    read of a page with no access, and the lines the kernel logged for the
    process meanwhile; and code made ready to run after it is written, a
    cache line at a time."""
    d = tempfile.mkdtemp()
    exe = os.path.join(d, "host")
    subprocess.run(["cc", "-O2", "-o", exe, os.path.join(os.path.dirname(__file__), "host.c")],
                   check=True)
    p = subprocess.Popen([exe, "20000"], stdout=subprocess.PIPE, text=True)
    fetch, read, dc, ic, sys_call = p.communicate()[0].split()
    logged = subprocess.run(["log", "show", "--last", "5m", "--style", "compact", "--predicate",
                             f"processID == {p.pid} AND sender == \"kernel\""],
                            capture_output=True, text=True, errors="replace").stdout.splitlines()
    logged = [l for l in logged if str(p.pid) in l]
    print(f"The host's faults: a fetch from a page not executable {fetch} us, a read of a page "
          f"with no access {read} us; the kernel logged {len(logged)} lines for them"
          + (f", the first: {logged[0]}" if logged else ""), file=sys.stderr)
    print(f"The host's code made ready to run, a cache line: dc cvau {dc} ns, ic ivau {ic} ns, "
          f"sys_icache_invalidate {sys_call} ns", file=sys.stderr)
    shutil.rmtree(d, ignore_errors=True)


def jit_runtime(a, fwe, guest_env, results, name, manifest, program, script, cpu=False):
    """A JIT runtime at work: `program` of Alpine's root `manifest` running
    `script` (tools/bench/workloads) under fwe, and Homebrew's build of the
    same release natively (BREW, by the program's name). Then where its
    time goes under fwe by program counter, translated code named by the
    code cache's map; and the translator's counts. The script runs three
    times sharing one directory of blocks made (`FWE_JIT_SEEN`), each run
    counting the blocks an earlier one made, of a file's code and of
    generated code: the third makes none that two earlier runs made at the
    same address from the same words, calls and entry (it takes them from
    the directory). Then it runs once with its blocks counting their runs
    (`FWE_JIT_COUNT`)."""
    root = alpine_root(manifest, a.cache, a.roots)
    shutil.copytree(WORKLOADS, os.path.join(root, "tmp/wl"), dirs_exist_ok=True)
    ours = guest_env + fwe + ["--root", root, os.path.join(root, program.lstrip("/")),
                              f"/tmp/wl/{script}"]
    theirs = [os.path.join(a.brew, BREW[os.path.basename(program)]),
              os.path.join(WORKLOADS, script)]
    workload(results, f"{name} (s)", ours, theirs, (), len(guest_env) + 1, cpu=cpu)
    jit_map = tempfile.mkdtemp()
    pcs(name, guest_env + [f"FWE_JIT_MAP={jit_map}"] + ours[len(guest_env):], jit_map=jit_map)
    shutil.rmtree(jit_map, ignore_errors=True)
    pcs(f"{name} natively", theirs, execname=os.path.basename(program))
    seen = tempfile.mkdtemp()
    for label, extra in [("", [f"FWE_JIT_SEEN={seen}"]), (" again", [f"FWE_JIT_SEEN={seen}"]),
                         (" a third time", [f"FWE_JIT_SEEN={seen}"]),
                         (" with its blocks counting", ["FWE_JIT_COUNT=1"])]:
        r = run_limited(guest_env + ["FWE_TIMING=1"] + extra + ours[len(guest_env):],
                        f"{name}{label}")
        said = [line.split("timing: ", 1)[1] for line in r.stderr.splitlines()
                if "timing: exit" in line and ("JIT code: " in line or "system calls" in line)]
        print(f"{name}{label}, fwe's marks (exit {r.returncode}): " + " | ".join(said),
              file=sys.stderr)
        if label == " a third time":
            # Blocks of generated code two earlier runs made at the same
            # address from the same words, with the same calls and entry,
            # made again: none (taken, kept).
            twice = [int(m.group(1)) for m in
                     (re.search(r"made before by another process: .*?; generated \d+ \((\d+)\)",
                                s) for s in said) if m]
            if not twice:
                sys.exit(f"{name}: no count of blocks made before in {said!r}")
            if sum(twice) != 0:
                sys.exit(f"{name}: {sum(twice)} blocks of generated code two earlier runs "
                         f"made, made again rather than taken: {said!r}")
    shutil.rmtree(seen, ignore_errors=True)


# The most seconds one run of a workload is allowed to take: a run that
# hangs fails the benchmarks saying where it is, rather than the job's time
# limit saying nothing.
LIMIT = 300


def run_limited(cmd, name, env=None, limit=LIMIT, keep=None):
    """`cmd` run as `subprocess.run` with its output captured as text (in
    environment `env`, or this one's), for at most `limit` seconds. Past
    them, each of its processes is sampled (`bench-<name>-hung-<pid>.sample`,
    uploaded with the results; the top of its threads' stacks printed), the
    host's Unix sockets are listed ([`hung_sockets`]), the processes are
    ended, `keep` (if given) is handed what they wrote, and the benchmarks
    fail. Its processes are its descendants and, for a run under fwe, every
    process of fwe's on its root: a daemon a guest started (a database's
    server) has left the session and its parent."""
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         errors="replace", start_new_session=True, env=env)
    try:
        out, err = p.communicate(timeout=limit)
    except subprocess.TimeoutExpired:
        slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
        pids = processes_of(p, cmd[cmd.index("--root") + 1] if "--root" in cmd else None)
        for pid in pids:
            path = os.path.abspath(f"bench-{slug}-hung-{pid}.sample")
            subprocess.run(["sample", str(pid), "3", "-file", path], capture_output=True)
            try:
                with open(path, errors="replace") as f:
                    text = f.read()
            except OSError:
                continue
            top = text.split("Sort by top of stack", 1)[-1].split("\n\n", 1)[0].splitlines()[1:25]
            print(f"{name}: process {pid} after {limit} s, on top of its stacks:\n"
                  + "\n".join(top), file=sys.stderr)
        hung_sockets(slug, name, pids)
        if "--root" in cmd:
            # fwe is what comes before `--root` (`env -i ...` can come
            # before it).
            at = cmd.index("--root")
            hung_guests(cmd[at - 1], cmd[at + 1], slug, name, pids, env)
        os.killpg(p.pid, signal.SIGKILL)
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        out, err = p.communicate()
        if keep:
            keep(out, err)
        sys.exit(f"{name}: still running after {limit} s: {cmd}\nits error output's end: "
                 f"{err[-3000:]}")
    return subprocess.CompletedProcess(cmd, p.returncode, out, err)


def hung_guests(fwe, root, slug, name, pids, env):
    """What the guests of `pids` are, as a guest on the same `root` sees
    them through fwe's `/proc` (kept as `bench-<slug>-hung.guests`,
    uploaded with the results): each one's command line and descriptors,
    and the Unix sockets' table, whose inodes the descriptors' links name.
    Run under fwe `fwe`, for at most 60 seconds."""
    script = ("for p in " + " ".join(str(p) for p in pids) + "; do "
              "[ -d /proc/$p ] || continue; "
              "echo \"== $p: $(tr '\\0' ' ' < /proc/$p/cmdline)\"; ls -l /proc/$p/fd; done; "
              "echo '== /proc/net/unix'; cat /proc/net/unix")
    # The program is named by its path on the Mac: BusyBox's (Alpine's
    # /bin/sh names it by its path in the root), else the root's /bin/sh.
    busybox = os.path.join(root, "bin/busybox")
    shell = [busybox, "sh"] if os.path.exists(busybox) else [os.path.join(root, "bin/sh")]
    try:
        r = subprocess.run([fwe, "--root", root] + shell + ["-c", script], capture_output=True,
                           text=True, errors="replace", timeout=60, env=env,
                           stdin=subprocess.DEVNULL)
        text = r.stdout + r.stderr
    except subprocess.TimeoutExpired as e:
        text = f"(no answer in 60 s) {e.stdout or ''}"
    with open(os.path.abspath(f"bench-{slug}-hung.guests"), "w") as f:
        f.write(text)
    print(f"{name}: its guests, as fwe's /proc shows them:\n{text[-6000:]}", file=sys.stderr)


def hung_sockets(slug, name, pids):
    """Every Unix socket of the host's processes (`lsof -U`, kept as
    `bench-<slug>-hung.sockets`, uploaded with the results), and for each
    of `pids`' sockets with a peer, which processes hold that peer: a
    process that waits on its socket for the end of a peer that has gone
    waits for whoever holds the peer still."""
    r = subprocess.run(["lsof", "-U", "-n", "-P"], capture_output=True, text=True,
                       errors="replace")
    with open(os.path.abspath(f"bench-{slug}-hung.sockets"), "w") as f:
        f.write(r.stdout)
    rows = [l.split() for l in r.stdout.splitlines()[1:]]
    # COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME: DEVICE is the
    # socket, NAME `->0x...` its peer. A Unix socket's NODE is empty, so
    # its row has eight fields.
    holders = collections.defaultdict(set)
    for row in rows:
        if len(row) >= 6:
            holders[row[5]].add(f"{row[0]} {row[1]} fd {row[3]}")
    for row in rows:
        if len(row) >= 8 and row[1].isdigit() and int(row[1]) in pids and row[-1].startswith("->"):
            peer = row[-1][2:]
            print(f"{name}: process {row[1]} fd {row[3]} (socket {row[5]}): its peer {peer} "
                  f"held by {sorted(holders.get(peer, [])) or 'no process'}", file=sys.stderr)


def processes_of(p, root=None):
    """Process `p` and its descendants, and for a run under fwe every
    process of fwe's on `root` (a guest's daemon leaves its session):
    exact pids, never this one or 0."""
    pids, todo = [], [p.pid]
    while todo:
        pid = todo.pop()
        pids.append(pid)
        kids = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True)
        todo += [int(k) for k in kids.stdout.split()]
    if root:
        ours = subprocess.run(["pgrep", "-f", "--", f"--root {root} "], capture_output=True,
                              text=True)
        pids += [int(k) for k in ours.stdout.split() if int(k) not in pids]
    return [pid for pid in pids if pid > 0 and pid != os.getpid()]


def linux_env(**extra):
    """The environment a guest program of the browser and Electron rows
    starts with: a Linux one, as `env -i` gives the other rows' guests, not
    the Mac's (whose `TMPDIR` names a directory the root does not have,
    where Chromium makes its socket directory), with `extra`."""
    return dict({"PATH": "/usr/bin:/bin", "HOME": "/root", "LANG": "C.UTF-8"}, **extra)


def cpu_seconds(text):
    """`ps`'s CPU time ("M:SS.ss", or "H:MM:SS.ss") in seconds."""
    total = 0.0
    for part in text.split(":"):
        total = total * 60 + float(part)
    return total


def browser_processes(pids):
    """Each of `pids` still running, as (pid, what it is, CPU seconds so
    far): what it is is Chromium's or Electron's process type
    (`--type=`, a utility's sub-type), "browser" without one, and a
    zygote's fork child (a renderer, whose host command line is the
    zygote's) as "zygote child"."""
    if not pids:
        return []
    ps = subprocess.run(["ps", "-o", "pid=,ppid=,time=,command=", "-p",
                         ",".join(map(str, pids))], capture_output=True, text=True,
                        errors="replace").stdout
    rows = {}
    for line in ps.splitlines():
        p = line.split(None, 3)
        if len(p) < 4:
            continue
        kind = re.search(r"--type=(\S+)", p[3])
        sub = re.search(r"--utility-sub-type=(?:\w+\.)*?(\w+)\.mojom", p[3])
        what = (kind.group(1) if kind else "browser") + (f" {sub.group(1)}" if sub else "")
        rows[int(p[0])] = (int(p[1]), what, p[3], cpu_seconds(p[2]))
    out = []
    for pid, (ppid, what, command, cpu) in rows.items():
        if ppid in rows and rows[ppid][2] == command:
            what = f"{what} child"
        out.append((pid, what, cpu))
    return out


def cpu_by_process(name, side, ms, pids):
    """Log a browser round's figure `ms` beside the CPU time its processes
    (`pids`) took, in all and by what each is ([`browser_processes`]): a
    slow round that took more CPU worked more, one that did not waited."""
    procs = browser_processes(pids)
    kinds = collections.defaultdict(float)
    for _, what, cpu in procs:
        kinds[what] += cpu
    each = ", ".join(f"{k} {v:.2f}" for k, v in sorted(kinds.items(), key=lambda kv: -kv[1]))
    print(f"{name}: {side} round {ms:.1f} ms, CPU {sum(kinds.values()):.2f} s in "
          f"{len(procs)} processes: {each}", file=sys.stderr, flush=True)


def round_tracer(name):
    """DTrace started on every fwe process for [`round_profile`]: each
    sample's program counter (0 in the kernel), and the CPU time each spends
    in each host system call and Mach trap. Returns (the process, its
    output file), once it has had the time it takes to start. A sample in
    the kernel is kept by what the thread was doing there (in a host call,
    in a Mach trap, or neither: a fault or an exception) and the user
    program counter it came from; and each process's VM events
    (`vminfo`) and the host signals it handled are counted. The user
    stacks of the samples outside the kernel, and of those in it for a
    fault or an exception, are kept too."""
    out = trace_file(name, "round")
    # The calls' clauses come first: D takes a thread-local variable's type
    # from the first clause that assigns it, and the samples' read them.
    script = ('syscall:::entry /execname == "fwe"/ { self->v = vtimestamp; } '
              'syscall:::return /self->v/ { @c[pid, probefunc] = sum(vtimestamp - self->v); '
              'self->v = 0; } '
              'mach_trap:::entry /execname == "fwe"/ { self->m = vtimestamp; } '
              'mach_trap:::return /self->m/ { @c[pid, strjoin("mach:", probefunc)] = '
              'sum(vtimestamp - self->m); self->m = 0; } '
              'profile-997 /execname == "fwe" && arg1/ { @s[pid, arg1] = count(); '
              '@u[pid, 0, ustack(10)] = count(); } '
              'profile-997 /execname == "fwe" && arg0/ { '
              '@k[pid, self->v ? 1 : self->m ? 2 : 0, uregs[R_PC]] = count(); } '
              'profile-997 /execname == "fwe" && arg0 && !self->v && !self->m/ { '
              '@u[pid, 1, ustack(10)] = count(); } '
              'vminfo::: /execname == "fwe"/ { @v[pid, probename] = count(); } '
              # A page first touched, by the stack that touched it.
              'vminfo:::zfod /execname == "fwe"/ { @z[pid, ustack(16)] = count(); } '
              'proc:::signal-handle /execname == "fwe"/ { @g[pid, arg0] = count(); } '
              'END { printa("s %d %d %@d\\n", @s); printa("k %d %d %d %@d\\n", @k); '
              'printa("c %d %s %@d\\n", @c); printa("v %d %s %@d\\n", @v); '
              'printa("g %d %d %@d\\n", @g); printa("u %d %d %@d%k\\nendu\\n", @u); '
              'printa("z %d %@d%k\\nendu\\n", @z); }')
    tracer = subprocess.Popen(["sudo", "-n", "dtrace", "-q", "-x", "aggsize=64m", "-n", script,
                               "-o", out],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              errors="replace")
    time.sleep(2)
    return tracer, out


def round_profile(name, tracer, pids):
    """Log where a browser round's processes (`pids`, still running) spent
    their time up to its figure, from [`round_tracer`]'s DTrace, by what
    each is ([`browser_processes`]): its samples in the kernel, in fwe's
    functions, in the guest's files (its prepared images among them), in
    fwe's stubs, in anonymous memory by tag (fwe's translations of code made
    at run time among it) and in the host's libraries; and
    the CPU time of the host calls it made. For reading only: a failure is
    said and the run goes on."""
    procs = {pid: what for pid, what, _ in browser_processes(pids)}
    regions = {pid: host_regions(pid) for pid in procs}
    proc, out = tracer
    dtrace = subprocess.run(["pgrep", "-P", str(proc.pid)], capture_output=True,
                            text=True).stdout.split()
    subprocess.run(["sudo", "-n", "kill", "-INT"] + dtrace, capture_output=True)
    try:
        said = proc.communicate(timeout=60)[0]
    except subprocess.TimeoutExpired:
        subprocess.run(["sudo", "-n", "kill", "-KILL"] + dtrace, capture_output=True)
        print(f"{name}: DTrace did not end in 60 s", file=sys.stderr)
        return
    samples, calls = collections.Counter(), collections.Counter()
    # In the kernel: (pid, what it was doing, the user pc), and by kind
    # of process its VM events and the host signals it handled.
    kernel, vm, signals = collections.Counter(), collections.Counter(), collections.Counter()
    # (pid, 0 outside the kernel or 1 in it for a fault or exception) ->
    # [(samples, fwe's functions on the stack)].
    stacks = collections.defaultdict(list)
    # (pid, the innermost of fwe's functions on the stack, or the first
    # frame) -> zero-filled pages.
    zeroed = collections.Counter()
    # (pid, fwe's functions on the stack, innermost first) -> zero-filled
    # pages.
    zeroed_by = collections.Counter()
    stack = zstack = None
    if os.path.exists(out):
        for line in open(out, errors="replace"):
            p = line.split()
            if stack is not None:
                if p == ["endu"]:
                    if stack[0] in procs:
                        stacks[(stack[0], stack[1])].append((stack[2], stack[3]))
                    stack = None
                elif p and p[0].startswith("fwe`"):
                    stack[3].add(rust_name(p[0][4:].split("+")[0]))
                continue
            if zstack is not None:
                if p == ["endu"]:
                    if zstack[0] in procs and zstack[2]:
                        zeroed[(zstack[0], next(
                            (f for f in zstack[2] if f.startswith("fwe`")), zstack[2][0]))] \
                            += zstack[1]
                        chain = []
                        for f in zstack[2]:
                            if f.startswith("fwe`"):
                                f = rust_name(f[4:].split("+")[0])
                                if not chain or chain[-1] != f:
                                    chain.append(f)
                        if chain:
                            zeroed_by[(zstack[0], " < ".join(chain[:6]))] += zstack[1]
                    zstack = None
                elif p:
                    zstack[2].append(p[0])
                continue
            if len(p) == 4 and p[0] == "u" and p[1].isdigit():
                stack = (int(p[1]), int(p[2]), int(p[3]), set())
                continue
            if len(p) == 3 and p[0] == "z" and p[1].isdigit():
                zstack = (int(p[1]), int(p[2]), [])
                continue
            if len(p) < 4 or not p[1].isdigit() or int(p[1]) not in procs:
                continue
            if len(p) == 4 and p[0] == "s":
                samples[(int(p[1]), int(p[2]))] += int(p[3])
            elif len(p) == 5 and p[0] == "k":
                kernel[(int(p[1]), int(p[2]), int(p[3]))] += int(p[4])
                samples[(int(p[1]), 0)] += int(p[4])
            elif len(p) == 4 and p[0] == "c":
                calls[(procs[int(p[1])], p[2])] += int(p[3])
            elif len(p) == 4 and p[0] == "v":
                vm[(procs[int(p[1])], p[2])] += int(p[3])
            elif len(p) == 4 and p[0] == "g":
                signals[(procs[int(p[1])], int(p[2]))] += int(p[3])
    if not samples:
        print(f"{name}: no samples traced: {said.strip()[-500:]}", file=sys.stderr)
        return
    # Each process's fwe: its own slide (every exec starts a fresh one).
    fwes = {}
    for pid, rs in regions.items():
        r = next((r for r in rs if os.path.basename(r[2]) == "fwe"), None)
        if r:
            fwes[pid] = (r[0], r[2])
    names = {}
    for pid, (lo, exe) in fwes.items():
        pcs = {pc for (q, pc) in samples if q == pid} | {pc for (q, _, pc) in kernel if q == pid}
        mine = sorted(pc for pc in pcs
                      if pc and in_region(regions[pid], pc, lambda r: r[2] == exe))
        if mine:
            syms = subprocess.run(["atos", "-o", exe, "-l", f"{lo:#x}"]
                                  + [f"{pc:#x}" for pc in mine], capture_output=True,
                                  text=True, errors="replace").stdout.splitlines()
            for pc, sym in zip(mine, syms):
                names[(pid, pc)] = rust_name(re.sub(r" \(in .*", "", sym).strip())

    def where(pid, pc):
        if pc == 0:
            return "kernel", None
        r = in_region(regions[pid], pc, lambda r: True)
        if r is None:
            return "unmapped", None
        if pid in fwes and r[2] == fwes[pid][1]:
            return "fwe", names.get((pid, pc))
        if r[3] == STUB_TAG:
            return "fwe's stubs", None
        if r[3] == SHARED_CACHE_TAG:
            return "host libraries", shared_cache_name(pc).split("+")[0]
        if r[2]:
            return ("host libraries" if r[2].startswith(("/usr/lib", "/System")) else "guest",
                    os.path.basename(r[2]))
        return f"anonymous (tag {r[3]})", None

    def label(place, detail):
        return f"{detail} ({place})" if place != "fwe" else detail

    kinds = collections.defaultdict(lambda: (collections.Counter(), collections.Counter()))
    for (pid, pc), n in samples.items():
        place, detail = where(pid, pc)
        by_place, by_name = kinds[procs[pid]]
        by_place[place] += n
        if detail:
            by_name[label(place, detail)] += n
    # The kernel's samples by what the thread was doing, and those neither
    # in a host call nor a Mach trap by the user code they came from.
    doing = collections.defaultdict(collections.Counter)
    came = collections.defaultdict(collections.Counter)
    for (pid, how, pc), n in kernel.items():
        doing[procs[pid]][("faults and exceptions", "host calls", "Mach traps")[how]] += n
        if how == 0:
            place, detail = where(pid, pc)
            # A host library's by its function: which call's wrapper or
            # which routine the fault or exception came from.
            if place == "host libraries" and in_region(
                    regions[pid], pc, lambda r: r[3] == SHARED_CACHE_TAG):
                detail = shared_cache_function(pc)
            came[procs[pid]][label(place, detail) if detail else place] += n
    print(f"{name}: where each kind of process's samples were, up to the figure:",
          file=sys.stderr)
    for what, (by_place, by_name) in sorted(kinds.items(), key=lambda kv: -sum(kv[1][0].values())):
        total = sum(by_place.values())
        places = ", ".join(f"{k} {100 * v / total:.0f}%" for k, v in by_place.most_common())
        top = "; ".join(f"{k} {100 * v / total:.1f}%" for k, v in by_name.most_common(25))
        host = sorted(((c, ns) for (w, c), ns in calls.items() if w == what), key=lambda x: -x[1])
        hosts = ", ".join(f"{c} {ns / 1e6:.0f} ms" for c, ns in host[:12])
        inside = sum(doing[what].values()) or 1
        how = ", ".join(f"{k} {100 * v / inside:.0f}%" for k, v in doing[what].most_common())
        whence = "; ".join(f"{k} {100 * v / inside:.1f}%" for k, v in came[what].most_common(15))
        events = ", ".join(f"{k} {v}" for (w, k), v in
                           sorted(vm.items(), key=lambda kv: -kv[1]) if w == what)
        handled = ", ".join(f"{k} {v}" for (w, k), v in
                            sorted(signals.items(), key=lambda kv: -kv[1]) if w == what)
        # fwe's functions with what they call: outside the kernel, and in
        # it for faults and exceptions, each over the kind's samples.
        withs = []
        for k in (0, 1):
            funcs = collections.Counter()
            for (pid, kk), ss in stacks.items():
                if kk == k and procs[pid] == what:
                    for n, fs in ss:
                        for f in fs:
                            funcs[f] += n
            withs.append("; ".join(f"{f} {100 * n / total:.1f}%"
                                   for f, n in funcs.most_common(20)))
        # Its zero-filled pages, by what touched them first.
        zeros = collections.Counter()
        for (pid, frame), n in zeroed.items():
            if procs[pid] != what:
                continue
            if frame.startswith("fwe`"):
                zeros[rust_name(frame[4:].split("+")[0])] += n
            elif frame.startswith("0x"):
                place, detail = where(pid, int(frame, 16))
                zeros[label(place, detail) if detail else place] += n
            else:
                zeros[frame.split("`")[0]] += n
        zero = "; ".join(f"{k} {v}" for k, v in zeros.most_common(15))
        chains = collections.Counter()
        for (pid, chain), n in zeroed_by.items():
            if procs[pid] == what:
                chains[chain] += n
        zero_chains = "; ".join(f"{v}: {k}" for k, v in chains.most_common(10))
        print(f"  {what}: {total} samples: {places}\n    named: {top}\n"
              f"    fwe's functions with what they call: {withs[0]}\n"
              f"    host calls' CPU: {hosts}\n"
              f"    in the kernel: {how}; faults and exceptions came from: {whence}\n"
              f"    faults and exceptions under fwe's functions: {withs[1]}\n"
              f"    VM events: {events}; host signals handled: {handled or 'none'}\n"
              f"    pages zero-filled, by the innermost of fwe's functions on the stack "
              f"that touched them, else where it was: {sum(zeros.values())}: {zero}\n"
              f"    and by fwe's functions on the stack: {zero_chains}",
              file=sys.stderr, flush=True)


def in_region(regions, pc, test):
    """The region of `regions` (in address order, as [`host_regions`]
    gives them) holding `pc`, if it passes `test`, else None."""
    i = bisect.bisect_right([r[0] for r in regions], pc) - 1
    if i >= 0 and pc < regions[i][1] and test(regions[i]):
        return regions[i]
    return None


def stalled(name, pids, waited):
    """Where each of a browser round's processes (`pids`) is, once the
    round has taken `waited` seconds, past what its rounds take: each
    sampled for a second at once (macOS's `sample`), its CPU time over that
    second and its threads' most frequent tops of stack."""
    before = {pid: cpu for pid, _, cpu in browser_processes(pids)}
    files = {pid: trace_file(f"{name} stalled {pid}", "sample") for pid in before}
    samplers = [subprocess.Popen(["sample", str(pid), "1", "1", "-file", f],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                for pid, f in files.items()]
    for s in samplers:
        try:
            s.wait(timeout=30)
        except subprocess.TimeoutExpired:
            s.kill()
    print(f"{name}: a round past {waited:.1f} s, its processes over one second:",
          file=sys.stderr)
    for pid, what, cpu in browser_processes(list(before)):
        tops = collections.Counter()
        if os.path.exists(files[pid]):
            with open(files[pid], errors="replace") as f:
                lines = iter(f)
                for line in lines:
                    if line.startswith("Sort by top of stack"):
                        break
                for line in lines:
                    m = re.match(r"\s+(.+?)\s+\(in ([^)]*)\)\s+(?:\[[^]]*\]\s+)?(\d+)\s*$", line)
                    if not m:
                        if line.strip() == "" and tops:
                            break
                        continue
                    sym, where = m.group(1), m.group(2)
                    if where.startswith("<unknown") or sym.startswith("???"):
                        sym, where = "guest code", "guest"
                    tops[f"{sym[:50]} ({where})"] += int(m.group(3))
        top = "; ".join(f"{s} {n}" for s, n in tops.most_common(8))
        print(f"  {pid} {what}: CPU {cpu - before.get(pid, cpu):.2f} s; {top}",
              file=sys.stderr, flush=True)


def logged(cmd, key, name, env=None, root=None, side=None, watch=None, profile=False,
           jit=False):
    """The figure `cmd` (a browser loading one of PAGES) logs on its
    standard error as "fwe-bench KEY <number>" (Chromium writes a page's
    console there with `--enable-logging=stderr`), then the browser's
    processes ended ([`processes_of`]); and the backends that ran its
    programs until then, by `FWE_TIMING`'s marks where `env` sets it
    ([`backends`]). With `side` ("fwe" or "macOS"), the CPU time its
    processes took is logged ([`cpu_by_process`]); with `watch`, where they
    are once it has run `watch` seconds without its figure ([`stalled`]);
    with `profile`, where its processes' time went up to its figure
    ([`round_profile`]); with `jit` (and `FWE_TIMING` set in `env`), the
    browser is asked to end (`SIGTERM`) once its figure is in, and each
    process's count of the code it ran by translation, as it ended, and
    the code of each image it loaded beyond its stubs' reach, and its
    system calls and requests to other processes, are logged by what the
    process was. Fails past LIMIT seconds, or on the
    page's "fwe-bench error"."""
    tracer = round_tracer(name) if profile else None
    p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
                         errors="replace", start_new_session=True, env=env)
    found, tail, ran = [], collections.deque(maxlen=40), collections.Counter()
    # The figure's line read (or the end of the error output); and each
    # process's count of its translated code, by host pid.
    figure, jits, beyond = threading.Event(), {}, []
    # And each process's system calls and requests to others, by host pid.
    calls = {}

    def read():
        for line in p.stderr:
            tail.append(line)
            ran.update(re.findall(r"timing: backend: (native|vm) ", line))
            j = re.search(r"\[fwe (\d+)\] timing: exit: JIT code: (.*?) \+\d+us \(", line)
            if j:
                jits[int(j.group(1))] = j.group(2)
            c = re.search(r"\[fwe (\d+)\] timing: exit: (\d+ system calls, by number.*?) \+\d+us \(",
                          line)
            if c:
                calls[int(c.group(1))] = c.group(2)
            b = re.search(r"\[fwe (\d+)\] timing: (.*? beyond its stubs' reach.*?) \+\d+us \(", line)
            if b and jit:
                beyond.append(b.groups())
            m = re.search(r"fwe-bench (\w+) ([0-9.]+|.*)", line)
            if not found and m and (m.group(1) == key or m.group(1) == "error"):
                found.append((m.group(1), m.group(2)))
                figure.set()
                if not jit:
                    return
        figure.set()

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    started = time.monotonic()
    if watch:
        figure.wait(watch)
        if not figure.is_set():
            stalled(name, processes_of(p, root), watch)
    figure.wait(max(LIMIT - (time.monotonic() - started), 0))
    pids = processes_of(p, root)
    if jit and found and found[0][0] == key:
        kinds = {pid: what for pid, what, _ in browser_processes(pids)}
        try:
            os.kill(p.pid, signal.SIGTERM)
        except OSError:
            pass
        # (The error output ends when every process holding it has.)
        reader.join(60)
        for pid, counts in sorted(jits.items(), key=lambda kv: kinds.get(kv[0], "~")):
            print(f"{name}: {kinds.get(pid, 'a process')} ({pid}), the code it ran by "
                  f"translation: {counts}", flush=True)
        if not jits:
            print(f"{name}: no process said what it ran by translation as it ended", flush=True)
        for pid, counts in sorted(calls.items(), key=lambda kv: kinds.get(kv[0], "~")):
            print(f"{name}: {kinds.get(pid, 'a process')} ({pid}), its calls: {counts}", flush=True)
        for pid, said in sorted(set(beyond)):
            print(f"{name}: {kinds.get(int(pid), 'a process')} ({pid}): {said}", flush=True)
    if side and found and found[0][0] == key:
        cpu_by_process(name, side, float(found[0][1]), pids)
    if tracer:
        round_profile(name, tracer, pids)
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    p.wait()
    if not found or found[0][0] != key:
        sys.exit(f"{name}: no figure from {cmd} ({found}); its error output's end:\n"
                 + "".join(tail))
    which = ("native" if "native" in ran else "VM") if len(ran) == 1 else (
        f"native {ran['native']}, VM {ran['vm']}" if ran else "unknown")
    return float(found[0][1]), which


def kept_translations(name):
    """The translations fwe keeps for later processes (crates/native/src/jit/kept.rs),
    as they are on disk: each part's directory (the file's device, inode and
    load address; under its build's), its files of records and their bytes."""
    parts = sorted(glob.glob(f"/private/var/folders/*/*/T/fwe-{os.getuid()}/v*-translations/*/*"))
    said = []
    for d in parts:
        recs = glob.glob(os.path.join(d, "*.rec"))
        size = sum(os.path.getsize(r) for r in recs if os.path.exists(r))
        build = os.path.basename(os.path.dirname(d))[:12]
        said.append(f"{build}…/{os.path.basename(d)}: {len(recs)} files, {size >> 10} KiB")
    print(f"{name}: translations kept: " + ("; ".join(said) or "none"), flush=True)


def browsers(a, fwe, results):
    """Alpine's Chromium under fwe against Chrome for Testing of the same
    release natively, headless, with the same switches (no sandbox, no GPU:
    the same work each side): a page loaded (PAGES/load.html) and video
    frames decoded and drawn (PAGES/frames.html). And Electron's start-up,
    an app showing a page (ELECTRON_APP) to its page's load, on Debian 13
    under fwe against Electron's macOS build of the same release."""
    ours, theirs = results["fwe"], results["macOS"]
    root = alpine_root("browsers", a.cache, a.roots)
    pages = os.path.join(root, "tmp/fwe-pages")
    shutil.rmtree(pages, ignore_errors=True)
    shutil.copytree(PAGES, pages)
    mac = unzipped_mac(CHROME_MAC, "chrome-mac", a)
    chrome = os.path.join(mac, "chrome-mac-arm64", "Google Chrome for Testing.app", "Contents",
                          "MacOS", "Google Chrome for Testing")
    switches = ["--headless=new", "--no-sandbox", "--no-first-run", "--disable-gpu",
                "--enable-logging=stderr", "--v=0"]
    runs = iter(range(1 << 30))

    # Each fwe round's time from its start to its figure, by row.
    walls = collections.defaultdict(list)

    def chromium(page, key, name, env=None, watch=None, profile=False, jit=False):
        n = next(runs)
        cmd = fwe + ["--root", root, os.path.join(root, "usr/bin/chromium")] + switches + [
            f"--user-data-dir=/tmp/fwe-bench-{n}", f"file:///tmp/fwe-pages/{page}"]
        start = time.monotonic()
        figure = logged(cmd, key, name, env=env or linux_env(), root=root, side="fwe",
                        watch=watch, profile=profile, jit=jit)
        if not jit:
            # (The round whose translations are counted runs on until its
            # processes end.)
            walls[name].append(time.monotonic() - start)
        return figure

    def chrome_mac(page, key, name):
        with tempfile.TemporaryDirectory() as profile:
            cmd = [chrome] + switches + [f"--user-data-dir={profile}",
                                         "file://" + os.path.join(PAGES, page)]
            return logged(cmd, key, name, side="macOS")[0]

    for row, page, key in (("Chromium page load (ms)", "load.html", "load"),
                           ("Chromium video frame (ms)", "frames.html", "frame")):
        # A first run, which also prepares the browser's code: the backends.
        _, results[BACKEND][row] = chromium(page, key, row, linux_env(FWE_TIMING="1"),
                                            jit=True)
        kept_translations(row)
        ours[row], theirs[row] = rounds_in_turn(
            row, lambda page=page, key=key, row=row: chromium(page, key, row)[0],
            lambda page=page, key=key, row=row: chrome_mac(page, key, row),
            BROWSER_ROUNDS, BROWSER_MOST, "{:.1f}")
        print(f"{row}: fwe {ours[row]:.1f}, macOS {theirs[row]:.1f}", flush=True)
    # The page load's rounds again, unmeasured, each watched and profiled:
    # where a slow one's processes are once it has run half as long again as
    # the measured rounds' median, start to figure, and where each round's
    # time went.
    row = "Chromium page load (ms)"
    watch = statistics.median(walls[row]) * 1.5
    for _ in range(STALL_ROUNDS):
        chromium("load.html", "load", f"{row} watched", watch=watch, profile=True)
    # And one counted as the first was, with what the rounds before it kept
    # of their translations there to take.
    kept_translations(f"{row} counted again")
    chromium("load.html", "load", f"{row} counted again", linux_env(FWE_TIMING="1"), jit=True)
    # Electron: an app showing a page, quitting once it is loaded
    # (FWE_QUIT_LOADED), on the display of [`x_server`].
    deb = debian_system("apps", a.cache, a.roots)
    upstream = open(os.path.join(REPO, "guests/apps/fetch/upstream.txt")).read().splitlines()
    url, sha = next(l.split() for l in upstream if "/electron-" in l and not l.startswith("#"))
    linux_zip = fetch(url, sha, a.cache)
    electron = os.path.join(deb, "opt/electron")
    if not os.path.isdir(electron):
        # The root has no /opt; unzip makes only the last directory.
        os.makedirs(os.path.dirname(electron), exist_ok=True)
        made_whole(electron, lambda part: subprocess.run(
            ["unzip", "-q", linux_zip, "-d", part], check=True))
    app = os.path.join(deb, "opt/fwe-hello")
    shutil.rmtree(app, ignore_errors=True)
    shutil.copytree(ELECTRON_APP, app)
    mac_electron = unzipped_mac(ELECTRON_MAC, "electron-mac", a)
    guest = linux_env(DISPLAY=os.environ["DISPLAY"], FWE_QUIT_LOADED="1")
    host = dict(os.environ, FWE_QUIT_LOADED="1")

    def started(cmd, name, env):
        began = time.monotonic()
        r = run_limited(cmd, name, env=env)
        took = (time.monotonic() - began) * 1000
        if r.returncode != 0 or "fwe-hello: page loaded" not in r.stdout:
            sys.exit(f"{name}: {r.returncode}: {r.stdout[-2000:]}{r.stderr[-3000:]}")
        return took

    row = "Electron start-up (ms)"
    ours_cmd = fwe + ["--root", deb, os.path.join(electron, "electron"), "--no-sandbox",
                      "/opt/fwe-hello"]
    results[BACKEND][row] = backends(
        ["env", "-i"] + [f"{k}={v}" for k, v in guest.items()] + ours_cmd)
    ours[row], theirs[row] = rounds_in_turn(
        row, lambda: started(ours_cmd, row, guest),
        lambda: started([os.path.join(mac_electron, "Electron.app/Contents/MacOS/Electron"),
                         "--no-sandbox", ELECTRON_APP], row, host),
        BROWSER_ROUNDS, BROWSER_MOST, "{:.0f}")
    print(f"{row}: fwe {ours[row]:.0f}, macOS {theirs[row]:.0f}", flush=True)


# What [`sound`] plays: a tone of so many seconds, at a latency of so many
# milliseconds (at 20 the null sink runs streams dry natively as well).
SOUND_SECS = 10
SOUND_MS = 40


def pulse_server(brew):
    """Homebrew's PulseAudio server with one null sink (rendering 50 ms
    ahead: `norewinds`, as the sound tests' server), its socket and cookie
    in a directory of its own: the process, and the environment its
    clients reach it with (fwe passes it on to its guests)."""
    d = tempfile.mkdtemp(prefix="fwe-pa-")
    sock = os.path.join(d, "native")
    err = open(os.path.join(d, "server.err"), "w")
    p = subprocess.Popen(
        [os.path.join(brew, "opt/pulseaudio/bin/pulseaudio"), "-n", "--daemonize=no",
         "--exit-idle-time=-1", "--use-pid-file=no",
         "-L", "module-null-sink sink_name=nul norewinds=1",
         "-L", f"module-native-protocol-unix socket={sock}"],
        env={"HOME": d}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err)
    began = time.monotonic()
    while not os.path.exists(sock):
        if p.poll() is not None or time.monotonic() - began > 30:
            p.kill()
            sys.exit("no PulseAudio server: " + open(os.path.join(d, "server.err")).read())
        time.sleep(0.1)
    env = {"PULSE_SERVER": "unix:" + sock,
           "PULSE_COOKIE": os.path.join(d, ".config/pulse/cookie")}
    return p, env


def played(cmd, env, name):
    """`pacat -v`'s run as `cmd`: the median latency it reported (ms) and
    the underruns after its stream began (the first report)."""
    r = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                       text=True, errors="replace", timeout=120)
    said = r.stderr.replace("\r", "\n")
    if r.returncode != 0:
        sys.exit(f"{name}: pacat ended with {r.returncode}: {said[-3000:]}")
    latencies, underruns = [], 0
    for line in said.splitlines():
        m = re.search(r"Latency: (\d+) usec", line)
        if m:
            latencies.append(int(m.group(1)) / 1000)
        elif latencies and "underrun" in line:
            underruns += 1
    if not latencies:
        sys.exit(f"{name}: pacat reported no latency: {said[-3000:]}")
    return statistics.median(latencies), underruns


def sound(a, fwe, results):
    """A sound stream on the Mac's PulseAudio server (ROADMAP.md M7 PR 7):
    Debian's `pacat` under fwe against Homebrew's, the same PulseAudio
    release's built for macOS, each playing the same tone to the same
    server at the same latency: the latency each reports (its buffer and
    the sink's), and how often it ran dry. The underruns have no budget:
    the server's sink thread, scheduled late, runs a stream dry under fwe
    and natively alike (on a development Mac, 2 of 27 runs under fwe and 1
    of 27 natively)."""
    root = debian_system("sound", a.cache, a.roots)
    frames = 44100 * SOUND_SECS
    tone = b"".join(struct.pack("<hh", v, v) for v in (
        int(8000 * math.sin(2 * math.pi * 440 * i / 44100)) for i in range(frames)))
    with open(os.path.join(root, "tmp/fwe-tone.raw"), "wb") as f:
        f.write(tone)
    native_tone = os.path.join(a.roots, "fwe-tone.raw")
    with open(native_tone, "wb") as f:
        f.write(tone)
    server, env = pulse_server(a.brew)
    try:
        args = ["-v", f"--latency-msec={SOUND_MS}", "--format=s16le", "--rate=44100",
                "--channels=2"]
        ours = fwe + ["--root", root, os.path.join(root, "usr/bin/pacat")] + args + [
            "/tmp/fwe-tone.raw"]
        theirs = [os.path.join(a.brew, "opt/pulseaudio/bin/pacat")] + args + [native_tone]
        runs = {"fwe": [], "macOS": []}

        def one(side, cmd, environ):
            runs[side].append(played(cmd, environ, side))
            return runs[side][-1][0]

        # Each round under fwe, then natively: the runner's load falls on
        # both alike.
        row = "sound stream latency (ms)"
        results["fwe"][row], results["macOS"][row] = rounds_in_turn(
            row, lambda: one("fwe", ours, linux_env(**env)),
            lambda: one("macOS", theirs, dict(os.environ, **env)), 3, 7, "{:.1f}")
        results[BACKEND]["sound stream latency (ms)"] = backends(
            ["env", "-i"] + [f"{k}={v}" for k, v in linux_env(**env).items()] + ours[:-1]
            + ["/dev/null"])
    finally:
        server.kill()
        server.wait()
    for side, got in runs.items():
        results[side]["sound underruns"] = sum(u for _, u in got)
        print(f"sound {side}: {got}", flush=True)


def cpu_row(name):
    """The row of workload `name`'s CPU time ([`workload`]): `JDK (s)`'s is
    `JDK, CPU time (s)`."""
    return name.removesuffix(" (s)") + ", CPU time (s)"


def children_cpu():
    """The CPU time, user and system, of this process's children that have
    ended and been waited for, and theirs: seconds."""
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return r.ru_utime + r.ru_stime


def workload(results, name, ours, theirs, fresh, at, profiled=False, share=False, rounds=5,
             cpu=False):
    """Time workload `name`: command `ours` under fwe and `theirs` natively,
    in turns, `rounds` rounds or more ([`rounds_in_turn`]). Each round
    starts with the directories `fresh` empty. Both are checked to succeed
    and print the same. With `cpu` (a program whose threads work side by
    side), the CPU time each side's processes took is a row of its own
    beside its wall time ([`cpu_row`]): what fwe costs, apart from how
    much of the runner's cores each side had. Then `ours` once more,
    traced (fwe's options go in at `at`, after fwe itself), its system
    calls counted in the log: where fwe's time goes; and, `profiled` (a
    program in one process), once more sampled, its share of fwe's kept
    with `share` ([`pcs`])."""
    outs = {}
    cpus = {"fwe": [], "macOS": []}

    def one(side, cmd):
        for d in fresh:
            shutil.rmtree(d, ignore_errors=True)
            os.makedirs(d)
        used = children_cpu()
        start = time.perf_counter()
        r = run_limited(cmd, f"{name} {side}")
        took = time.perf_counter() - start
        cpus[side].append(children_cpu() - used)
        if r.returncode != 0:
            # The whole output kept for CI's artifact (a JVM's crash
            # report, its instructions and heap among it); the log has its
            # head, which holds the report's summary, and its end, what led
            # to the failure.
            kept = os.path.abspath(f"bench-{name.split()[0].lower()}-{side}-failed.txt")
            with open(kept, "w") as f:
                f.write(f"exit {r.returncode}\n--- stdout\n{r.stdout}\n--- stderr\n{r.stderr}")
            out = r.stdout if len(r.stdout) <= 12000 else (
                f"{r.stdout[:6000]}\n[...]\n{r.stdout[-6000:]}")
            sys.exit(f"{name} {side} failed ({r.returncode}), all of it in {kept}: "
                     f"{r.stderr[-3000:]}\nits output: {out}")
        outs[side] = r.stdout
        return took

    # Each round, both sides, logged: how far a runner's noise moves each.
    results["fwe"][name], results["macOS"][name] = rounds_in_turn(
        name, lambda: one("fwe", ours), lambda: one("macOS", theirs), rounds, WORKLOAD_MOST,
        "{:.2f}")
    if outs["fwe"] != outs["macOS"]:
        sys.exit(f"{name}: fwe printed {outs['fwe']!r}, macOS {outs['macOS']!r}")
    if cpu:
        results["fwe"][cpu_row(name)], results["macOS"][cpu_row(name)] = in_turn(
            cpu_row(name), cpus["fwe"], cpus["macOS"], "{:.2f}")
    for d in fresh:
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    trace = os.path.abspath(f"bench-{name.split()[0].lower()}.trace")
    run_limited(ours[:at] + ["--strace", f"--strace-file={trace}"] + ours[at:], f"{name} traced")
    calls = collections.Counter()
    with open(trace, errors="replace") as f:
        for line in f:
            # `[fwe PID] TIME tTID call(...`
            m = re.match(r"\[fwe \d+\] \S+ t\d+ ([a-z_0-9]+)\(", line)
            if m:
                calls[m.group(1)] += 1
    top = ", ".join(f"{c} {n}" for c, n in ((n, c) for c, n in calls.most_common(14)))
    print(f"{name}: {sum(calls.values())} system calls under fwe: {top}", file=sys.stderr)
    results.setdefault(BACKEND, {})[name] = backends(ours, fresh)
    if profiled:
        mine = profile(name, ours, theirs, fresh, share)
        if mine:
            results.setdefault(SHARE, {})[name] = mine[1] / max(mine[0], 1)


def paired(results, name, runs, rounds=5):
    """Row `name`: each side's run of `runs` (`"fwe"` and `"macOS"`, each a
    function giving one figure) taken in turn, `rounds` times or more
    ([`rounds_in_turn`]), the median of each side's kept."""
    results["fwe"][name], results["macOS"][name] = rounds_in_turn(
        name, runs["fwe"], runs["macOS"], rounds, WORKLOAD_MOST)


def large_tree_status(results, under, git, ours, theirs):
    """`git status` in a large tree: 10,000 files in 100 directories, each
    side's repository made by its own git (under fwe in `ours`, its guest
    path /tmp/w, natively in `theirs`), then its status taken, ten times a
    round: its look at every file (`lstat`)."""
    for d in (ours, theirs):
        shutil.rmtree(d, ignore_errors=True)
        for i in range(100):
            os.makedirs(os.path.join(d, f"d{i}"))
            for j in range(100):
                with open(os.path.join(d, f"d{i}", f"f{j}.txt"), "w") as f:
                    f.write(f"{i} {j}\n")
    made = "git init -q . && git add . && git -c user.name=b -c user.email=b@b commit -qm tree"
    subprocess.run(under("/bin/sh", "-c", made.replace("git", "/usr/bin/git").replace(
        "/usr/bin/git init", "cd /tmp/w && /usr/bin/git init")), capture_output=True, check=True)
    subprocess.run(["/bin/sh", "-c", made.replace("git", git)], cwd=theirs,
                   capture_output=True, check=True)
    loop = "cd {} && i=0; while [ $i -lt 10 ]; do {} status --porcelain >/dev/null; i=$((i+1)); done"
    runs = {"fwe": under("/bin/sh", "-c", loop.format("/tmp/w", "/usr/bin/git")),
            "macOS": ["/bin/sh", "-c", loop.format(theirs, git)]}

    def each(cmd):
        start = time.perf_counter()
        subprocess.run(cmd, capture_output=True, check=True)
        return (time.perf_counter() - start) / 10 * 1e3

    paired(results, "git status in a large tree (ms)",
           {side: lambda cmd=cmd: each(cmd) for side, cmd in runs.items()})
    for d in (ours, theirs):
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)


def git_commands(ours, theirs, fresh, root):
    """Where the git workload's time goes, by git command, on both sides:
    each git process's run time (`t_abs` at its exit, git's own clock) as
    git's trace2 event log records it, summed by command."""
    guest_log = "/tmp/git-trace2.json"
    logs = {"fwe": os.path.join(root, guest_log.lstrip("/")),
            "macOS": os.path.abspath("bench-git-trace2.json")}
    runs = {"fwe": ours[:2] + [f"GIT_TRACE2_EVENT={guest_log}"] + ours[2:],
            "macOS": ["env", f"GIT_TRACE2_EVENT={logs['macOS']}"] + theirs}
    for side, cmd in runs.items():
        for d in fresh:
            shutil.rmtree(d, ignore_errors=True)
            os.makedirs(d)
        if os.path.exists(logs[side]):
            os.remove(logs[side])
        subprocess.run(cmd, capture_output=True)
        names, took = {}, collections.Counter()
        count = collections.Counter()
        regions = collections.Counter()
        with open(logs[side], errors="replace") as f:
            for line in f:
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if ev.get("event") == "cmd_name":
                    names[ev["sid"]] = ev["name"]
                elif ev.get("event") == "exit":
                    n = names.get(ev["sid"], "?")
                    took[n] += ev["t_abs"]
                    count[n] += 1
                elif ev.get("event") == "region_leave" and "t_rel" in ev:
                    n = names.get(ev["sid"], "?")
                    regions[(n, ev.get("category", ""), ev.get("label", ""))] += ev["t_rel"]
        top = ", ".join(f"{n} {count[n]}x {t * 1e3:.0f} ms" for n, t in took.most_common(10))
        print(f"git (s) {side}, by command: {sum(took.values()) * 1e3:.0f} ms in git: {top}",
              file=sys.stderr)
        # And the regions git marks in the commands that take longest, the
        # same on both sides (a region holds the regions inside it).
        for n in ("commit", "status", "gc"):
            inside = sorted(((t, c, l) for (cn, c, l), t in regions.items() if cn == n), reverse=True)
            print(f"git (s) {side}, {n}'s regions: "
                  + ", ".join(f"{c}/{l} {t * 1e3:.0f} ms" for t, c, l in inside[:10]), file=sys.stderr)


# A process's regions, as `vmmap` lists them but in milliseconds, not the
# half second `vmmap` takes (longer than some of the programs measured
# run): `proc_pidinfo`'s `PROC_PIDREGIONPATHINFO`, a `struct
# proc_regionwithpathinfo` (the protection at 0, the user tag at 32, the
# address and size at 80, the file's path at 248).
REGION_INFO = 8
REGION_SIZE = 96 + 152 + 1024
# The user tags of the host's shared library cache, one region in the
# listing (`VM_MEMORY_SHARED_PMAP`), and of fwe's stubs (`STUB_TAG` in
# crates/native/src/prepare.rs, "Memory Tag 241" in `vmmap`).
SHARED_CACHE_TAG = 32
# The host's page size, as a fork child faults its pages in.
FORK_PAGE = 16384
STUB_TAG = 241


def host_regions(pid):
    """Process `pid`'s regions in address order, (start, end, path or "",
    user tag, protection): empty once it has ended."""
    lib = ctypes.CDLL("/usr/lib/libproc.dylib")
    buf = ctypes.create_string_buffer(REGION_SIZE)
    out = []
    at = 0
    while lib.proc_pidinfo(pid, REGION_INFO, ctypes.c_uint64(at), buf, REGION_SIZE) > 0:
        raw = buf.raw
        prot = struct.unpack_from("<I", raw, 0)[0]
        tag = struct.unpack_from("<I", raw, 32)[0]
        start, size = struct.unpack_from("<QQ", raw, 80)
        path = raw[248:].split(b"\0", 1)[0].decode(errors="replace")
        out.append((start, start + size, path, tag, prot))
        at = start + size
    return out


def proc_name(pid):
    """The name of process `pid`'s program: "" once it has ended."""
    buf = ctypes.create_string_buffer(256)
    n = ctypes.CDLL("/usr/lib/libproc.dylib").proc_name(pid, buf, len(buf))
    return buf.raw[:max(n, 0)].decode(errors="replace")


class DlInfo(ctypes.Structure):
    """`Dl_info`, as `dladdr` fills it."""
    _fields_ = [("fname", ctypes.c_char_p), ("fbase", ctypes.c_void_p),
                ("sname", ctypes.c_char_p), ("saddr", ctypes.c_void_p)]


def shared_cache_name(pc):
    """The library of the host's shared cache at `pc`, and the offset into
    it: the cache is at one address in every process, so this one's
    loader names it."""
    info = DlInfo()
    if ctypes.CDLL(None).dladdr(ctypes.c_void_p(pc), ctypes.byref(info)) and info.fname:
        return f"{os.path.basename(info.fname.decode())}+{pc - info.fbase:#x}"
    return f"shared cache+{pc:#x}"


def shared_cache_function(pc):
    """The library of the host's shared cache at `pc` and the function
    there, as this process's loader names them ("lib`function")."""
    info = DlInfo()
    if ctypes.CDLL(None).dladdr(ctypes.c_void_p(pc), ctypes.byref(info)) and info.fname:
        lib = os.path.basename(info.fname.decode())
        return f"{lib}`{info.sname.decode(errors='replace')}" if info.sname else lib
    return "shared cache"


def cache_symbol(pc):
    """The function of the host's shared cache at `pc`, as this process's
    loader names it (the cache is at one address in every process), or
    ""."""
    info = DlInfo()
    if ctypes.CDLL(None).dladdr(ctypes.c_void_p(pc), ctypes.byref(info)) and info.sname:
        return f" ({info.sname.decode(errors='replace')}+{pc - info.saddr:#x})"
    return ""


def breakdown(name, execname, cmd, counts, kstacks, busiest, looks, base, where, total):
    """[`pcs`]'s readings beyond the files: the kernel's most sampled
    stacks (`kstacks`, by thread), in all and in thread `busiest`, and the
    samples in `execname` by function, named by `atos` from the binary
    `cmd` ran."""
    def name_frames(frames):
        # The program's frame it entered from, named where it can be.
        return " < ".join(where(int(f, 16)) + cache_symbol(int(f, 16)) if f.startswith("0x")
                          else f for f in frames)

    merged = collections.Counter()
    for _, n, frames in kstacks:
        merged[tuple(frames)] += n
    for frames, n in merged.most_common(8):
        print(f"{name}: kernel {n * 100 / total:.1f}%: {name_frames(frames)}", file=sys.stderr)
    for _, n, frames in sorted((k for k in kstacks if k[0] == busiest), key=lambda k: -k[1])[:6]:
        print(f"{name}: thread {busiest}: kernel {n} samples: {name_frames(frames)}",
              file=sys.stderr)
    exe = next((c for c in cmd if os.path.basename(c) == execname and os.path.isfile(c)), None)
    path = next((p for regions in looks for _, _, p, _, _ in regions
                 if p and os.path.basename(p) == execname), None)
    mine = [(pc, n) for pc, n in counts if where(pc).startswith(f"{execname}+")]
    if not exe or path is None or not mine:
        return
    lo = base[path]
    mine.sort(key=lambda c: -c[1])
    mine = mine[:2000]
    names = subprocess.run(["atos", "-o", exe, "-l", f"{lo:#x}"] + [f"{pc:#x}" for pc, _ in mine],
                           capture_output=True, text=True, errors="replace").stdout.splitlines()
    funcs = collections.Counter()
    for (_, n), sym in zip(mine, names):
        funcs[re.sub(r" \(in .*", "", sym).strip()[:100]] += n
    top = "; ".join(f"{f} {n * 100 / total:.1f}%" for f, n in funcs.most_common(15))
    print(f"{name}: {execname} by function: {top}", file=sys.stderr)
    # The host's libraries' samples, named from the shared cache.
    libs = collections.Counter()
    for pc, n in counts:
        w = where(pc)
        if "+0x" in w and not w.startswith((f"{execname}+", "anonymous")):
            libs[w] += n
    named = []
    for w, n in libs.most_common(8):
        lib, off = w.split("+")
        dylib = next((d for d in ("/usr/lib/system/" + lib, "/usr/lib/" + lib) if lib.endswith(".dylib")), None)
        sym = subprocess.run(["atos", "-o", dylib, "-l", "0x0", off], capture_output=True, text=True,
                             errors="replace").stdout.strip() if dylib else ""
        named.append(f"{w} ({sym or '?'}) {n * 100 / total:.1f}%")
    print(f"{name}: host libraries: {'; '.join(named)}", file=sys.stderr)


def rust_name(sym):
    """A Rust symbol's last two names (`jit::translation`), from its v0
    mangling; anything else as it is."""
    if not re.match(r"_*R", sym):
        return sym
    # (Crate disambiguators and back references hold digits.)
    s = re.sub(r"(?<=[CXMY])s[0-9A-Za-z]*_|B[0-9A-Za-z]*_", "", sym)
    names, i = [], 0
    while i < len(s):
        m = re.match(r"\d+", s[i:])
        if not m:
            i += 1
            continue
        n = int(m.group())
        i += len(m.group())
        names.append(s[i:i + n])
        i += n
    return "::".join(names[-2:]) or sym


def inclusive(name, execname, cmd, ustacks, busiest, samples, looks, base, where):
    """Thread `busiest`'s samples in `execname` (fwe) by function with
    what it calls ([`pcs`]'s user stacks, `samples` the thread's in all),
    named by `atos` from the binary `cmd` ran: where fwe's own work goes,
    whichever of its functions the compiler merged into which."""
    exe = next((c for c in cmd if os.path.basename(c) == execname and os.path.isfile(c)), None)
    path = next((p for regions in looks for _, _, p, _, _ in regions
                 if p and os.path.basename(p) == execname), None)
    if not exe or path is None or not samples:
        return
    # Frames DTrace named (`fwe`sym+0x10`), or left as addresses (the
    # process gone when it printed them).
    mine = [(n, [f.split("`", 1)[1].split("+")[0] if f.startswith(f"{execname}`")
                 else int(f, 16) for f in frames
                 if f.startswith(f"{execname}`")
                 or f.startswith("0x") and where(int(f, 16)).startswith(f"{execname}+")])
            for tid, n, frames in ustacks if tid == busiest]
    unique = sorted({f for _, fs in mine for f in fs if isinstance(f, int)})
    names = subprocess.run(["atos", "-o", exe, "-l", f"{base[path]:#x}"]
                           + [f"{pc:#x}" for pc in unique],
                           capture_output=True, text=True,
                           errors="replace").stdout.splitlines() if unique else []
    func = {pc: re.sub(r" \(in .*", "", sym).strip() for pc, sym in zip(unique, names)}
    funcs = collections.Counter()
    for n, fs in mine:
        for f in {rust_name(func.get(f, "?") if isinstance(f, int) else f) for f in fs}:
            funcs[f] += n
    top = "; ".join(f"{f} {n * 100 / samples:.1f}%" for f, n in funcs.most_common(30))
    print(f"{name}: thread {busiest}: {execname} by function with what it calls: {top}",
          file=sys.stderr)


def trace_file(name, kind):
    """A new file for a trace of the work `name`: DTrace's `-o` adds to a
    file that is there, and a tracer that fails leaves the last one's, so a
    trace of the same work run before would be read as this one's."""
    out = os.path.abspath(f"bench-{re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')}.{kind}")
    if os.path.exists(out):
        os.remove(out)
    return out


def run_output(name, kind):
    """The file a probed run of the work `name` (`kind`: what probes it)
    writes its output to, kept for CI's artifact if the run fails
    ([`run_ended`])."""
    return open(trace_file(name, f"{kind}-failed.txt"), "w+", errors="replace")


def run_ended(name, kind, code, out):
    """A probed run of `name` ([`run_output`]) ended with `code`: a failure
    is said, with the head of its output (a JVM's crash report's summary)
    and its end (what led to it), all of it kept in its file; a success's
    output is let go."""
    if code == 0:
        out.close()
        os.remove(out.name)
        return
    out.seek(0)
    text = out.read()
    out.close()
    shown = text if len(text) <= 8000 else f"{text[:4000]}\n[...]\n{text[-4000:]}"
    print(f"{name}: the {kind} run exited with {code}, all of its output in {out.name}: "
          f"{shown}", file=sys.stderr)


def callers(name, cmd, funcs):
    """The call stacks into the host library functions `funcs` (pairs of
    library and function, DTrace's pid-provider patterns) while `cmd` (one
    fwe process) runs, by the time spent in the calls (microseconds), most
    first, named by DTrace from the process it holds."""
    out = trace_file(name, "callers")
    output = run_output(name, "callers")
    proc = subprocess.Popen(["/bin/sh", "-c", 'read _; exec "$0" "$@"'] + cmd,
                            stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT)
    # Probes are put in fwe once it is running (after `env`'s exec too).
    proc.stdin.write(b"\n")
    proc.stdin.flush()
    for _ in range(200):
        if proc_name(proc.pid) == "fwe":
            break
        time.sleep(0.005)
    probes = " ".join(f'pid$target:{lib}:{f}:entry {{ self->t[probefunc] = timestamp; }} '
                      f'pid$target:{lib}:{f}:return /self->t[probefunc]/ {{ '
                      f'@s[probefunc, ustack(12)] = sum((timestamp - self->t[probefunc]) / 1000); '
                      f'self->t[probefunc] = 0; }}'
                      for lib, f in funcs)
    tracer = subprocess.run(["sudo", "-n", "dtrace", "-q", "-x", "aggsortrev", "-p",
                             str(proc.pid), "-n", probes + ' END { printa("%s %@d%k\\n", @s); }',
                             "-o", out],
                            capture_output=True, text=True, errors="replace", timeout=600)
    run_ended(name, "callers", proc.wait(timeout=600), output)
    if not os.path.exists(out):
        said = (tracer.stdout + tracer.stderr).strip()[-600:]
        print(f"{name}: no callers (DTrace {tracer.returncode}): {said}", file=sys.stderr)
        return
    with open(out, errors="replace") as f:
        text = f.read()
    # Each stack: a line of the function and count, its frames, a blank.
    shown = 0
    for chunk in text.split("\n\n"):
        lines = [l.strip() for l in chunk.strip().splitlines() if l.strip()]
        if len(lines) < 2 or shown >= 12:
            continue
        print(f"{name}: into {lines[0]} us: {' < '.join(lines[1:])[:1500]}", file=sys.stderr)
        shown += 1


def translated(name, jit_map, counts, where):
    """The samples in fwe's translations (`counts`, by program counter),
    named by the maps of the code cache fwe wrote to directory `jit_map`.
    Logged by what each word stands for (the program's instruction with its
    `x16` and `x17` in place or saved, or its `x18` held in `x17`, their
    save or restore, inside an expansion and of what, a lookup, an exit)
    and whether it is among a block's hot or cold words; by the program's
    code each block was made from (`where` names its address); the hottest
    blocks, word by word; and the blocks made, by the program's code, by
    what ended each, and by length."""
    # Each block's parts: its hot words (with how many of the program's
    # words it was made from, and the last), and its cold ones.
    parts = []
    for f in os.listdir(jit_map):
        with open(os.path.join(jit_map, f)) as m:
            for line in m:
                t, size, g, kinds, words, source = line.split()
                n, last = source.split(":") if source != "cold" else (None, None)
                parts.append((int(t, 16), int(size), int(g, 16), kinds, words,
                              None if n is None else int(n),
                              None if last is None else int(last, 16)))
    parts.sort()
    starts = [b[0] for b in parts]
    blocks = [b for b in parts if b[5] is not None]
    names = {"a": "instruction", "s": "instruction, x16/x17 saved", "v": "save of x16/x17",
             "x": "instruction, x18 in x17", "r": "restore of x16/x17",
             "8": "expansion of x18", "t": "expansion of the thread pointer",
             "e": "expansion of a literal load", "i": "expansion of a cache flush",
             "c": "expansion of a system call", "l": "lookup", "L": "lookup", "o": "way out"}
    by_kind, by_code, by_block = collections.Counter(), collections.Counter(), collections.Counter()
    by_word = collections.Counter()
    # The blocks made: whose code, what ended each, how long.
    made_by, ends, lengths = collections.Counter(), collections.Counter(), collections.Counter()
    for b in blocks:
        made_by[where(b[2]).split("+")[0]] += 1
        w, n = b[6], b[5]
        ends["b" if w & 0xfc000000 == 0x14000000 else "bl" if w & 0xfc000000 == 0x94000000
             else "br" if w & 0xfffffc1f == 0xd61f0000 else "blr" if w & 0xfffffc1f == 0xd63f0000
             else "ret" if w & 0xfffffc1f == 0xd65f0000 else "the most instructions" if n >= 64
             else "the page's end or else"] += 1
        lengths["1-4" if n <= 4 else "5-8" if n <= 8 else "9-16" if n <= 16 else "17-63"
                if n < 64 else "64"] += 1

    def of(c):
        return ", ".join(f"{w} {k * 100 // len(blocks)}%" for w, k in c.most_common(8))
    print(f"{name}: blocks made: {len(blocks)}; by the program's code: {of(made_by)}; "
          f"ended by: {of(ends)}; instructions: {of(lengths)}", file=sys.stderr)
    n_in, n_cold = 0, 0
    for pc, n in counts:
        i = bisect.bisect_right(starts, pc) - 1
        if i < 0 or pc >= parts[i][0] + parts[i][1]:
            continue
        t, _, g, kinds = parts[i][:4]
        k = (pc - t) // 4
        by_word[(i, k)] += n
        by_kind[names.get(kinds[k], "?") if k < len(kinds) else "?"] += n
        by_code[where(g).split("+")[0]] += n
        by_block[g] += n
        n_in += n
        if parts[i][5] is None:
            n_cold += n
    if not n_in:
        print(f"{name}: translations: no samples ({len(blocks)} blocks)", file=sys.stderr)
        return

    def pct(c):
        return ", ".join(f"{w} {n * 100 / n_in:.0f}%" for w, n in c.most_common(8))
    hot = ", ".join(f"{where(g)} {n * 100 / n_in:.1f}%" for g, n in by_block.most_common(15))
    print(f"{name}: translations: {n_in} samples in {len(blocks)} blocks "
          f"({n_cold * 100 / n_in:.0f}% in their cold words); by word: "
          f"{pct(by_kind)}; by the program's code: {pct(by_code)}; hottest blocks: {hot}",
          file=sys.stderr)
    # The hottest blocks word by word: what each stands for, the word, and
    # its samples.
    hottest = collections.Counter()
    for (i, _), n in by_word.items():
        hottest[i] += n
    for i, _ in hottest.most_common(3):
        t, _, g, kinds, words = parts[i][:5]
        each = " ".join(f"{kinds[k]}:{words[8 * k:8 * k + 8]}:{by_word[(i, k)]}"
                        for k in range(len(kinds)))
        print(f"{name}: block {where(g)} (at {t:x}): {each}", file=sys.stderr)


def pcs(name, cmd, share=False, execname="fwe", jit_map=None):
    """Where `cmd` (an fwe process, and those it forks) runs, by the exact
    program counter of each of DTrace's samples, named by the file mapped
    there and the offset into it: `sample` walks frames, which guest code
    without frame records leaves it short of. And the time the processes
    spend in each host system call. `execname` is the processes' name:
    fwe's, or a native program's to compare with.

    What is mapped where is the first process's ([`host_regions`]), looked
    at repeatedly from when it runs `execname` to its end; a sample is
    named by the latest look that saw its address mapped. One look would
    miss what is mapped after it, and a look slower than the program
    (`vmmap`'s half second, against a compile's third) would see nothing.

    With `share`, it returns the samples in the program's own code and all
    of them (none when no look saw the process). A sample is fwe's in fwe
    itself, the host's libraries fwe calls (the shared cache, and anything
    under `/usr/lib` or `/System`), fwe's stubs (the regions they carry its
    memory tag in) and anything no look saw mapped; it is the program's
    anywhere else: its images and libraries, mapped or loaded into memory,
    the code it makes, and the kernel (the host's work for its system calls
    and faults, as Linux's would be). `cmd` is then one process: a forked
    one's mappings are not the first's.

    With `jit_map`, the directory fwe writes its code cache's map to as the
    process ends (`FWE_JIT_MAP`, which `cmd` sets), the samples in
    translations are named too ([`translated`])."""
    out = trace_file(name, "pcs")
    output = run_output(name, "profiled")
    # The process is made first, held until DTrace has started (DTrace
    # grabbing a running process by its pid fails while it starts), and
    # then runs `cmd` in its place. Once it exits, DTrace is interrupted
    # and writes what it gathered.
    proc = subprocess.Popen(["/bin/sh", "-c", 'read _; exec "$0" "$@"'] + cmd,
                            stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT)
    script = (f'profile-997 /execname == "{execname}"/ {{ @pc[tid, arg1] = count(); }} '
              f'profile-997 /execname == "{execname}" && arg0/ {{ @ks[tid, stack(6)] = count(); }} '
              # fwe's own stacks (frame records), for its time by function
              # with what it calls.
              + (f'profile-997 /execname == "{execname}" && arg1/ {{ @us[tid, ustack(24)] = count(); }} '
                 if execname == "fwe" else "")
              + f'syscall:::entry /execname == "{execname}"/ {{ self->t = timestamp; }} '
              'syscall:::return /self->t/ { @ns[probefunc] = sum(timestamp - self->t); '
              '@n[probefunc] = count(); self->t = 0; } '
              # Mach traps (mach_vm_*, mach_msg) are not system calls to
              # DTrace's syscall provider.
              f'mach_trap:::entry /execname == "{execname}"/ {{ self->m = timestamp; }} '
              'mach_trap:::return /self->m/ { @ns[strjoin("mach:", probefunc)] = '
              'sum(timestamp - self->m); @n[strjoin("mach:", probefunc)] = count(); '
              'self->m = 0; } '
              'END { printa("pc %d %x %@d\\n", @pc); printa("sys %s %@d %@d\\n", @ns, @n); '
              'printa("ks %d %@d%k\\nendks\\n", @ks); '
              + ('printa("us %d %@d%k\\nendus\\n", @us); ' if execname == "fwe" else "")
              + '}')
    tracer = subprocess.Popen(["sudo", "-n", "dtrace", "-q", "-x", "aggsortrev", "-n", script,
                               "-o", out],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              errors="replace")
    time.sleep(2)
    proc.stdin.close()
    # Its regions from when it runs `execname` to its end, each look kept
    # when it differs from the last.
    looks = []
    while proc.poll() is None:
        if proc_name(proc.pid) == execname:
            regions = host_regions(proc.pid)
            # (A look its end cut short is not kept.)
            if regions and proc.poll() is None and (not looks or looks[-1] != regions):
                looks.append(regions)
        time.sleep(0.01)
    # A run that failed is said: its profile is not the work's.
    run_ended(name, "profiled", proc.wait(timeout=300), output)
    # DTrace itself, sudo's child: sudo passes on no signal from a process
    # of its own process group, as this one is.
    dtrace = subprocess.run(["pgrep", "-P", str(tracer.pid)], capture_output=True,
                            text=True).stdout.split()
    subprocess.run(["sudo", "-n", "kill", "-INT"] + dtrace, capture_output=True)
    try:
        said = tracer.communicate(timeout=60)[0]
    except subprocess.TimeoutExpired:
        subprocess.run(["sudo", "-n", "kill", "-KILL"] + dtrace, capture_output=True)
        said = tracer.communicate()[0]
        sys.exit(f"{name}: DTrace did not end when interrupted: {said.strip()[-2000:]}")
    # Samples by thread, and by program counter.
    # The kernel's stacks by thread: (thread, samples, frames).
    # And fwe's user stacks the same way.
    threads, calls, kstacks = collections.defaultdict(collections.Counter), [], []
    ustacks = []
    if os.path.exists(out):
        with open(out, errors="replace") as f:
            stack, into = None, None
            for line in f:
                p = line.split()
                if stack is not None:
                    if p in (["endks"], ["endus"]):
                        into.append(stack)
                        stack = None
                    elif p:
                        stack[2].append(p[0])
                elif len(p) == 4 and p[0] == "pc":
                    threads[int(p[1])][int(p[2], 16)] += int(p[3])
                elif len(p) == 4 and p[0] == "sys":
                    calls.append((p[1], int(p[2]), int(p[3])))
                elif len(p) == 3 and p[0] in ("ks", "us"):
                    stack = (int(p[1]), int(p[2]), [])
                    into = kstacks if p[0] == "ks" else ustacks
    counts = list(sum(threads.values(), collections.Counter()).items())
    if calls:
        calls.sort(key=lambda c: -c[1])
        top = ", ".join(f"{c} {n}x {ns / 1e6:.1f} ms ({ns / n:.0f} ns)" for c, ns, n in calls[:12])
        print(f"{name}: host system calls: {sum(c[1] for c in calls) / 1e6:.1f} ms: {top}",
              file=sys.stderr)
    if not counts:
        print(f"{name}: no program counters: {said.strip()[-500:]}", file=sys.stderr)
        return None
    print(f"{name}: its regions looked at as they changed: {len(looks)} times"
          + (f", {len(looks[-1])} regions at the last" if looks else ""),
          file=sys.stderr)
    # A file's offset from the lowest address it is mapped at.
    base = {}
    for regions in looks:
        for lo, _, path, _, _ in regions:
            if path:
                base[path] = min(base.get(path, lo), lo)
    starts = [[r[0] for r in regions] for regions in looks]

    def region(pc):
        """The region at `pc` in the latest look that saw one there."""
        for regions, lows in zip(reversed(looks), reversed(starts)):
            i = bisect.bisect_right(lows, pc) - 1
            if i >= 0 and pc < regions[i][1]:
                return regions[i]
        return None

    def where(pc):
        if pc == 0:
            return "kernel"  # (No user program counter: in a system call.)
        r = region(pc)
        if r is None:
            return "unmapped"
        lo, _, path, tag, _ = r
        if path:
            return f"{os.path.basename(path)}+{pc - base[path]:#x}"
        if tag == SHARED_CACHE_TAG:
            return shared_cache_name(pc)
        return f"anonymous {lo:#x}+{pc - lo:#x}"

    total = sum(n for _, n in counts)
    by = collections.Counter()
    for pc, n in counts:
        by[where(pc).split("+")[0]] += n
    files = ", ".join(f"{w} {n * 100 // total}%" for w, n in by.most_common(8))
    top = ", ".join(f"{where(pc)} {n * 100 / total:.1f}%"
                    for pc, n in sorted(counts, key=lambda c: -c[1])[:15])
    print(f"{name}: {total} samples by program counter; by file: {files}; hottest: {top}",
          file=sys.stderr)
    # The threads that ran most: the longest of them bounds the run.
    busiest = max(threads, key=lambda t: threads[t].total())
    for tid, pcs_of in sorted(threads.items(), key=lambda t: -t[1].total())[:4]:
        of = collections.Counter()
        for pc, n in pcs_of.items():
            of[where(pc).split("+")[0]] += n
        n = pcs_of.total()
        print(f"{name}: thread {tid}: {n} samples; by file: "
              + ", ".join(f"{w} {k * 100 // n}%" for w, k in of.most_common(6)), file=sys.stderr)
    if jit_map:
        try:
            translated(name, jit_map, counts, where)
        except Exception as e:  # noqa: BLE001 (any failure of the reading itself)
            print(f"{name}: no reading of translations: {e!r}", file=sys.stderr)
    # What the kernel was doing, and fwe's samples by function: for
    # reading only, so a failure here is said and the run goes on.
    try:
        breakdown(name, execname, cmd, counts, kstacks, busiest, looks, base, where, total)
    except Exception as e:  # noqa: BLE001 (any failure of the reading itself)
        print(f"{name}: no breakdown: {e!r}", file=sys.stderr)
    # The busiest threads', and any of the four busiest that runs mostly
    # outside the program's code (a program's other threads can spend
    # theirs in fwe where its main one does not).
    def outside(pcs_of):
        mine = sum(n for pc, n in pcs_of.items()
                   if where(pc).split("+")[0] in (execname, "libsystem_malloc.dylib"))
        return mine * 2 > pcs_of.total()
    ranked = sorted(threads.items(), key=lambda t: -t[1].total())
    for tid, pcs_of in ranked[:3] + [t for t in ranked[3:4] if outside(t[1])]:
        try:
            inclusive(name, execname, cmd, ustacks, tid, pcs_of.total(), looks, base, where)
        except Exception as e:  # noqa: BLE001 (any failure of the reading itself)
            print(f"{name}: no stacks by function: {e!r}", file=sys.stderr)
    # The unnamed regions most samples are in: their tag and protection.
    hot = {w for w, _ in by.most_common(8)}
    for regions in looks:
        for lo, hi, path, tag, prot in regions:
            w = f"anonymous {lo:#x}"
            if not path and w in hot:
                hot.discard(w)
                rwx = "".join(c if prot & b else "-" for c, b in (("r", 1), ("w", 2), ("x", 4)))
                print(f"{name}: {w}: {lo:x}-{hi:x} tag {tag} {rwx}", file=sys.stderr)
    if not share:
        return None
    if not looks:
        print(f"{name}: no look saw the process's regions: no share", file=sys.stderr)
        return None

    def fwes(r):
        _, _, path, tag, _ = r
        return (tag in (STUB_TAG, SHARED_CACHE_TAG)
                or path.startswith(("/usr/lib/", "/System/"))
                or os.path.basename(path) == "fwe")

    def owns(pc):
        r = region(pc)
        return pc == 0 or (r is not None and not fwes(r))

    mine = sum(n for pc, n in counts if owns(pc))
    kernel = sum(n for pc, n in counts if pc == 0)
    print(f"{name}: the program's own code {mine * 100 / total:.1f}% (the kernel "
          f"{kernel * 100 / total:.1f}%), fwe's {(total - mine) * 100 / total:.1f}%",
          file=sys.stderr)
    return mine, total


def faulted(name, cmd, execname="fwe"):
    """The page faults of `cmd` (an fwe process, or natively the program
    named `execname`) and of the processes it forks, apart, each named by
    the function of the program's (or the file) whose instruction took it,
    with DTrace's `vminfo:::as_fault`: a fork child starts with no page
    mapped, so every page of the program's it touches, code or data, is a
    fault, and every page either process writes after the fork is a copy.
    Under fwe, the children's faults in fwe's own code are split by their
    instruction: a load or store's is a page of data it reads or writes,
    any other's the page of code it runs, told with the fork section's
    (`__TEXT,__fwe_fork`) or not. Each process's host calls are counted
    by their stack too. For reading only: a failure is said and the run
    goes on."""
    out = trace_file(name, "faults")
    output = run_output(name, "faulted")
    proc = subprocess.Popen(["/bin/sh", "-c", 'read _; exec "$0" "$@"'] + cmd,
                            stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT)
    first = proc.pid
    # By the faulting instruction's stack: a fault in a library (`malloc`'s,
    # mostly) is named by the function of fwe's that called it.
    script = (f'vminfo:::as_fault /execname == "{execname}"/ {{ @f[pid == {first} ? 0 : 1, '
              'ustack(12)] = count(); } '
              f'proc:::exit /execname == "{execname}" && pid != {first}/ {{ @kids = count(); }} '
              # Each side's VM events by kind: a copy on write, a zero fill,
              # a page found in memory.
              f'vminfo::: /execname == "{execname}"/ {{ @v[pid == {first} ? 0 : 1, probename] '
              '= count(); } '
              # A fault's instruction and its base register's value, for the
              # page a load or store touched (an instruction fetch's fault
              # cannot read its instruction: an error, said apart, which
              # leaves the register number at 32, none). `uregs` takes only a
              # constant, so each register has a clause; 31 is `sp`.
              f'vminfo:::as_fault /execname == "{execname}"/ {{ this->n = 32; }} '
              f'vminfo:::as_fault /execname == "{execname}"/ {{ '
              'this->i = *(uint32_t *)copyin(uregs[R_PC], 4); this->n = (this->i >> 5) & 31; } '
              + "".join(f'vminfo:::as_fault /execname == "{execname}" && this->n == {n}/ {{ '
                        f'@a[pid == {first} ? 0 : 1, uregs[R_PC], this->i, uregs[{n}]] = count(); }} '
                        for n in range(32))
              # A fault whose instruction could not be read is the fetch of
              # it: counted by its address.
              + f'vminfo:::as_fault /execname == "{execname}" && this->n == 32/ {{ '
              f'@x[pid == {first} ? 0 : 1, uregs[R_PC]] = count(); }} '
              # Each host call and Mach trap, by its stack: where a fork's
              # calls come from (a mapping changes the map the next fork
              # copies, and its pages fault).
              + f'syscall:::entry, mach_trap:::entry /execname == "{execname}"/ {{ '
              f'@m[pid == {first} ? 0 : 1, probefunc, ustack(12)] = count(); }} '
              # The sizes mapped and let go, by Mach call.
              + f'mach_trap::_kernelrpc_mach_vm_map_trap:entry, '
              f'mach_trap::_kernelrpc_mach_vm_deallocate_trap:entry /execname == "{execname}"/ {{ '
              f'@z[pid == {first} ? 0 : 1, probefunc, arg2] = count(); }} '
              # The children's mappings by the return addresses their frames
              # hold (`x30`, then each frame record's up the `x29` chain):
              # DTrace names no function of the host's libraries in a
              # process gone by the time it prints, this one's loader does.
              + f'mach_trap::_kernelrpc_mach_vm_map_trap:entry, '
              f'mach_trap::_kernelrpc_mach_vm_deallocate_trap:entry '
              f'/execname == "{execname}" && pid != {first}/ {{ this->r0 = uregs[30]; '
              'this->fp = uregs[29]; '
              + "".join(f'this->r{k} = *(uint64_t *)copyin(this->fp + 8, 8); '
                        'this->fp = *(uint64_t *)copyin(this->fp, 8); ' for k in range(1, 8))
              + '@w[probefunc, this->r0 & 0xffffffffff, this->r1 & 0xffffffffff, '
              'this->r2 & 0xffffffffff, this->r3 & 0xffffffffff, this->r4 & 0xffffffffff, '
              'this->r5 & 0xffffffffff, this->r6 & 0xffffffffff, this->r7 & 0xffffffffff] '
              '= count(); } '
              # Each mapping's hint, where the host put it and its size: the
              # address the call passes in, and the one it hands back.
              + f'mach_trap::_kernelrpc_mach_vm_map_trap:entry /execname == "{execname}"/ {{ '
              'self->va = arg1; self->hint = *(uint64_t *)copyin(arg1, 8); self->sz = arg2; } '
              f'mach_trap::_kernelrpc_mach_vm_map_trap:return /self->va/ {{ '
              f'@h[pid == {first} ? 0 : 1, self->hint, *(uint64_t *)copyin(self->va, 8), '
              'self->sz] = count(); self->va = 0; } '
              + 'END { printa("f %d %@d%k\\nendf\\n", @f); printa("kids %@d\\n", @kids); '
              'printa("a %d %d %d %d %@d\\n", @a); printa("v %d %s %@d\\n", @v); '
              'printa("x %d %d %@d\\n", @x); printa("z %d %s %d %@d\\n", @z); '
              'printa("w %s %d %d %d %d %d %d %d %d %@d\\n", @w); '
              'printa("h %d %d %d %d %@d\\n", @h); '
              'printa("m %d %s %@d%k\\nendf\\n", @m); }')
    tracer = subprocess.Popen(["sudo", "-n", "dtrace", "-q", "-x", "aggsortrev", "-n", script,
                               "-o", out],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              errors="replace")
    time.sleep(2)
    proc.stdin.close()
    looks = []
    while proc.poll() is None:
        if proc_name(proc.pid) == execname:
            regions = host_regions(proc.pid)
            if regions and proc.poll() is None and (not looks or looks[-1] != regions):
                looks.append(regions)
        time.sleep(0.01)
    run_ended(name, "faulted", proc.wait(timeout=300), output)
    dtrace = subprocess.run(["pgrep", "-P", str(tracer.pid)], capture_output=True,
                            text=True).stdout.split()
    subprocess.run(["sudo", "-n", "kill", "-INT"] + dtrace, capture_output=True)
    said = tracer.communicate(timeout=60)[0]
    # [side, faults, frames] and [side, call, times, frames]: each frame an
    # address, or the name DTrace gave it (`libsystem_malloc.dylib`malloc+0x1c`).
    stacks, calls, kids, stack = [], [], 0, None
    # (side, pc, instruction, base) -> faults: a faulting instruction, and
    # its base register's value.
    bases = collections.Counter()
    # (side, VM event) -> times.
    events = collections.Counter()
    # (side, pc) -> instruction fetches that faulted there.
    fetches = collections.Counter()
    # (side, Mach call, size) -> times.
    sizes = collections.Counter()
    # (Mach call, return addresses) -> times: the children's mappings.
    returns = collections.Counter()
    # (side, hint, address, size) -> times: each side's mappings.
    placed = collections.Counter()
    if os.path.exists(out):
        for line in open(out, errors="replace"):
            p = line.split()
            if stack is None and len(p) == 6 and p[0] == "a":
                bases[tuple(int(x) for x in p[1:5])] += int(p[5])
                continue
            if stack is None and len(p) == 4 and p[0] == "v":
                events[(int(p[1]), p[2])] += int(p[3])
                continue
            if stack is None and len(p) == 4 and p[0] == "x":
                fetches[(int(p[1]), int(p[2]))] += int(p[3])
                continue
            if stack is None and len(p) == 6 and p[0] == "h":
                placed[tuple(int(x) for x in p[1:5])] += int(p[5])
                continue
            if stack is None and len(p) == 11 and p[0] == "w":
                returns[(p[1], tuple(int(x) for x in p[2:10]))] += int(p[10])
                continue
            if stack is None and len(p) == 5 and p[0] == "z":
                sizes[(int(p[1]), p[2], int(p[3]))] += int(p[4])
                continue
            if stack is not None:
                if p == ["endf"]:
                    (stacks if len(stack) == 3 else calls).append(stack)
                    stack = None
                elif p:
                    stack[-1].append(int(p[0], 16) if p[0].startswith("0x") else p[0])
            elif len(p) == 3 and p[0] == "f":
                stack = [int(p[1]), int(p[2]), []]
            elif len(p) == 4 and p[0] == "m":
                stack = [int(p[1]), p[2], int(p[3]), []]
            elif len(p) == 2 and p[0] == "kids":
                kids = int(p[1])
    faults = (collections.Counter(), collections.Counter())
    for side, n, frames in stacks:
        if frames:
            faults[side][tuple(frames)] += n
    if not faults[0] and not faults[1]:
        print(f"{name}: no faults traced: {said.strip()[-500:]}", file=sys.stderr)
        return
    # The look with the most regions: the process as it forks, not as it
    # tears down at its end.
    regions = max(looks, key=len) if looks else []
    lows = [r[0] for r in regions]
    exe = next((c for c in cmd if os.path.basename(c)[:16] == execname and os.path.isfile(c)),
               None)
    lo = next((r[0] for r in regions if os.path.basename(r[2])[:16] == execname), None)
    pcs = sorted({pc for side in faults for frames in side for pc in frames
                  if isinstance(pc, int)}
                 | {pc for _, _, _, frames in calls for pc in frames if isinstance(pc, int)}
                 | {pc for _, pc in fetches})
    mine = [pc for pc in pcs
            if (i := bisect.bisect_right(lows, pc) - 1) >= 0 and pc < regions[i][1]
            and os.path.basename(regions[i][2])[:16] == execname]
    names = subprocess.run(["atos", "-o", exe, "-l", f"{lo:#x}"] + [f"{pc:#x}" for pc in mine],
                           capture_output=True, text=True,
                           errors="replace").stdout.splitlines() if exe and lo and mine else []
    func = {pc: rust_name(re.sub(r" \(in .*", "", sym).strip()) for pc, sym in zip(mine, names)}

    def named(pc):
        if isinstance(pc, str):
            # A frame DTrace named: its library, or fwe's function.
            lib, _, fn = pc.partition("`")
            return rust_name(fn.split("+")[0]) if lib[:16] == execname and fn else lib
        if pc in func:
            return func[pc]
        i = bisect.bisect_right(lows, pc) - 1
        if i >= 0 and pc < regions[i][1]:
            r = regions[i]
            if r[3] == SHARED_CACHE_TAG or not r[2]:
                return (shared_cache_name(pc).split("+")[0] if r[3] == SHARED_CACHE_TAG
                        else f"anonymous (tag {r[3]})")
            return os.path.basename(r[2])
        return "unmapped (the program's)"

    def in_fwe(pc):
        if isinstance(pc, str):
            return pc.partition("`")[0][:16] == execname
        i = bisect.bisect_right(lows, pc) - 1
        return i >= 0 and pc < regions[i][1] and os.path.basename(regions[i][2])[:16] == execname

    def by_caller(frames):
        # The faulting function, and the first of fwe's functions on its
        # way there where it is another's (a library's).
        leaf = named(frames[0])
        if in_fwe(frames[0]):
            return leaf
        caller = next((pc for pc in frames[1:] if in_fwe(pc)), None)
        return f"{leaf} < {named(caller)}" if caller is not None else leaf

    def chain(frames):
        # A stack's frames named, a run of one name said once, the first 8.
        names = []
        for pc in frames:
            f = named(pc)
            if not names or names[-1] != f:
                names.append(f)
        return " < ".join(names[:8])

    # fwe's own data by the static or section at an offset from its image.
    static_at = own_statics(exe) if execname == "fwe" and exe and lo is not None else None
    per = max(kids, 1)
    for side, who in ((1, "children"), (0, "the first process")):
        by = collections.Counter()
        for frames, n in faults[side].items():
            by[by_caller(frames)] += n
        total = sum(by.values())
        top = "; ".join(f"{f} {n / per:.1f}" for f, n in by.most_common(40))
        print(f"{name}: page faults of {who} per fork ({kids} forks): {total / per:.1f}: {top}",
              file=sys.stderr)
        # Its commonest whole stacks, each frame named: which of fwe's
        # calls led to a library's fault (a `malloc` writing its own page).
        whole = collections.Counter()
        for frames, n in faults[side].items():
            whole[chain(frames)] += n
        print(f"{name}: commonest fault stacks of {who} per fork: "
              + "; ".join(f"{n / per:.1f}: {s}" for s, n in whole.most_common(16)),
              file=sys.stderr)
        maps = collections.Counter()
        for s, call, n, frames in calls:
            if s == side:
                call = call.removeprefix("_kernelrpc_").removesuffix("_trap")
                maps[f"{call} < {chain(frames)}"] += n
        print(f"{name}: host calls of {who} per fork, by their stack: "
              f"{sum(maps.values()) / per:.1f}: "
              + "; ".join(f"{n / per:.1f}: {s}" for s, n in maps.most_common(24)),
              file=sys.stderr)
        # The commonest mappings' whole stacks, each library's frame by its
        # function (`libsystem_malloc.dylib`malloc+0x1c`); and the sizes.
        whole = collections.Counter()
        for s, call, n, frames in calls:
            if s == side and "vm_" in call:
                whole[" < ".join(f if isinstance(f, str) else named(f) for f in frames)] += n
        print(f"{name}: mappings of {who} per fork, by their whole stack: "
              + "; ".join(f"{n / per:.1f}: {s}" for s, n in whole.most_common(4)),
              file=sys.stderr)
        if side == 1:
            def fn(pc):
                info = DlInfo()
                if ctypes.CDLL(None).dladdr(ctypes.c_void_p(pc), ctypes.byref(info)) \
                        and info.fname and info.sname:
                    return (f"{os.path.basename(info.fname.decode())}`"
                            f"{info.sname.decode(errors='replace')}+{pc - info.saddr:#x}")
                return named(pc)
            print(f"{name}: mappings of children per fork, by their frames' return addresses: "
                  + "; ".join(f"{n / per:.1f}: {c.removeprefix('_kernelrpc_')} < "
                              + " < ".join(fn(pc) for pc in pcs)
                              for (c, pcs), n in returns.most_common(6)),
                  file=sys.stderr)
        print(f"{name}: mappings of {who} over {kids} forks, by hint, where the host put "
              "them and size (MiB), times: " + "; ".join([
                  f"{n}: {h / 2**20:.0f} -> {a / 2**20:.0f}, {z / 2**20:g}"
                  for (sd, h, a, z), n in placed.most_common() if sd == side][:16]),
              file=sys.stderr)
        if side == 0:
            # Where those hints point: the process's regions below 6 GiB.
            print(f"{name}: regions of the first process below 6 GiB (MiB, tag): " + ", ".join(
                f"{a / 2**20:.1f}-{e / 2**20:.1f} {t}" for a, e, _, t, _ in regions
                if a < 6 << 30), file=sys.stderr)
        print(f"{name}: sizes {who} map and let go per fork: "
              + ", ".join(f"{c.removeprefix('_kernelrpc_').removesuffix('_trap')} {z >> 10} KiB "
                          f"{n / per:.1f}" for (sd, c, z), n in sizes.most_common() if sd == side),
              file=sys.stderr)
        print(f"{name}: VM events of {who} per fork: " + ", ".join(
            f"{e} {n / per:.1f}" for (s, e), n in events.most_common() if s == side),
              file=sys.stderr)
        # Its loads and stores, by the page each touched and the function
        # whose instruction it was.
        pages = collections.defaultdict(collections.Counter)
        for (s, pc, insn, base), n in bases.items():
            if s == side and (insn >> 25) & 0b101 == 0b100:
                kind = "load" if is_load(insn) else "store"
                at = effective(insn, base)
                page = at & ~(FORK_PAGE - 1)
                what = touched(page, regions, execname, lo)
                if what == "unmapped":
                    what = f"unmapped {page:#x}"
                by = named(pc)
                if static_at is not None and what.startswith(f"{execname}'s data"):
                    by = f"{by} at {static_at(at - lo)}"
                pages[f"{what}, {kind}s"][by] += n
        print(f"{name}: loads and stores of {who} per fork, by the page they touched: "
              + "; ".join(f"{what} {sum(fs.values()) / per:.1f} ("
                          + ", ".join(f"{f} {n / per:.1f}" for f, n in fs.most_common(6)) + ")"
                          for what, fs in sorted(pages.items(),
                                                 key=lambda kv: -sum(kv[1].values()))[:40]),
              file=sys.stderr)
        # Its faults whose instruction is neither a load nor a store, by
        # instruction: what else takes a fault.
        others = collections.Counter()
        for (s, pc, insn, base), n in bases.items():
            if s == side and (insn >> 25) & 0b101 != 0b100:
                others[(named(pc), insn)] += n
        if others:
            print(f"{name}: faults of {who} per fork at an instruction neither a load nor a store: "
                  + "; ".join(f"{f} {insn:#010x} {n / per:.1f}"
                              for (f, insn), n in others.most_common(12)), file=sys.stderr)
        # By page, with the functions whose first instruction there faulted.
        mine = collections.defaultdict(collections.Counter)
        for (s, pc), n in fetches.items():
            if s == side:
                mine[pc & ~(FORK_PAGE - 1)][named(pc)] += n
        mine = sorted(mine.items(), key=lambda kv: -sum(kv[1].values()))
        print(f"{name}: instruction fetches of {who} that faulted, per fork: "
              f"{sum(sum(fs.values()) for _, fs in mine) / per:.1f}: "
              + "; ".join(f"{page:#x} ({touched(page, regions, execname, lo)}) "
                          f"{sum(fs.values()) / per:.1f} ("
                          + ", ".join(f for f, _ in fs.most_common(3)) + ")"
                          for page, fs in mine[:30]), file=sys.stderr)
    if execname == "fwe" and exe and lo is not None:
        own_code(name, exe, lo, per, func,
                 [(frames, n) for frames, n in faults[1].items() if in_fwe(frames[0])])


def own_statics(exe):
    """A function naming what is at an offset from fwe's image (`exe`'s
    first segment's address): the static there (from `nm`), else its
    section and the offset in it (a `__got` entry, a constant table)."""
    sects = []
    load = subprocess.run(["otool", "-l", exe], capture_output=True, text=True,
                          errors="replace").stdout.split("sectname ")
    for part in load[1:]:
        seg = re.search(r"\bsegname (\S+)", part)
        addr = re.search(r"\baddr (0x[0-9a-f]+)", part)
        size = re.search(r"\bsize (0x[0-9a-f]+)", part)
        if seg and addr and size:
            a = int(addr.group(1), 16) - 0x100000000
            sects.append((a, a + int(size.group(1), 16), f"{seg.group(1)},{part.split()[0]}"))
    syms = []
    listed = subprocess.run(["nm", "-n", exe], capture_output=True, text=True, errors="replace")
    for line in listed.stdout.splitlines():
        p = line.split(None, 2)
        if len(p) == 3 and p[1] in "dDbBsS":
            syms.append((int(p[0], 16) - 0x100000000, rust_name(p[2])))
    starts = [a for a, _ in syms]

    def name(off):
        sect = next((s for s in sects if s[0] <= off < s[1]), None)
        i = bisect.bisect_right(starts, off) - 1
        if i >= 0 and sect is not None and syms[i][0] >= sect[0]:
            return syms[i][1] + (f"+{off - syms[i][0]:#x}" if off != syms[i][0] else "")
        if sect is not None:
            return f"{sect[2]}+{off - sect[0]:#x}"
        return f"+{off:#x}"
    return name


def is_load(insn):
    """Whether arm64 load or store `insn` only reads: its L bit set, or a
    load-acquire `ldapr` (of the atomic operations' encodings, whose bit 22
    is 0 as a store's)."""
    return bool((insn >> 22) & 1) or insn & 0x3ffffc00 == 0x38bfc000


def effective(insn, base):
    """The address an arm64 load or store `insn` touches, its base register
    holding `base`: its immediate offset added where it has one before the
    access (the unsigned, unscaled, pair and pre-indexed forms), else the
    base itself."""
    if insn & 0x3b000000 == 0x39000000:
        size = insn >> 30
        scale = 4 if (insn >> 26) & 1 and (insn >> 23) & 1 and size == 0 else size
        return base + (((insn >> 10) & 0xfff) << scale)
    if insn & 0x3a000000 == 0x28000000 and (insn >> 23) & 3 != 1:
        opc = insn >> 30
        scale = 2 + opc if (insn >> 26) & 1 else 2 + (opc >> 1)
        imm = (insn >> 15) & 0x7f
        return base + (imm - (0x80 if imm & 0x40 else 0)) * (1 << scale)
    if insn & 0x3b200000 == 0x38000000 and (insn >> 10) & 3 != 1:
        imm = (insn >> 12) & 0x1ff
        return base + imm - (0x200 if imm & 0x100 else 0)
    return base


def touched(page, regions, execname, lo):
    """What the page at `page` is, by the first process's `regions`: the
    program's (`execname`, mapped at `lo`) own data by offset, a thread's
    stack, `malloc`'s by tag, a file's, anonymous by tag, or unmapped."""
    r = in_region(regions, page, lambda r: True)
    if r is None:
        return "unmapped"
    if os.path.basename(r[2])[:16] == execname and lo is not None:
        return f"{execname}'s data +{page - lo:#x}"
    if r[3] == 30:
        return "a stack"
    if 1 <= r[3] <= 11:
        return f"malloc's (tag {r[3]})"
    if r[2]:
        return os.path.basename(r[2])
    return f"anonymous (tag {r[3]})"


def own_code(name, exe, lo, per, func, leaves):
    """Split the fork children's faults taken by fwe's own instructions
    (`leaves`, (frames, faults), the faulting pc first) as `faulted` says,
    and log them: the pages of code run, each with its functions (and the
    function of fwe's that called each, out of the fork section) and
    whether it is the fork section's, and the loads and stores by function.
    An instruction that begins a page of code is counted as run there,
    whatever it is."""
    # fwe's `__TEXT` starts its file and is mapped at `lo`: a pc's offset
    # from it is the file's.
    with open(exe, "rb") as f:
        image = f.read()
    sect = None
    load = subprocess.run(["otool", "-l", exe], capture_output=True, text=True,
                          errors="replace").stdout.split("sectname ")
    for part in load[1:]:
        if part.startswith("__fwe_fork"):
            addr = int(re.search(r"\baddr (0x[0-9a-f]+)", part).group(1), 16)
            size = int(re.search(r"\bsize (0x[0-9a-f]+)", part).group(1), 16)
            sect = (addr - 0x100000000, addr - 0x100000000 + size)
    def forks(page):
        # A page holding any of the fork section.
        return sect is not None and sect[0] - FORK_PAGE < page < sect[1]

    def fn_name(pc):
        return func.get(pc, f"+{pc - lo:#x}")

    code, data = collections.defaultdict(collections.Counter), collections.Counter()
    for frames, n in leaves:
        pc = frames[0]
        if not isinstance(pc, int):
            # (Named by DTrace: no offset to read its instruction at.)
            continue
        off = pc - lo
        if off < 0 or off + 4 > len(image):
            continue
        insn = int.from_bytes(image[off:off + 4], "little")
        # Loads and stores have bit 27 set and bit 25 clear.
        if (insn >> 25) & 0b101 == 0b100 and off % FORK_PAGE:
            data[fn_name(pc)] += n
            continue
        page = off - off % FORK_PAGE
        said = fn_name(pc)
        if not forks(page):
            # Who brought the child here: the first other function of
            # fwe's on the stack (0 <= offset < the file: fwe's).
            up = next((fn_name(f) for f in frames[1:]
                       if isinstance(f, int) and 0 <= f - lo < len(image)
                       and fn_name(f) != said), None)
            said = f"{said} < {up}" if up else said
        code[page][said] += n

    pages = sorted(code.items(), key=lambda kv: -sum(kv[1].values()))
    said = "; ".join(
        f"+{page:#x}{' (fork section)' if forks(page) else ''} "
        f"{sum(fs.values()) / per:.1f}: " + ", ".join(fs) for page, fs in pages)
    inside = sum(sum(fs.values()) for page, fs in pages if forks(page))
    print(f"{name}: children's faults in fwe's code per fork: code run "
          f"{sum(sum(fs.values()) for _, fs in pages) / per:.1f} on {len(pages)} pages "
          f"({inside / per:.1f} on the fork section's, "
          f"{f'+{sect[0]:#x}..+{sect[1]:#x}' if sect else 'none found'}): {said}",
          file=sys.stderr)
    print(f"{name}: children's loads and stores in fwe's code per fork: "
          f"{sum(data.values()) / per:.1f}: "
          + "; ".join(f"{f} {n / per:.1f}" for f, n in data.most_common(40)), file=sys.stderr)


def phases(name, cmd):
    """Run `cmd` (fwe and its program) with `FWE_TIMING`, and log the time
    and the page faults between each of its marks and the one before it in
    the same process, by mark (numbers in a mark's name taken as one), as
    medians over the run: where a step that repeats (a fork, a wait) spends
    its time, and how many pages it writes (each a copy after a fork).
    A re-executed fwe's start counts from its host `execve` (the same
    pid's mark before it, by the host's clock): "re-exec: host execve to
    main" is the host's exec and what runs before fwe's `main`."""
    r = subprocess.run(cmd, env=dict(os.environ, FWE_TIMING="1"), capture_output=True,
                       text=True, errors="replace")
    steps, faults = collections.defaultdict(list), collections.defaultdict(list)
    first = None
    # Each pid's last mark: its name and the host's clock.
    last = {}
    for line in r.stderr.splitlines():
        m = re.match(r"\[fwe (\d+)\] timing: (.*?) \+(\d+)us \(\d+us\) \+(\d+) faults"
                     r" @(\d+)$", line)
        if m:
            pid, m = m.group(1), m.groups()[1:]
            first = first or pid
            # The first process's steps, and those of the processes after it.
            who = "" if pid == first else "(others) "
            if m[0] == "main" and last.get(pid, ("",))[0] == "exec: host execve":
                steps[who + "re-exec: host execve to main"].append(int(m[3]) - last[pid][1])
                faults[who + "re-exec: host execve to main"].append(0)
            last[pid] = (m[0], int(m[3]))
            step = who + re.sub(r"\d+", "N", m[0])[:60]
            steps[step].append(int(m[1]))
            faults[step].append(int(m[2]))
    took = sorted(steps.items(), key=lambda kv: -sum(kv[1]))
    print(f"{name}: steps (median us, median page faults, times): "
          + "; ".join(f"{k} {statistics.median(v):.0f} us {statistics.median(faults[k]):.0f} "
                      f"faults x{len(v)}"
                      for k, v in took if len(v) > 1),
          file=sys.stderr)


def fork_parts(name, cmd, native):
    """A fork's parts (`bench forkparts`), under fwe (`cmd`) and natively
    (`native`), three runs each: the parent's fork call, the child's start
    (from the call to the child running), its end and reaping (from the
    child running to the parent's `waitpid` returning) and the whole,
    each run's medians. Which part fwe's time is in: the parent's call
    (the host's fork of a larger process), the child's start (the host
    libraries' fork handlers, fwe's own, the pages the child touches) or
    its end (fwe's exit, the host's teardown, the parent's wait). For
    reading only: a failure is said and the run goes on."""
    parts = ("the parent's fork call", "the child's start", "its end and reaping", "the whole")
    runs, tails = {}, {}
    for side, c in (("fwe", cmd), ("natively", native)):
        runs[side], tails[side] = [], []
        for _ in range(3):
            r = subprocess.run(c, capture_output=True, text=True, errors="replace", timeout=300)
            lines = r.stdout.splitlines()
            got = lines[0].split() if lines else []
            tail = lines[1].split() if len(lines) > 1 else []
            if r.returncode != 0 or len(got) != len(parts) or len(tail) != 1 + 4 * len(parts):
                print(f"{name}: its parts {side} not measured: {r.returncode} "
                      f"{(r.stdout + r.stderr).strip()[-300:]}", file=sys.stderr)
                return
            runs[side].append([float(x) for x in got])
            tails[side].append([float(x) for x in tail])
    print(f"{name}: its parts, each run's median of 300 forks, under fwe and natively (us): "
          + "; ".join(f"{part} " + ", ".join(f"{r[i]:.0f}" for r in runs["fwe"]) + " and "
                      + ", ".join(f"{r[i]:.0f}" for r in runs["natively"])
                      for i, part in enumerate(parts)), file=sys.stderr)
    # The few slow forks a mean holds (the fork row's figure is one), and
    # the first fork's whole, run by run.
    print(f"{name}: its parts' tails, each run's mean, 90th and 99th percentiles and longest of "
          "300 forks, under fwe and natively (us): "
          + "; ".join(f"{part} " + " and ".join(
              ", ".join("/".join(f"{t[1 + 4 * i + j]:.0f}" for j in range(4)) for t in tails[side])
              for side in ("fwe", "natively"))
              for i, part in enumerate(parts))
          + "; the first fork's whole " + " and ".join(
              ", ".join(f"{t[0]:.0f}" for t in tails[side]) for side in ("fwe", "natively")),
          file=sys.stderr)


def fork_costs(name, native):
    """What each part of what an fwe process holds costs a fork natively
    (`native`, `bench forkparts` with a load taken on first): the native
    process alone, then with fwe's shared memory (its file stores' arenas,
    8 GiB), its room (124 TiB reserved, no access; and the same shared
    with the child or not passed to it), 64 regions more, 64
    descriptors more, small allocations (`malloc`'s smallest blocks: an
    fwe child's fork handlers in the host's libraries call `mprotect`
    twice, a native bench's none), or 2 MiB more written, each
    part's median of three
    runs and its difference from the process alone; and small
    allocations under the allocator fwe runs under (`MallocZeroOnFree=0`:
    libmalloc's magazine malloc, with its nano zone, whose fork handler
    unprotects the zone and protects it again), and under it without the
    nano zone (`MallocNanoZone=0`). Which of them makes
    an fwe child's start and end cost more than a native one's, macOS's
    work in its fork and in its teardown. For reading only: a failure is
    said and the run goes on."""
    parts = ("the parent's fork call", "the child's start", "its end and reaping", "the whole")
    loads = (("alone", []), ("8 GiB shared", ["shm", "8"]), ("124 TiB reserved", ["reserve", "124"]),
             ("124 TiB reserved, shared with the child", ["reserve-shared", "124"]),
             ("124 TiB reserved, not passed to the child", ["reserve-unpassed", "124"]),
             ("64 regions", ["regions", "64"]), ("64 descriptors", ["fds", "64"]),
             ("64 small allocations", ["malloc", "64"]), ("2 MiB written", ["dirty", "2"]))
    fwes = {"MallocZeroOnFree": "0"}
    loads = [(load, words, {}) for load, words in loads] + [
        ("64 small allocations, fwe's allocator", ["malloc", "64"], fwes),
        ("64 small allocations, fwe's allocator without its nano zone", ["malloc", "64"],
         dict(fwes, MallocNanoZone="0"))]
    got = {}
    for load, words, env in loads:
        runs = []
        for _ in range(3):
            r = subprocess.run(native + ["forkparts", "300"] + words, capture_output=True, text=True,
                               errors="replace", timeout=300, env=dict(os.environ, **env))
            lines = r.stdout.splitlines()
            each = lines[0].split() if lines else []
            if r.returncode != 0 or len(each) != len(parts):
                print(f"{name}: a fork with {load} not measured: {r.returncode} "
                      f"{(r.stdout + r.stderr).strip()[-300:]}", file=sys.stderr)
                return
            runs.append([float(x) for x in each])
        got[load] = [statistics.median(r[i] for r in runs) for i in range(len(parts))]
    alone = got["alone"]
    print(f"{name}: what each part of an fwe process costs a fork natively, medians of three runs "
          "of 300 forks (us, and the difference from the process alone): "
          + "; ".join(f"{load}: " + ", ".join(
              f"{part} {v[i]:.0f} ({v[i] - alone[i]:+.0f})" for i, part in enumerate(parts))
              for load, v in got.items()), file=sys.stderr)


def fork_timeline(name, cmd, execname="fwe"):
    """A fork's host events in time (`cmd`, a program that forks children
    that exit at once, under fwe or natively as `execname`), with DTrace:
    the parent's fork call, the child's start (`proc:::start`), each host
    call and Mach trap the child makes, its exit call, its exit taken on
    in the host's kernel (`proc:::exit`, which XNU fires as `exit` begins,
    before the child's threads, ports, address space and descriptors are
    torn down and its parent told), and the parent's calls until its wait
    returns the child. The medians of the parts between them, and the
    fork of the median whole, event by event: whether the time from a
    child's exit to its parent's wait returning is the host's teardown or
    the parent's wake. For reading only: a failure is said and the run
    goes on."""
    out = trace_file(name, "timeline")
    output = run_output(name, "timeline")
    proc = subprocess.Popen(["/bin/sh", "-c", 'read _; exec "$0" "$@"'] + cmd,
                            stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT)
    first = proc.pid
    kid = f'execname == "{execname}" && ppid == {first}'
    script = (f'proc:::start /{kid}/ {{ printf("s %d %d\\n", pid, timestamp); }} '
              f'syscall:::entry, mach_trap:::entry /{kid}/ {{ '
              'printf("c %d %s %d\\n", pid, probefunc, timestamp); } '
              f'proc:::exit /{kid}/ {{ printf("x %d %d\\n", pid, timestamp); }} '
              f'syscall:::entry, mach_trap:::entry /pid == {first}/ {{ '
              'printf("p %d %s %d\\n", tid, probefunc, timestamp); } '
              f'syscall:::return /pid == {first}/ {{ '
              'printf("r %d %s %d %d\\n", tid, probefunc, timestamp, (int)arg1); }')
    tracer = subprocess.Popen(["sudo", "-n", "dtrace", "-q", "-x", "bufsize=64m", "-x",
                               "switchrate=97hz", "-n", script, "-o", out],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              errors="replace")
    time.sleep(2)
    proc.stdin.close()
    run_ended(name, "timeline", proc.wait(timeout=300), output)
    dtrace = subprocess.run(["pgrep", "-P", str(tracer.pid)], capture_output=True,
                            text=True).stdout.split()
    subprocess.run(["sudo", "-n", "kill", "-INT"] + dtrace, capture_output=True)
    said = tracer.communicate(timeout=60)[0]
    # Each child's start, calls and end; the parent's calls and returns.
    kids = collections.defaultdict(lambda: {"start": None, "calls": [], "end": None})
    parent = []
    if os.path.exists(out):
        for line in open(out, errors="replace"):
            p = line.split()
            if len(p) == 3 and p[0] == "s":
                kids[int(p[1])]["start"] = int(p[2])
            elif len(p) == 4 and p[0] == "c":
                kids[int(p[1])]["calls"].append((int(p[3]), p[2]))
            elif len(p) == 3 and p[0] == "x":
                kids[int(p[1])]["end"] = int(p[2])
            elif len(p) == 4 and p[0] == "p":
                parent.append((int(p[3]), int(p[1]), p[2], None))
            elif len(p) == 5 and p[0] == "r":
                parent.append((int(p[3]), int(p[1]), p[2] + " returns", int(p[4])))
    parent.sort()
    forks = []
    for pid, k in kids.items():
        exits = [t for t, c in k["calls"] if c == "exit"]
        reaped = next((t for t, _, c, v in parent
                       if v == pid and c.startswith("wait4")), None)
        start = k["start"] if k["start"] is not None else min((t for t, _ in k["calls"]),
                                                               default=None)
        if start is None or not exits or k["end"] is None or reaped is None:
            continue
        # The parent's fork call: its last before the child started.
        called = max((t for t, _, c, v in parent if c == "fork" and v is None and t <= start),
                     default=None)
        if called is None:
            continue
        forks.append((pid, called, start, exits[0], k["end"], reaped))
    if not forks:
        print(f"{name}: no fork's timeline traced: {said.strip()[-500:]}", file=sys.stderr)
        return
    parts = (("the child's start", 1, 2), ("its run to its exit call", 2, 3),
             ("its exit taken on", 3, 4),
             ("from then to the parent's wait returning (the host's teardown, the parent's wake)",
              4, 5),
             ("the whole", 1, 5))
    print(f"{name}: a fork's host events, medians of {len(forks)} forks (us): "
          + "; ".join(f"{part} {statistics.median((f[b] - f[a]) / 1e3 for f in forks):.0f}"
                      for part, a, b in parts), file=sys.stderr)
    # The fork of the median whole, event by event, from the parent's call.
    forks.sort(key=lambda f: f[5] - f[1])
    pid, called, start, _, end, reaped = forks[len(forks) // 2]
    events = [(called, "parent: fork"), (start, "child starts")]
    events += [(t, f"child: {c}") for t, c in kids[pid]["calls"]]
    events += [(end, "child's exit taken on")]
    events += [(t, f"parent {tid}: {c}") for t, tid, c, _ in parent
               if called < t <= reaped and c != "fork"]
    events.sort()
    print(f"{name}: the fork of the median whole, its host events (us from the fork call): "
          + "; ".join(f"{(t - called) / 1e3:.0f} {e}" for t, e in events), file=sys.stderr)


def footprint(name, cmd, native):
    """The memory of a process that forks over and over (`cmd` under fwe,
    `native` natively), as macOS counts it while it forks: its regions by
    type, each type's count and virtual, resident and dirty sizes, and its
    writable regions' totals (`vmmap -summary`), each region but the
    libraries' sections, and its descriptors by type (`lsof`). A fork's cost grows with the regions it copies, the
    resident memory it marks copy-on-write and the descriptors it copies,
    and a child's end with what it tears down."""
    for side, c in (("fwe", cmd), ("natively", native)):
        p = subprocess.Popen(c, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)
        r = subprocess.run(["vmmap", "-summary", str(p.pid)], capture_output=True, text=True,
                           errors="replace")
        fds = subprocess.run(["lsof", "-n", "-P", "-p", str(p.pid)], capture_output=True,
                             text=True, errors="replace")
        each = subprocess.run(["vmmap", "-interleaved", "-noCoalesce", str(p.pid)],
                              capture_output=True, text=True, errors="replace")
        p.terminate()
        try:
            p.wait(timeout=30)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
        lines = r.stdout.splitlines()
        start = next((i for i, l in enumerate(lines) if l.startswith("REGION TYPE")), None)
        if start is None:
            print(f"{name}: no vmmap summary {side}: {r.stderr.strip()[-300:]}", file=sys.stderr)
            continue
        end = next((i for i in range(start, len(lines)) if lines[i].startswith("TOTAL")),
                   len(lines) - 1)
        writable = [l.strip() for l in lines if l.startswith("Writable regions")]
        print(f"{name}: the forking process's regions {side} (vmmap -summary); "
              + "; ".join(writable), file=sys.stderr)
        for line in lines[start:end + 1]:
            if line.strip() and not set(line.strip()) <= set("=- "):
                print("  " + line.rstrip(), file=sys.stderr)
        # Each region but the libraries' sections (`__TEXT`, `__DATA`...):
        # its type, range, sizes, protections, share mode and file.
        own = [l.strip() for l in each.stdout.splitlines()
               if re.match(r"^\S.*?\s{2,}[0-9a-f]+-[0-9a-f]+\s", l)
               and not l.startswith(("__", "unused but dirty"))]
        print(f"{name}: the forking process's regions {side} but the libraries' sections, "
              f"each (vmmap -interleaved -noCoalesce): {len(own)}: "
              + "; ".join(re.sub(r"\s+", " ", l) for l in own), file=sys.stderr)
        # lsof's columns: COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME;
        # the descriptors are the rows whose FD starts with a number.
        open_fds = [l.split(None, 8) for l in fds.stdout.splitlines()[1:]]
        open_fds = [f for f in open_fds if len(f) >= 5 and f[3][:1].isdigit()]
        kinds = collections.Counter(f[4] for f in open_fds)
        print(f"{name}: the forking process's descriptors {side}: {len(open_fds)} ("
              + ", ".join(f"{k} {n}" for k, n in kinds.most_common()) + "): "
              + "; ".join(f"{f[3]} {f[4]} {f[8] if len(f) > 8 else ''}".rstrip()
                          for f in open_fds), file=sys.stderr)


def fork_copies(name, cmd):
    """Run `cmd` (fwe and a program that forks) with `FWE_FORK_COPIES`, and
    log the pages its fork children copied or made (each a page written
    after the fork, and a fault), from fwe's `exit: fork copies:` marks:
    per child, those of fwe's own data by the statics on each (from `nm`),
    and the others by memory tag. What a fork child writes is what makes
    its fork cost more than a native one."""
    exe = next((c for c in cmd if os.path.basename(c) == "fwe" and os.path.isfile(c)), None)
    r = subprocess.run(cmd, env=dict(os.environ, FWE_TIMING="1", FWE_FORK_COPIES="1"),
                       capture_output=True, text=True, errors="replace")
    ours, tags, n = collections.Counter(), collections.Counter(), 0
    for line in r.stderr.splitlines():
        m = re.match(r"\[fwe (\d+)\] timing: exit: fork copies: fwe([^;]*)(?:; by tag(.*?))? \+\d+us",
                     line)
        if not m:
            continue
        n += 1
        ours.update(int(o, 16) for o in m.group(2).split())
        for t in (m.group(3) or "").split():
            tag, k = t.split(":")
            tags[int(tag)] += int(k)
    if not n or not exe:
        print(f"{name}: no fork copies reported", file=sys.stderr)
        return
    # fwe's symbols, by address, as offsets from its image (its first
    # segment's address: the header's).
    syms = []
    listed = subprocess.run(["nm", "-n", exe], capture_output=True, text=True, errors="replace")
    for line in listed.stdout.splitlines():
        p = line.split(None, 2)
        if len(p) == 3 and p[1] in "dDbBsS":
            syms.append((int(p[0], 16) - 0x100000000, rust_name(p[2])))
    page = 16384
    parts = []
    for off, k in sorted(ours.items(), key=lambda kv: -kv[1]):
        on = [s for a, s in syms if off <= a < off + page]
        parts.append(f"+{off:#x} {k / n:.1f} ({', '.join(on[:6])}{', ...' if len(on) > 6 else ''})")
    print(f"{name}: pages each fork child copied or made ({n} children): "
          f"fwe's data {sum(ours.values()) / n:.1f}: " + "; ".join(parts), file=sys.stderr)
    print(f"{name}: and by memory tag, per child: "
          + ", ".join(f"{t}: {k / n:.1f}" for t, k in tags.most_common()), file=sys.stderr)


def sampled(name, cmd):
    """Run `cmd` (one fwe process) under macOS's `sample`, and log where
    its time went by the top of the stack: the guest's own code (no
    symbols), or fwe's and the host libraries' functions. The sample is
    kept beside the results."""
    out = trace_file(name, "sample")
    output = run_output(name, "sampled")
    proc = subprocess.Popen(cmd, stdout=output, stderr=subprocess.STDOUT)
    # Once it has run its exec (`env -i`; Homebrew's python3 runs the
    # Python.app inside its framework): an exec ends the sampler's hold.
    time.sleep(0.05)
    sampler = subprocess.Popen(["sample", str(proc.pid), "5", "1", "-file", out],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                               errors="replace")
    # What is mapped where (the guest's libraries are files the host
    # maps), to name the guest's code in the sample: taken as it runs.
    time.sleep(0.2)
    with open(out[: -len(".sample")] + ".vmmap", "w") as f:
        subprocess.run(["vmmap", "-wide", str(proc.pid)], stdout=f, stderr=subprocess.DEVNULL)
    said = sampler.communicate()[0]
    run_ended(name, "sampled", proc.wait(), output)
    if not os.path.exists(out):
        print(f"{name}: not sampled: {said.strip()}", file=sys.stderr)
        return
    tops = collections.Counter()
    with open(out, errors="replace") as f:
        lines = iter(f)
        for line in lines:
            if line.startswith("Sort by top of stack"):
                break
        for line in lines:
            m = re.match(r"\s+(.+?)\s+\(in ([^)]*)\)\s+(?:\[[^]]*\]\s+)?(\d+)\s*$", line)
            if not m:
                if line.strip() == "" and tops:
                    break
                continue
            sym, where, n = m.group(1), m.group(2), int(m.group(3))
            if where.startswith("<unknown") or sym.startswith("???"):
                sym, where = "guest code", "guest"
            tops[(sym[:60], where)] += n
    total = sum(tops.values()) or 1
    guest = sum(n for (_, w), n in tops.items() if w == "guest")
    top = ", ".join(f"{s} ({w}) {n * 100 // total}%" for (s, w), n in tops.most_common(12))
    print(f"{name}: {guest * 100 // total}% in guest code; top of stack: {top}", file=sys.stderr)


def rusage(name, side, cmd, fresh):
    """Log what `cmd` costs the host as `/usr/bin/time -l` reports it: user
    and system time, page faults and the largest resident size."""
    for d in fresh:
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    r = subprocess.run(["/usr/bin/time", "-l"] + cmd, capture_output=True, text=True,
                       errors="replace")
    keep = ("real", "maximum resident", "page reclaims", "page faults", "voluntary",
            "involuntary", "instructions retired", "cycles elapsed")
    lines = [l.strip() for l in r.stderr.splitlines() if any(k in l for k in keep)]
    print(f"{name} {side}: " + "; ".join(lines), file=sys.stderr)


def profile(name, cmd, theirs, fresh, share=False):
    """[`sampled`] of `cmd` (one fwe process, after `env -i`), then a run
    with fwe's timing marks: start-up, and the code pages it wrote as they
    first ran; and what it and `theirs` cost the host ([`rusage`]).
    `fresh` is emptied before each run. Returns [`pcs`]'s figures."""
    rusage(name, "fwe", cmd, fresh)
    rusage(name, "macOS", theirs, fresh)
    for d in fresh:
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    sampled(name, cmd)
    for d in fresh:
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    sampled(f"{name} natively", theirs)
    for d in fresh:
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    mine = pcs(name, cmd, share)
    if share and mine:
        # A share is a ratio of samples, and a second's run gives some
        # hundreds: several runs' samples summed know it to a hundredth, not
        # to the few hundredths one run leaves.
        own, all_ = mine
        for _ in range(SHARE_RUNS - 1):
            for d in fresh:
                shutil.rmtree(d, ignore_errors=True)
                os.makedirs(d)
            said = io.StringIO()
            with contextlib.redirect_stderr(said):
                more = pcs(name, cmd, share)
            # Each run's split, to see that the runs agree.
            for line in said.getvalue().splitlines():
                if "samples by program counter" in line or "the program's own code" in line:
                    print(line[:400], file=sys.stderr)
            if more:
                own, all_ = own + more[0], all_ + more[1]
        print(f"{name}: fwe's share over {SHARE_RUNS} runs: {all_ / max(own, 1):.3f} "
              f"({own} of {all_} samples the program's own)", file=sys.stderr)
        mine = (own, all_)
    for d in fresh:
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    # (After `env -i`, which the guest's environment starts with.)
    timed = cmd[:2] + ["FWE_TIMING=1"] + cmd[2:]
    r = subprocess.run(timed, capture_output=True, text=True, errors="replace")
    marks = [l.split("timing: ", 1)[1] for l in r.stderr.splitlines() if "timing: " in l]
    print(f"{name}: fwe's marks: " + "; ".join(marks), file=sys.stderr)
    return mine


# The JDK workload's sources: a multi-threaded application, and the scale
# of its run.
JDK_SRC = os.path.join(WORKLOADS, "jdk")
JDK_SCALE = "4"


def jdk(a, fwe, guest_env, results):
    """OpenJDK 25 at work: `javac` compiling the application in
    tools/bench/workloads/jdk, then `java` running it, under fwe in its
    Alpine root, and natively with Homebrew's build of the same release."""
    root = alpine_root("jdk", a.cache, a.roots)
    tmp = os.path.join(root, "tmp")
    src = os.path.join(tmp, "jdksrc")
    shutil.rmtree(src, ignore_errors=True)
    shutil.copytree(JDK_SRC, src)
    sources = sorted(f for f in os.listdir(JDK_SRC) if f.endswith(".java"))
    bin_ours = "/usr/lib/jvm/java-25-openjdk/bin"
    bin_theirs = os.path.join(a.brew, BREW["jdk"])
    native = tempfile.mkdtemp()
    ours_out, theirs_out = os.path.join(tmp, "jdkout"), os.path.join(native, "jdkout")

    def both(bindir, srcdir, out):
        files = " ".join(os.path.join(srcdir, f) for f in sources)
        # A fatal error's report where the output shows it.
        errors = "-XX:+ErrorFileToStdout"
        return (f"{bindir}/javac -J{errors} -d {out} {files} && "
                f"{bindir}/java {errors} -cp {out} Main {JDK_SCALE}")

    ours = guest_env + fwe + ["--root", root, os.path.join(root, "bin/sh"), "-c",
                              both(bin_ours, "/tmp/jdksrc", "/tmp/jdkout")]
    theirs = ["/bin/sh", "-c", both(bin_theirs, JDK_SRC, theirs_out)]
    workload(results, "JDK (s)", ours, theirs, (ours_out, theirs_out), len(guest_env) + 1,
             cpu=True)
    # Where its time goes: fwe's marks for each process (JIT code made
    # writable and prepared again, and how long that took; its system
    # calls and the host's signals).
    timed = ours[:2] + ["FWE_TIMING=1"] + ours[2:]
    r = subprocess.run(timed, capture_output=True, text=True, errors="replace")
    marks = [l.split("timing: ", 1)[1] for l in r.stderr.splitlines()
             if "timing: " in l
             and ("JIT" in l or "timing: exit +" in l or "system calls" in l)]
    print("JDK: fwe's marks: " + "; ".join(marks), file=sys.stderr)
    # Where `javac`'s time goes, by program counter: one process, so its
    # mappings name each sample (translated code is in fwe's code cache).
    shutil.rmtree(ours_out, ignore_errors=True)
    os.makedirs(ours_out)
    javac = guest_env + fwe + ["--root", root, os.path.join(root, bin_ours.lstrip("/"), "javac"),
                               "-d", "/tmp/jdkout"] + [f"/tmp/jdksrc/{f}" for f in sources]
    jit_map = tempfile.mkdtemp()
    pcs("JDK javac", guest_env + [f"FWE_JIT_MAP={jit_map}"] + javac[len(guest_env):],
        jit_map=jit_map)
    shutil.rmtree(jit_map, ignore_errors=True)

    # And natively, for what the same work costs the host's kernel.
    shutil.rmtree(theirs_out, ignore_errors=True)
    os.makedirs(theirs_out)
    pcs("JDK javac natively", [f"{bin_theirs}/javac", "-d", theirs_out]
        + [os.path.join(JDK_SRC, f) for f in sources], execname="javac")
    # The application's run, both ways, from the classes just compiled.
    jit_map = tempfile.mkdtemp()
    pcs("JDK java", guest_env + [f"FWE_JIT_MAP={jit_map}"] + fwe
        + ["--root", root, os.path.join(root, bin_ours.lstrip("/"), "java"), "-cp", "/tmp/jdkout",
           "Main", JDK_SCALE], jit_map=jit_map)
    shutil.rmtree(jit_map, ignore_errors=True)
    # Where its threads wait on fwe's own locks.
    try:
        java = os.path.join(root, bin_ours.lstrip("/"), "java")
        callers("JDK java", guest_env + fwe + ["--root", root, java, "-cp", "/tmp/jdkout", "Main",
                                               JDK_SCALE],
                [("libsystem_kernel.dylib", "__psynch_mutexwait")])
    except Exception as e:  # noqa: BLE001 (any failure of the reading itself)
        print(f"JDK java: no callers: {e!r}", file=sys.stderr)
    pcs("JDK java natively", [f"{bin_theirs}/java", "-cp", theirs_out, "Main", JDK_SCALE],
        execname="java")
    # What the translator's work is (`FWE_TIMING`'s counts): `javac` twice
    # into one directory of the blocks made (`FWE_JIT_SEEN`), then `java`
    # into it too, for how many blocks an earlier run made; then each with
    # its blocks counting their runs (`FWE_JIT_COUNT`).
    java = guest_env + fwe + ["--root", root, os.path.join(root, bin_ours.lstrip("/"), "java"),
                              "-cp", "/tmp/jdkout", "Main", JDK_SCALE]
    seen = tempfile.mkdtemp()
    for label, cmd, extra in [
            ("javac", javac, [f"FWE_JIT_SEEN={seen}"]),
            ("javac again", javac, [f"FWE_JIT_SEEN={seen}"]),
            ("java after them", java, [f"FWE_JIT_SEEN={seen}"]),
            ("javac with its blocks counting", javac, ["FWE_JIT_COUNT=1"]),
            ("java with its blocks counting", java, ["FWE_JIT_COUNT=1"])]:
        r = subprocess.run(guest_env + ["FWE_TIMING=1"] + extra + cmd[len(guest_env):],
                           capture_output=True, text=True, errors="replace")
        said = [line.split("; blocks made ", 1)[1] for line in r.stderr.splitlines()
                if "timing: exit: " in line and "; blocks made " in line]
        print(f"JDK {label}, the translator's counts (exit {r.returncode}): "
              + " | ".join("blocks made " + s for s in said), file=sys.stderr)
        if label == "javac again":
            # A file's code's blocks a run made again that an earlier
            # made at the same address with the same words (none: they
            # are kept).
            again = [int(m.group(1)) for m in
                     (re.search(r"made before by another process: from files (\d+) at the same", s)
                      for s in said) if m]
            print(f"JDK javac again: blocks of files' code an earlier run made, made again: "
                  f"{sum(again)}", file=sys.stderr)
    shutil.rmtree(seen, ignore_errors=True)
    # How long `javac` takes alone, both ways: the median of three rounds,
    # taken in turn (a runner's load moves in minutes).
    took = ([], [])
    for _ in range(3):
        for side, (out, cmd) in enumerate(
                [(ours_out, javac), (theirs_out, [f"{bin_theirs}/javac", "-d", theirs_out]
                                     + [os.path.join(JDK_SRC, f) for f in sources])]):
            shutil.rmtree(out, ignore_errors=True)
            os.makedirs(out)
            start = time.perf_counter()
            subprocess.run(cmd, capture_output=True)
            took[side].append(time.perf_counter() - start)
    print(f"JDK javac alone: {statistics.median(took[0]):.2f} s under fwe, "
          f"{statistics.median(took[1]):.2f} s natively (medians of "
          f"{', '.join(f'{t:.2f}' for t in took[0])} and {', '.join(f'{t:.2f}' for t in took[1])})",
          file=sys.stderr)
    # What its JIT compilers did, both ways (`-XX:+CITime`, said as the
    # JVM ends): how many methods each tier compiled, in how long.
    at = javac.index("-d")
    for how, out, cmd in [
            ("under fwe", ours_out, javac[:at] + ["-J-XX:+CITime"] + javac[at:]),
            ("natively", theirs_out, [f"{bin_theirs}/javac", "-J-XX:+CITime", "-d", theirs_out]
             + [os.path.join(JDK_SRC, f) for f in sources])]:
        shutil.rmtree(out, ignore_errors=True)
        os.makedirs(out)
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
        said = [" ".join(line.split()) for line in r.stdout.splitlines()
                if re.search(r"Total compil|C[12] {|Tier[1-4] {|nmethod code size", line)]
        print(f"JDK javac's compilers {how}: " + "; ".join(said), file=sys.stderr)
    # How long each part of the application takes, both ways (it says on
    # standard error).
    for how, cmd in [("under fwe", guest_env + fwe + [
            "--root", root, os.path.join(root, bin_ours.lstrip("/"), "java"), "-cp",
            "/tmp/jdkout", "Main", JDK_SCALE]),
            ("natively", [f"{bin_theirs}/java", "-cp", theirs_out, "Main", JDK_SCALE])]:
        start = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
        took = time.perf_counter() - start
        print(f"JDK java parts {how} ({took:.2f} s in all): "
              + ", ".join(r.stderr.split("\n")).strip(", "), file=sys.stderr)
    # How long the JVM takes to start and end with no application.
    took = []
    for cmd in [guest_env + fwe + ["--root", root, os.path.join(root, bin_ours.lstrip("/"), "java"),
                                   "-version"],
                [f"{bin_theirs}/java", "-version"]]:
        start = time.perf_counter()
        subprocess.run(cmd, capture_output=True)
        took.append(time.perf_counter() - start)
    print(f"JDK java -version: {took[0]:.2f} s under fwe, {took[1]:.2f} s natively", file=sys.stderr)
    shutil.rmtree(native, ignore_errors=True)


def postgres(a, fwe, guest_env, results):
    """PostgreSQL at work, a System V user (`workloads/postgres.sh`: its
    segment, its shared memory and semaphores, a process for each client):
    under fwe in its Alpine root, natively with Homebrew's build of the
    same release."""
    root = alpine_root("postgres", a.cache, a.roots)
    shutil.copy(os.path.join(WORKLOADS, "postgres.sh"), os.path.join(root, "tmp"))
    # PostgreSQL runs as no root: its user, as the package's install script
    # (not run when the root is unpacked) makes it, and the workload run as
    # it, as on Linux.
    for name, entry in (("passwd", "postgres:x:70:70:PostgreSQL user:/var/lib/postgresql:/bin/sh"),
                        ("group", "postgres:x:70:")):
        path = os.path.join(root, "etc", name)
        if not any(l.startswith("postgres:") for l in open(path)):
            with open(path, "a") as f:
                f.write(entry + "\n")
    native = tempfile.mkdtemp()
    ours_w, theirs_w = os.path.join(root, "tmp", "w"), os.path.join(native, "w")
    ours = guest_env + fwe + ["--root", root, os.path.join(root, "bin/sh"), "-c",
                              "chown postgres /tmp/w && su -s /bin/sh -c "
                              "'cd /tmp/w && sh /tmp/postgres.sh /usr/libexec/postgresql18' postgres"]
    bin_dir = os.path.join(a.brew, BREW["postgres"])
    theirs = ["/bin/sh", "-c", f"cd {theirs_w} && sh {WORKLOADS}/postgres.sh {bin_dir}"]
    workload(results, "PostgreSQL (s)", ours, theirs, (ours_w, theirs_w), len(guest_env) + 1)
    shutil.rmtree(native, ignore_errors=True)


def workloads(a, fwe, guest_env, lua_src, results):
    """The workloads of Python, SQLite, git and xz: under fwe in their
    Alpine root, natively with Homebrew's builds of them. git and xz work on
    the Lua sources in `lua_src` (copied into the root)."""
    root = alpine_root("workloads", a.cache, a.roots)
    tmp = os.path.join(root, "tmp")
    shutil.copytree(WORKLOADS, os.path.join(tmp, "wl"), dirs_exist_ok=True)
    src = os.path.join(tmp, "luasrc")
    shutil.rmtree(src, ignore_errors=True)
    os.makedirs(src)
    for f in os.listdir(lua_src):
        if f.endswith((".c", ".h")):
            shutil.copy(os.path.join(lua_src, f), src)
    native = tempfile.mkdtemp()
    ours_w, theirs_w = os.path.join(tmp, "w"), os.path.join(native, "w")
    brew = {k: os.path.join(a.brew, v) for k, v in BREW.items()}

    def under(prog, *args):
        return guest_env + fwe + ["--root", root, os.path.join(root, prog.lstrip("/"))] + list(args)

    def script(name, prog_ours, prog_theirs):
        return (
            under("/bin/sh", "-c", f"cd /tmp/w && sh /tmp/wl/{name} /tmp/luasrc {prog_ours}"),
            ["/bin/sh", "-c", f"cd {theirs_w} && sh {WORKLOADS}/{name} {lua_src} {prog_theirs}"],
        )

    fresh = (ours_w, theirs_w)
    at = len(guest_env) + 1  # after fwe itself
    workload(
        results,
        "Python script (s)",
        under("/usr/bin/python3", "/tmp/wl/bench.py"),
        [brew["python"], os.path.join(WORKLOADS, "bench.py")],
        (),
        at,
        profiled=True,
        share=True,
    )
    # Python's start (`-c pass`): its imports' lookups, most of them of
    # names that are not there. Runs of each side in turn, the median kept.
    starts = {"fwe": under("/usr/bin/python3", "-c", "pass"),
              "macOS": [brew["python"], "-c", "pass"]}
    paired(results, "Python start-up (ms)",
           {side: lambda cmd=cmd: startup_ms_once(cmd, n=10) for side, cmd in starts.items()})
    # The same start in a container (`bench container`): under fwe, an
    # overlay of the root (its image) with an empty upper layer as its
    # root, in a user and mount namespace of its own; natively, no
    # container (macOS has none). Each start after the first, timed by
    # the bench program on each side.
    shutil.copy(a.bench, os.path.join(tmp, "bench"))
    ct = os.path.join(tmp, "ct")

    def in_container():
        shutil.rmtree(ct, ignore_errors=True)
        os.makedirs(ct)
        out = subprocess.run(under("/tmp/bench", "container", "/tmp/ct", "10",
                                   "/usr/bin/python3", "-c", "pass"),
                             capture_output=True, text=True, check=True).stdout
        shutil.rmtree(ct, ignore_errors=True)
        return float(out)

    def natively():
        return float(subprocess.run([a.native, "container", "-", "10", brew["python"], "-c", "pass"],
                                    capture_output=True, text=True, check=True).stdout)

    paired(results, "Python started in a container (ms)", {"fwe": in_container, "macOS": natively})
    workload(
        results,
        "SQLite (s)",
        under("/usr/bin/sqlite3", "/tmp/w/db", ".read /tmp/wl/bench.sql"),
        [brew["sqlite"], os.path.join(theirs_w, "db"), f".read {WORKLOADS}/bench.sql"],
        fresh,
        at,
        profiled=True,
    )
    # Seven rounds: three spread its ratio over 1.2x-1.6x on CI's runners.
    workload(results, "git (s)", *script("git.sh", "/usr/bin/git", brew["git"]), fresh, at,
             rounds=7)
    git_commands(*script("git.sh", "/usr/bin/git", brew["git"]), fresh, root)
    # `git status` in the workload's repository, repeatedly: one of the two
    # commands whose share differs most.
    for d in fresh:
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    for cmd in script("git.sh", "/usr/bin/git", brew["git"]):
        subprocess.run(cmd, capture_output=True, check=True)
    loop = "cd {} && i=0; while [ $i -lt 100 ]; do {} status --porcelain >/dev/null; i=$((i+1)); done"
    statuses = {"fwe": under("/bin/sh", "-c", loop.format("/tmp/w", "/usr/bin/git")),
                "macOS": ["/bin/sh", "-c", loop.format(theirs_w, brew["git"])]}
    for side, cmd in statuses.items():
        t = time.perf_counter()
        subprocess.run(cmd, capture_output=True, check=True)
        print(f"git status {side}: {(time.perf_counter() - t) * 10:.2f} ms each", file=sys.stderr)
    pcs("git status", statuses["fwe"])
    # Commits, one after another: the other.
    loop = ("cd /tmp/w && i=0; while [ $i -lt 20 ]; do echo $i >> src/lua.c; "
            "/usr/bin/git commit -q -am $i; i=$((i+1)); done")
    pcs("git commit", under("/bin/sh", "-c", loop))
    # Each git process's steps in fwe, and the loop's time on each side.
    commit = under("/bin/sh", "-c", loop)
    phases("git commit", commit[:2] + ["FWE_TIMING=1"] + commit[2:])
    for side, cmd in (("fwe", commit), ("macOS", ["/bin/sh", "-c", loop.replace(
            "/tmp/w", theirs_w).replace("/usr/bin/git", brew["git"])])):
        t = time.perf_counter()
        subprocess.run(cmd, capture_output=True, check=True)
        print(f"git commit {side}: {(time.perf_counter() - t) * 50:.2f} ms each",
              file=sys.stderr)
    pcs("git commit natively", ["/bin/sh", "-c", loop.replace("/tmp/w", theirs_w).replace(
        "/usr/bin/git", brew["git"])], execname="git")
    # Its history with patches, one process: where git's own code goes.
    pcs("git log -p", under("/usr/bin/git", "-C", "/tmp/w", "log", "-p"))
    # One git process's start, where the workload's seventy go.
    one = under("/usr/bin/git", "--version")
    timed = one[:2] + ["FWE_TIMING=1"] + one[2:]
    r = subprocess.run(timed, capture_output=True, text=True, errors="replace")
    marks = [l.split("timing: ", 1)[1] for l in r.stderr.splitlines() if "timing: " in l]
    print("git --version: fwe's marks: " + "; ".join(marks), file=sys.stderr)
    starts = {"fwe": one, "macOS": [brew["git"], "--version"]}
    for side, cmd in starts.items():
        rusage("git --version", side, cmd, ())
        t = time.perf_counter()
        for _ in range(20):
            subprocess.run(cmd, capture_output=True)
        print(f"git --version {side}: {(time.perf_counter() - t) / 20 * 1e3:.2f} ms each",
              file=sys.stderr)
    # And started from a shell inside, as the workload's are: forked, then
    # the program loaded in place.
    loop = "i=0; while [ $i -lt 50 ]; do {} --version >/dev/null; i=$((i+1)); done"
    inside = {"fwe": under("/bin/sh", "-c", loop.format("/usr/bin/git")),
              "macOS": ["/bin/sh", "-c", loop.format(brew["git"])]}
    for side, cmd in inside.items():
        t = time.perf_counter()
        subprocess.run(cmd, capture_output=True)
        print(f"git --version from a shell, {side}: {(time.perf_counter() - t) / 50 * 1e3:.2f} ms each",
              file=sys.stderr)
    large_tree_status(results, under, brew["git"], ours_w, theirs_w)
    workload(results, "xz (s)", *script("xz.sh", "/usr/bin/xz", brew["xz"]), fresh, at)
    for d in fresh:
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    pcs("xz (s)", script("xz.sh", "/usr/bin/xz", brew["xz"])[0])
    # And xz alone, on the data that left (its code named by its library's
    # offsets, not its shell's): its two runs, each one process, are the
    # workload's share of fwe's.
    # (Decompressing sixty times over: once is over in a few samples.)
    mine = [pcs("xz -6", under("/usr/bin/xz", "-6", "-T1", "-c", "-k", "/tmp/w/data"), True),
            pcs("xz -d", under("/usr/bin/xz", "-d", "-T1", "-c", "-k", *["/tmp/w/data.xz"] * 60),
                True)]
    if all(mine):
        results.setdefault(SHARE, {})["xz (s)"] = (
            sum(m[1] for m in mine) / max(sum(m[0] for m in mine), 1))
    shutil.rmtree(native, ignore_errors=True)


def render(results, history=()):
    """The results as a Markdown table: each row's figures, its ratios, how
    well its ratio to macOS is known ([`SPREAD`]: its rounds, and how far
    either way of the figure its true median lies), and with `history`
    (earlier runs' results, [`read_history`]) the range its ratio took in
    them; then which of those runs held their budgets."""
    cols = [c for c in ("fwe", FWE_VM, "macOS", "Linux", VM) if c in results]
    against = [c for c in ("macOS", VM) if c in results]
    # (And what only macOS is measured at, MICRO_NATIVE.)
    rows = list(results["fwe"].keys())
    rows += [r for r in results.get("macOS", {}) if r not in results["fwe"]]
    shares = results.get(SHARE, {})
    ran = results.get(BACKEND, {})
    spread = results.get(SPREAD, {})
    past = [h for h in history if h.get("results")]
    lines = [
        "| benchmark | fwe's backend | " + " | ".join(cols) + "".join(f" | fwe / {c}" for c in against)
        + " | rounds, within | " + (f"fwe / macOS, last {len(past)} on main | " if past else "")
        + "fwe's share | budget |",
        "|---" * (len(cols) + len(against) + 5 + bool(past)) + "|",
    ]
    for row in rows:
        vals = [results[c].get(row) for c in cols]
        ratios = [f"{fwe_ratio(results, row, c):.1f}x"
                  if results[c].get(row) and row in results["fwe"] else ""
                  for c in against]
        cells = ["" if v is None else f"{v:.1f}" if v >= 10 else f"{v:.2f}" for v in vals]
        share = f"{shares[row]:.2f}x" if row in shares else ""
        budget = (f"{BUDGETS[row]}x" if row in BUDGETS
                  else f"{SHARE_BUDGETS[row]}x of share" if row in SHARE_BUDGETS
                  else f"at most {LIMITS[row]}" if row in LIMITS
                  else f"{RATIOS[row][1]}x of {RATIOS[row][0]}" if row in RATIOS else "")
        known = ""
        if row in spread:
            n, within = spread[row]
            known = f"{n}, ±{within:.0%}" if within is not None else f"{n}"
        cells += ratios + [known]
        if past:
            seen = [r for h in past if (r := past_ratio(h["results"], row)) is not None]
            cells.append(f"{min(seen):.2f}–{max(seen):.2f}" if seen else "")
        lines.append(f"| {row} | {ran.get(row, '')} | " + " | ".join(cells) + f" | {share} | {budget} |")
    if history:
        lines.append("")
        lines.append(f"The last {len(history)} benchmark runs on main, the latest first: "
                     + ", ".join(f"{h['sha'][:8]} {h['conclusion']}" for h in history) + "; "
                     + f"the latest {held_in_a_row(history)} held their budgets.")
    return "\n".join(lines)


def past_ratio(results, row):
    """Row `row`'s fwe / macOS ratio in an earlier run's `results`, if it
    has one."""
    fwe, mac = results.get("fwe", {}).get(row), results.get("macOS", {}).get(row)
    if row in results.get(BY_ROUND, {}):
        return results[BY_ROUND][row]
    if isinstance(fwe, (int, float)) and isinstance(mac, (int, float)) and mac:
        return fwe / mac
    return None


def held_in_a_row(history):
    """How many of the runs in `history`, the latest first, held their
    budgets before the first that did not."""
    n = 0
    for h in history:
        if h["conclusion"] != "success":
            break
        n += 1
    return n


def read_history(path):
    """The earlier runs' results [`tools/bench/history.py`] put in
    directory `path`: its index's entries, the latest first, each with its
    run's results (`results`)."""
    with open(os.path.join(path, "index.json")) as f:
        index = json.load(f)
    for h in index:
        if h["file"]:
            with open(os.path.join(path, h["file"])) as f:
                h["results"] = json.load(f)
    return index


# The row of the JDK workload in gVisor, and the most seconds one run of it
# is given.
RUNSC_ROW = "JDK in gVisor (s)"
RUNSC_LIMIT = 1800


def runsc(a):
    """The JDK workload in a container of Podman's with gVisor's runsc as
    its runtime (see the module's documentation)."""
    jdk = alpine_root("jdk", a.cache, a.roots)
    sources = sorted(f for f in os.listdir(JDK_SRC) if f.endswith(".java"))
    bindir = "/usr/lib/jvm/java-25-openjdk/bin"
    files = " ".join(f"/tmp/jdksrc/{f}" for f in sources)
    work = (f"rm -rf /tmp/jdkout && {bindir}/javac -J-XX:+ErrorFileToStdout -d /tmp/jdkout "
            f"{files} && {bindir}/java -XX:+ErrorFileToStdout -cp /tmp/jdkout Main {JDK_SCALE}")
    # runsc's log, at its own level (`--debug` left off: a few hundred lines
    # a run), in `{logs}`: what the Sentry did, a task it killed among it.
    run_args = ("--runtime-flag debug-log={logs}/ run --rm --network=none --rootfs {rootfs} "
                "sh -c " + shlex.quote(work))
    if a.fwe is None:
        # Natively: the JDK's root itself, as root.
        rootfs = jdk
        logs = tempfile.mkdtemp()
        cmd = ["sudo", "podman", "--runtime", os.path.join(os.path.abspath(a.runsc), "runsc")]
        cmd += shlex.split(run_args.format(rootfs=rootfs, logs=logs))
        side = "Linux"
    else:
        # Under fwe: a root of Podman's with runsc installed, the JDK's root
        # inside it.
        root = os.path.join(a.roots, "runsc-bench")
        removed(root)
        subprocess.run(["cp", "-cpR", alpine_root("podman-further", a.cache, a.roots), root],
                       check=True)
        for f in ("runsc", "gvisor-bin"):
            subprocess.run(["cp", "-cpR", os.path.join(a.runsc, f),
                            os.path.join(root, "usr/local/bin")], check=True)
        etc = os.path.join(root, "etc/containers")
        with open(os.path.join(etc, "storage.conf"), "w") as f:
            f.write('[storage]\ndriver = "overlay"\nrunroot = "/run/containers/storage"\n'
                    'graphroot = "/var/lib/containers/storage"\n')
        with open(os.path.join(etc, "containers.conf"), "w") as f:
            f.write('[engine]\ncgroup_manager = "cgroupfs"\nevents_logger = "file"\n'
                    '[engine.runtimes]\nrunsc = ["/usr/local/bin/runsc"]\n')
        os.makedirs(os.path.join(root, "root"), exist_ok=True)
        rootfs = os.path.join(root, "var/jdk")
        subprocess.run(["cp", "-cpR", jdk, rootfs], check=True)
        logs = os.path.join(root, "tmp/runsc-logs")
        script = "podman --runtime runsc " + run_args.format(rootfs="/var/jdk",
                                                             logs="/tmp/runsc-logs")
        cmd = ["env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root",
               os.path.abspath(a.fwe), "--root", root, os.path.join(root, "bin/busybox"),
               "sh", "-c", script]
        side = "fwe"
    src = os.path.join(rootfs, "tmp/jdksrc")
    shutil.rmtree(src, ignore_errors=True)
    shutil.copytree(JDK_SRC, src)
    kept = os.path.abspath(f"bench-runsc-{side.lower()}-failed")

    def keep(how, out, err):
        """A failed run's whole output and runsc's logs, kept for CI's
        artifact."""
        removed(kept)
        os.makedirs(kept)
        # (None where the run ended before runsc started.)
        if os.path.isdir(logs):
            if a.fwe is None:
                # Written by runsc as root.
                subprocess.run(["sudo", "chmod", "-R", "a+rX", logs], check=True)
            shutil.copytree(logs, os.path.join(kept, "runsc-logs"))
        with open(os.path.join(kept, "output.txt"), "w") as f:
            f.write(f"{how}\n--- stdout\n{out}\n--- stderr\n{err}")

    # Three rounds, the median kept, as the other workloads.
    times = []
    for _ in range(3):
        start = time.perf_counter()
        if a.fwe is None:
            try:
                r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                                   text=True, errors="replace", timeout=RUNSC_LIMIT)
            except subprocess.TimeoutExpired as e:
                keep(f"still running after {RUNSC_LIMIT} s", e.stdout or "", e.stderr or "")
                sys.exit(f"{RUNSC_ROW} {side}: still running after {RUNSC_LIMIT} s, all of it "
                         f"in {kept}")
        else:
            # Its processes sampled and ended at a hang ([`run_limited`]).
            r = run_limited(cmd, f"{RUNSC_ROW} {side}", limit=RUNSC_LIMIT,
                            keep=lambda out, err: keep(f"still running after {RUNSC_LIMIT} s",
                                                       out, err))
        times.append(time.perf_counter() - start)
        if r.returncode != 0 or not r.stdout.endswith("done\n"):
            keep(f"exit {r.returncode}", r.stdout, r.stderr)
            sys.exit(f"{RUNSC_ROW} {side} failed ({r.returncode}), all of it in {kept}: "
                     f"{r.stderr[-3000:]}\nits output: {r.stdout[-6000:]}")
    print(f"{RUNSC_ROW}: rounds " + ", ".join(f"{t:.2f}" for t in times), file=sys.stderr)
    results = {side: {RUNSC_ROW: statistics.median(times)}}
    if a.linux:
        with open(a.linux) as f:
            results.update(json.load(f))
    write(a.out, results)
    if "fwe" in results and "Linux" in results:
        fwe, linux = results["fwe"][RUNSC_ROW], results["Linux"][RUNSC_ROW]
        table = (f"| benchmark | fwe | Linux | fwe / Linux |\n|---|---|---|---|\n"
                 f"| {RUNSC_ROW} | {fwe:.1f} | {linux:.1f} | {fwe / linux:.1f}x |")
        print(table)
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a") as f:
                f.write(table + "\n")


def write(path, r):
    with open(path, "w") as f:
        json.dump(r, f, indent=2)
    print(json.dumps(r, indent=2))


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="mode", required=True)
    lx = sub.add_parser("linux")
    lx.add_argument("--bench", required=True)
    lx.add_argument("--cache", required=True, help="where downloads are kept")
    lx.add_argument("--roots", required=True,
                    help="where what is unpacked from them is kept, apart from them")
    lx.add_argument("--out", required=True)
    lx.add_argument("--xvfb", required=True, help="an Xvfb, for the X benchmarks")
    mc = sub.add_parser("macos")
    mc.add_argument("--fwe", required=True)
    mc.add_argument("--bench", required=True)
    mc.add_argument("--bench-4k", required=True,
                    help="BENCH linked for 4 KiB pages: run under fwe with them")
    mc.add_argument("--native", required=True)
    mc.add_argument("--cache", required=True, help="where downloads are kept")
    mc.add_argument("--roots", required=True,
                    help="where what is unpacked from them is kept, apart from them")
    mc.add_argument("--linux")
    mc.add_argument("--linux-vm", help="results of `linux` in a Linux VM on this Mac (vm.sh)")
    mc.add_argument("--fwe-vm", help="results of `macos` with fwe's VM backend (vm.sh)")
    mc.add_argument("--no-build", action="store_true")
    mc.add_argument("--history", help="earlier runs' results (tools/bench/history.py's)")
    mc.add_argument("--brew", required=True, help="Homebrew's prefix: the native programs")
    mc.add_argument("--out", required=True)
    mc.add_argument("--xvfb", required=True, help="an Xvfb, for the X benchmarks")
    mc.add_argument("--vkbench", required=True,
                    help="tools/bench/vkbench.c built for Alpine (musl): run under fwe")
    mc.add_argument("--vkbench-native", required=True,
                    help="tools/bench/vkbench.c built for macOS: run natively")
    mc.add_argument("--no-gpu", action="store_true",
                    help="no GPU benchmarks: fwe's VM backend has no GPU device")
    rs = sub.add_parser("runsc")
    rs.add_argument("--runsc", required=True, help="tools/gvisor/build.py's output")
    rs.add_argument("--cache", required=True, help="where downloads are kept")
    rs.add_argument("--roots", required=True,
                    help="where what is unpacked from them is kept, apart from them")
    rs.add_argument("--fwe", help="run under this fwe (on macOS); natively without")
    rs.add_argument("--linux", help="results of `runsc` on Linux")
    rs.add_argument("--out", required=True)
    a = p.parse_args()
    {"linux": linux, "macos": macos, "runsc": runsc}[a.mode](a)


if __name__ == "__main__":
    main()

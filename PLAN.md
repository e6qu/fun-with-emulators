# Plan

What is done and the pull requests left are in [ROADMAP.md](ROADMAP.md);
how the work is delivered, in [AGENTS.md](AGENTS.md).

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in BCP 14
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)
when, and only when, they appear in all capitals, as shown here.

## Goal

A practical tool that runs unmodified Linux arm64 programs on macOS
(Apple Silicon) without a Linux kernel, faster than a Linux VM on the
same Mac: command-line programs and toolchains, language runtimes and
their JIT compilers, container engines and their images, graphical
programs, Windows programs through Linux's Wine, and gVisor's sandbox.

## Approach

fwe implements Linux's user-space ABI on macOS, as Wine implements
Windows' and WSL1 implemented Linux's. A program's code runs directly on
the CPU inside an `fwe` process, one per Linux process; its system calls
go to fwe's kernel layer (processes, threads, memory, files, signals,
networking, namespaces and cgroups, its own `/proc`, `/sys` and `/dev`).
Two backends share that layer:

- **Native**, in-process: every position-independent program, and
  executables whose link kept their relocations, moved above the 4 GiB
  macOS reserves.
- **Hypervisor**: a minimal Hypervisor.framework VM, CPU and memory only,
  for the other executables linked below 4 GiB.

A VM running a Linux kernel is a non-goal. How each part works is in
[docs/architecture.md](docs/architecture.md).

## Scope

In scope: Linux's user-space ABI on arm64 (system calls, ELF loading,
signals, `/proc`, `/sys`, `/dev`, ioctls, namespaces, cgroups);
distributions' userlands (Debian, Alpine); container engines and
standard images; gVisor's `runsc`; Wine for ARM64 Windows programs,
console and graphical; graphical Linux programs in the Mac's windows,
with OpenGL and Vulkan on its GPU and sound on its devices.

Out of scope: kernel modules and private kernel interfaces, hardware
drivers, and x86 binaries (Linux or Windows).

## 1.0

Reached when, as [ROADMAP.md](ROADMAP.md)'s pull requests define them:

- the target programs (git, compilers, Node, Go, Rust, apt, a database, a
  web server, a JDK) run unmodified, those in the VM on real hardware;
- Docker, Podman (rootless too) and containerd build and run images;
- every LTP system-call test passes but those for what is not planned and
  those that fail on Linux too, each listed with its reason;
- `strace` and `gdb` work on a guest program;
- what fwe adds holds the benchmark budgets;
- graphical Linux programs and Windows programs through Wine draw on the
  Mac's screen, on its GPU, and play sound through the Mac's;
- a JDK workload runs inside gVisor on fwe;
- every test passes run after run, with no intermittent failure;
- a signed release installs and runs all of this, documented.

## Principles

- **Practical first:** what counts is programs working, fast and
  reliably, for a user who installs fwe and nothing else. The other
  principles guide the design; when one costs more than it gains, the
  practical choice wins, stated with its numbers.
- **Compatibility, generically:** unmodified binaries; fwe MUST NOT
  special-case anything for one program.
- **The program's code runs as it is:** fwe changes only what macOS
  forces (system calls, thread-pointer accesses and `x18` uses, each one
  instruction branched to a stub); code made at run time runs from
  translations in fwe's code cache ([docs/jit.md](docs/jit.md)).
- **The VM is the last resort:** only for a program that cannot run
  in-process, never to make one faster.
- **Work placed explicitly:** each mechanism does its work in fwe (in
  memory) or hands it to macOS (a host call or object), its tests and
  benchmarks deciding which, its documentation saying which. What Linux
  keeps in kernel memory MUST stay in memory, not in files on disk.
- **Skip work before speeding it up:** work kept between runs and shared
  between processes, done only when needed; then what is left made
  cheaper.
- **Counted, not assumed:** a cause MUST be found by counting and
  reproducing; instrumentation and benchmarks MUST be built before the
  change they judge. Work they do not justify is listed as not planned,
  with its numbers.
- **No blockers:** an implementation problem is something to solve; a
  large redesign is done when it is the way forward.

## Measuring progress

- **Workloads:** unmodified distribution binaries run as end-to-end
  tests, their output checked.
- **Conformance:** LTP's system-call tests run in CI against a baseline
  (`tools/ltp`); a test that stops passing fails CI.
- **Performance:** CI benchmarks against native macOS on the same runner:
  real programs at work (a JDK, Node.js, LuaJIT, Python, SQLite, git, a C
  build, PostgreSQL, browsers) and micro benchmarks of one cost each (a
  system call, a fork, a translated call). A budget is a ratio to the same
  work done natively; a row over its budget fails CI. A row's ratio is
  the median of its rounds' ratios, each round under fwe beside a native
  one, taken until that median is known within 5% (at 95%).
- **Instrumentation:** fwe counts its own work (`FWE_TIMING`, the
  translator's counts in [docs/jit.md](docs/jit.md#what-it-costs)), and
  the benchmarks profile each workload in CI.

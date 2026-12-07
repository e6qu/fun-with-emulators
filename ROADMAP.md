# Roadmap

The status of each milestone, what is done, the path to
[PLAN.md](PLAN.md)'s 1.0 as pull requests in order
([AGENTS.md](AGENTS.md#development-process)), and what is not planned.
A pull request is done when its **Done when** criteria pass as
end-to-end tests and benchmarks in CI; a milestone, when its pull
requests are merged. Elsewhere:

- what runs unmodified: [README.md](README.md#status);
- what each Linux mechanism becomes under fwe:
  [docs/linux-on-macos.md](docs/linux-on-macos.md#what-fwe-enforces);
- the current limitations:
  [docs/architecture.md](docs/architecture.md#known-limitations).

## Status

| Milestone | State |
|---|---|
| M0 Foundation | Done |
| M1 Core userland | Done |
| M2 Everyday software | Done but for the VM backend's run on real hardware |
| M3 Containers | Done |
| M4 Compatibility | Done |
| M5 Release | Done but for the first release (the owner's) |
| M6 Native speed and coverage | Under way: PRs 1 and 2 done |
| M7 Graphical programs and sandboxes | Under way: PRs 1, 2, 3, 5 and 7 done |
| M8 Virtual networking | Done |

## Done

- **M0 — Foundation:** CI, ELF loading, system calls trapped, an
  end-to-end harness.
- **M1 — Core userland:** processes, threads, memory, files in a Linux
  root filesystem, signals, pipes, glibc and musl dynamic linking.
- **M2 — Everyday software** (but the real-hardware run): networking,
  terminals and job control, `epoll` and the descriptor-based event calls,
  `/proc` and `/sys`, virtual credentials, the hypervisor backend.
- **M3 — Containers:** namespaces, cgroups v2, overlay mounts, seccomp,
  capabilities.
- **M4 — Compatibility:** the rest of Linux's call table that macOS can
  carry, ptrace for `strace` and `gdb`, Docker, rootless Podman, Wine's
  console programs in the VM. Every LTP system-call test that applies
  passes; the rest are listed with their reasons in
  `tools/ltp/exceptions.txt`.
- **M5 — Release** (but the release itself): benchmarks in CI, the
  system-call gate, the user guide with recipes CI runs, the Homebrew
  formula, `fwe --pull`, a signing and notarizing release workflow.
- **M6 PR 1 — Native speed:** benchmark budgets in CI; prepared images
  kept on disk by file identity; static executables linked below 4 GiB
  moved above it when their link kept relocations; code made at run time
  run by translation ([docs/jit.md](docs/jit.md)), its translations kept
  between runs; a JDK at work within budget; translated code within 1.3×
  of the same code natively.
- **M6 PR 2 — Kernel state in memory:** the process store, shared
  records, a file store for tmpfs, `/dev/shm`, memfds and the cgroup tree
  in memory every fwe process maps, or in macOS's own objects, none of it
  on disk; System V semaphores and messages within 3× macOS, segments
  3.5×.
- **M7 PR 1 — A display:** X11 clients on an X server on the Mac
  (XQuartz, Xvfb), `MIT-SHM` where the server takes segments by
  descriptor; Weston and Xwayland in the guest; demo programs
  (`xterm`, `xeyes`, `xclock`, GTK 3 and 4, Qt, Tk, `glxgears` by
  Mesa's software renderer, Wine's Notepad in the VM) driven and checked
  by screenshot; an X frame and request round trip benchmarked.
- **M7 PR 2 — The GPU:** fwe's own Linux Vulkan driver, each command
  passed to the Mac's Vulkan driver (MoltenVK, or KosmicKrisp) in fwe's
  process through one device ioctl; X11 swapchains on the driver's own;
  null descriptors where the Mac's driver lacks them; OpenGL through
  Zink; `vkcube` and `glxgears` drawn on it in CI; a Vulkan submission
  and `vkcube`'s frames within 1.5× of the same driver natively.
- **M7 PR 3 — Browsers and application frameworks:** Chromium and
  Firefox, sandboxes on, showing a page and playing a video; Electron,
  Visual Studio Code and Zed (by lavapipe) on Debian 13, the editors
  saving what is typed into them; Tauri and Wails apps of fwe's own built
  under fwe, drawing through WebKitGTK; Chromium's page load and video
  frames benchmarked against Chrome for Testing on macOS, Electron's
  start-up against its macOS build.
- **M7 PR 5 — gVisor:** Podman runs containers in gVisor's `runsc` on its
  systrap platform, as root with gVisor's cgroups and rootless: natively
  in runsc's port to Linux's 16 KiB pages (`tools/gvisor`), and upstream
  `runsc` in the VM, whose pages are 4 KiB (`fwe --gvisor`); processes
  made with `CLONE_VM` or `CLONE_FILES` and without `CLONE_THREAD` share
  their address space or descriptor table, natively and in the VM; the
  JDK workload runs in gVisor, benchmarked against `runsc` on Linux.
- **M7 PR 7 — Sound:** PulseAudio's, ALSA's (through ALSA's PulseAudio
  plugin) and PipeWire's (through its PulseAudio tunnel) programs play
  on fwe's own PulseAudio server (`fwe-sound`, installed beside fwe),
  which plays on the Mac's default output through CoreAudio and records
  from its default input, and which a guest reaches where a Linux
  session has its server; without it, on a PulseAudio server on the Mac,
  its first packet sent with the Mac user's cookie and no shared memory.
  Chromium and Firefox play the test video's sound, Extreme Tux Racer
  and Xonotic their music, OpenTTD for Windows its sounds in the VM,
  checked in CI by what fwe's server's monitor records; a stream's
  latency and underruns on the Mac's server benchmarked against the same
  PulseAudio release's client on macOS.
- **M8 — Virtual networking:** veth pairs and bridges as fwe's records,
  with the links, addresses and routes netlink shows, and nf_tables rules
  (`nft`, `iptables-nft`) run on each connection's first packet; a
  socket stays a host socket, so no packet passes through fwe, and a
  link between namespaces runs within 1.5× of a namespace's loopback.
  Docker's bridge networks and Compose's, a Podman pod on its own
  network, and runsc's network as root work as on Linux: containers
  reach each other by name, published ports listen on the Mac, and
  connections out leave as the Mac's.

## Left to 1.0

### M2 and M5 — the owner's actions

- [ ] **The VM backend on real hardware:** the `hv_` tests pass in the
  self-hosted `hypervisor` CI job on a machine whose crash costs nothing
  ([docs/hypervisor.md](docs/hypervisor.md)); it needs a registered runner
  and the `FWE_HV_SELF_HOSTED` variable.
- [ ] **The first release:** the Developer ID secrets and a tagged
  release.

### M6 — Native speed and native coverage

Budgets, held in CI against native macOS on the same runner:

| Benchmark | Budget |
|---|---|
| a system call (`getpid`, `fstat`, `stat`, `open`+`close`, `pread`; one thread and several) | 1.5× |
| `mmap`+`munmap` (each a host mapping replaced: the guest's over a place reserved in its room, and the place back over it) | 2.5× |
| thread create and join; `fork` + exit + wait; start-up with the host's allocator chosen beforehand | 3× |
| start-up (on macOS 26 fwe starts again, under the host allocator that leaves the guest's room alone) | 4× |
| `fork` + `exec` + wait (each `execve` in a fork child starts a fresh fwe) | 4× |
| git (its commands run by `fork` and `exec`) | 2× |
| SQLite, LuaJIT, an X frame and round trip | 1.5× |
| a JDK at work, Node.js (their code made at run time translated block by block as it first runs) | 2× |
| a C build (Lua), a Lua script, a Python script, xz | fwe's share of CPU samples 1.2× |
| translated code (calls and returns, a switch, calls through a register, a loop) against the same code natively | 1.3× |
| a function made at run time and run (no native counterpart) | 2 µs |

#### PR 3 — Generated code run as it is, where it is sound

- [ ] **Clean pages run natively:** a page of generated code with no
  system call, thread-pointer access or `x18` use runs as it is,
  translated again once written; 4096 functions in turn within 1.3×.
- [ ] **A library called from generated code run natively,** its return
  into generated code taken as a fetch.
- [ ] **A JDK at work and Node.js within 1.5×,** their budgets back from
  2×: javac's main thread spends about a quarter of its time in fwe,
  making the 50,000 blocks of translations its run takes, and each
  workload's first round, which makes them, is its slowest.

**Done when:** each is adopted with the JDK's, Node.js's and LuaJIT's
benchmarks holding, or listed as not planned with the counts.

#### PR 4 — File lookups without the host

- [ ] **Counted:** path lookups by kind and host calls per guest call.
- [ ] **Image layers cached** in memory every fwe process shares (an
  overlay's lower layers, which Linux too requires unchanged).
- [ ] **Directories cached,** checked before use against a kqueue watch.
- [ ] **`O_PATH` descriptors** open the host file only when a call needs
  it; per-descriptor bookkeeping made when asked for.
- [ ] **Benchmarks:** an absent name, a `stat` in an image layer,
  `open`+`close`; Python's start-up, `git status` in a large tree, a
  command started in a container.

**Done when:** a `stat` in an image layer and an absent name's lookup
hold 0.5× macOS (unless the directory cache is not planned), and
`open`+`close` 1.1×.

#### PR 5 — `fork` and signals

- [ ] **Fewer mappings to fork:** fwe's code cache, tables and descriptor
  room made on first use, in as few host regions as they can be.
- [ ] **`rt_sigreturn` through the gate,** without a host signal.
- [ ] **A fork child's `execve` started faster:** the fresh fwe it starts
  takes what it needs from its parent without looking it up again, and
  the forked address space it leaves is small to tear down.

**Done when:** `fork` + exit + wait holds 2× macOS, `fork` + `exec` + wait
3×, git 1.5× (its budget back from 2×), and a handled `SIGSEGV` 2×.

#### PR 6 — 4 KiB pages natively

In M7 PR 6's pull request.

- [x] `mmap`, `mprotect` and `munmap` at 4 KiB granularity on 16 KiB
  pages, 4096 in `AT_PAGESZ` for programs linked for 4 KiB pages (their
  segments aligned to less than 16 KiB): a host page whose
  4 KiB parts hold different contents becomes fwe's, their contents
  copied in; one whose parts' protections differ gets the strictest of
  them, and fwe completes an access a part allows. A layout fwe cannot
  keep fails with its reason.

**Done when:** a program that needs 4 KiB pages runs natively in CI within
the system-call budget, and what still needs the VM is listed with the
reason.

#### PR 7 — Wine natively

- [ ] **Memory below 4 GiB:** Wine 11 maps Windows' shared user data at
  0x7ffe0000 and its first thread's block (TEB, PEB, kernel stack) below
  2 GiB. macOS keeps the lowest 4 GiB of every arm64 program unmapped
  (its `__PAGEZERO`): an ad hoc signed program linked with a smaller one
  is killed at launch, and Xcode 26.4's `-x86_64_layout_emulation` gives
  it none either (tried on macOS 26.7 in CI). Until fwe has a way to that
  memory, Wine runs in the VM (`--vm`).
- [ ] Code Wine maps executable prepared as a program's own (its `x18`
  uses rewritten, as Windows keeps the TEB there), Wine keeping Windows'
  4 KiB pages itself on 16 KiB ones (as on Linux on Apple Silicon);
  Windows programs built for ARM64 run without `--vm`, benchmarked
  against the same sources built for macOS.

**Done when:** Wine's test program runs natively in CI and its benchmarks
hold 1.5×.

#### PR 8 — Large images natively

- [ ] **Counted:** per process, the code run by translation because no
  stub space reaches it, the code that translation follows into from
  there, and the time taken bringing in translations kept by earlier
  runs.
- [ ] **No band beyond reach:** every site of an image whose code is
  wider than a branch reaches across (Chromium's 224 MiB) gets a stub, or
  the code beyond reach and what it calls costs as native code does.
- [ ] **Kept translations brought in at the cost of a native page's first
  run,** not one lookup per block.
- [ ] **A video frame's cost found:** where fwe's 1.4-1.8 ms per decoded
  and drawn frame goes against macOS's 0.56-1.27 ms (translated code,
  the media thread's hand-offs to the main thread), counted, and cut.

**Done when:** Chromium's page load and video frame each hold 1.5× Chrome
for Testing on macOS, their budgets back from 4× and 3×.

#### PR 9 — Steady benchmarks

- [ ] **Each row's spread measured:** rounds under fwe and natively
  interleaved, more of them for rows whose rounds spread (the JDK's,
  2.4-fold between rounds of one run), a figure's spread across runs
  recorded beside it.
- [x] **Each row judged on its median round:** under fwe and natively
  alike, so one round a shared runner sped up or slowed down moves a row
  little.
- [ ] **Judged on what fwe costs:** a multithreaded workload's CPU time
  beside its wall time.
- [ ] **Budgets for every row with a native counterpart:** PostgreSQL,
  a handled `SIGSEGV` (M6 PR 5's), files' lives in `/tmp`.

**Done when:** ten consecutive benchmark runs on main pass, each row's
spread across them in the summary.

### M7 — Graphical programs and sandboxes

CI runs each program on fwe's display, drives it through the display's
test interface and checks what it draws by screenshot.

#### PR 4 — Graphical Wine

Natively, so after M6 PRs 6 and 7 (the VM has no GPU).

- [ ] **Direct3D's way to the GPU chosen by a probe:** what DXVK and
  VKD3D-Proton need of Vulkan against what MoltenVK has (geometry
  shaders and transform feedback among them); fwe's driver gives what
  they lack, or Direct3D goes through Wine's OpenGL on Zink once PR 6
  gives OpenGL 3.
- [ ] Wine's Notepad, Minesweeper and `regedit`, and a Direct3D demo,
  natively through Wine's X11 driver, the demo on the GPU.

**Done when:** they draw in CI, the demo on the GPU, and the probe's
findings are in the docs.

#### PR 6 — Applications on the GPU, on fwe's own display

One pull request with M6 PRs 6 and 7. A user installs fwe and nothing
else: its display, its sound server and MoltenVK, the Vulkan driver every
Apple Silicon Mac runs, come with it.

- [ ] **fwe's display:** Linux programs' windows are the Mac's: a Wayland
  compositor of fwe's, X programs through Xwayland with fwe as their
  window manager, Vulkan swapchains on Wayland surfaces.
- [ ] **OpenGL 3 and OpenGL ES 3 on MoltenVK:** fwe's Vulkan driver
  gives what Zink and ANGLE need and MoltenVK lacks: transform feedback,
  triangles whose flat values come from their last vertex, and shaders
  MoltenVK translates wrongly rewritten.
- [ ] **The GPU in a fork child:** a fork child not exec'd since (Metal
  works only in an exec'd process) that opens the GPU moves into a fresh
  fwe, its memory, threads and state carried over; plain forks cost what
  they cost now. Chromium forks its GPU process from its zygote.
- [ ] **Browsers on the GPU:** Firefox's WebGL 1 and 2 by Zink, and
  Chromium's GPU process by ANGLE on Vulkan.
- [ ] **GPU memory between processes:** images shared as dma-bufs, as
  Mesa's GBM, Xwayland's glamor and Wayland programs share them, imported
  by fwe's display; X programs' OpenGL gets Zink by the display's DRI3.
- [ ] **Zed, Extreme Tux Racer and Xonotic on the GPU.**
- [ ] **The examples as written:** every command of the README and the
  user guide runs in CI as a user runs it, on a Homebrew install with
  nothing else, or says why it cannot (`tools/doc-blocks.py`); userlands
  by path (`fwe -r ~/debian`), Ctrl+C ending a program, `--pull` updating
  a userland, Wine's programs in the VM (natively with M6 PR 7).

**Done when:** both browsers' WebGL names the Mac's GPU and draws the
test page in CI, antialiased, Chromium composites on the GPU, Zed edits
a file and the README's games draw on the GPU, all on fwe's display, and
every example runs as written.

### Across milestones — every test, every run

#### PR 1 — No intermittent failures

- [ ] **Each failure seen, reproduced and fixed at its cause,** with its
  rate: the Vulkan loader test, Chromium's video, Wine's Notepad in the
  VM, and those found running the suites again and again.
- [ ] **The VM's calls traced** as a native run's are, so its failures
  leave evidence.

**Done when:** ten consecutive full CI runs pass with no job run again.

## Not planned for 1.0

Calls for these are refused (`ENOSYS`, `EINVAL` or `EPERM`) unless noted,
so programs that probe for them fall back.

- **io_uring.**
- **Networking at the packet level** (packet sockets, TUN, macvlan,
  SCTP, RDS, kernel TLS): no packet passes through fwe, and firewall
  rules see a connection's first packet only; other families fail with
  `EAFNOSUPPORT`. Raw IP sockets need `CAP_NET_RAW` and fwe running as
  root.
- **Chosen pids in the initial pid namespace:** its pids are the host's;
  `set_tid` works in fwe's own pid namespaces.
- **`fanotify`:** its permission events would hold every process's file
  calls on another's answer.
- **Pipes over 64 KiB:** a host pipe holds no more.
- **Setting the clock, time namespaces:** fwe's root lacks
  `CAP_SYS_TIME`; `CLONE_NEWTIME` fails with `EINVAL`.
- **Disk filesystems and block devices:** files are the host's; fwe mounts
  tmpfs, proc, sysfs, cgroup2, devpts, mqueue and overlay.
- **Swap, huge pages, memory error injection** (but `MADV_HWPOISON`): the
  host manages memory.
- **cgroup resource limits but `pids.max`:** accepted, not enforced.
- **Per-process I/O counts** (`/proc/<pid>/io`): the host counts only
  storage bytes.
- **perf events, userfaultfd.**
- **Setting the initial UTS namespace's names:** they are the Mac's.
- **CPU affinity:** accepted, pins nothing.
- **x86 binaries,** Linux or Windows.
- **The GPU in the VM:** the VM runs only programs linked below 4 GiB.
- **kselftests and gVisor's suite as gates:** LTP is the gate.
- **Translator techniques measured and not adopted:** lookups without a
  load (4096 functions 19.5–20.3 ns against the table's 19.7), inline
  caches (a call through a register 1.01 ns against 1.02), traces (0.6% of
  javac's block runs).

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
| M6 Native speed and coverage | Under way: PRs 1, 2, 4, 5 and 6 done |
| M7 Graphical programs and sandboxes | Under way: PRs 1, 2, 3, 5, 6 and 7 done |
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
- **M6 PR 4 — File lookups without the host:** path lookups counted by
  kind and host calls per guest call (`FWE_TIMING`); an overlay's lower
  layers looked at once, what they hold kept in memory every fwe process
  shares; a file opened in two host calls (`openat`, `fstat`; no
  `FIONBIO`), directories and `O_PATH` in one lookup, an absent name
  `ENOENT` in one; `open`+`close` within 1.5×; benchmarks of an absent
  name, a `stat` through an image's layers, Python's start-up in and out
  of a container and `git status` in a large tree.
- **M6 PR 5 — `fork` and signals:** `fork`, `wait4`, `waitid` and a
  signal handler's return (`rt_sigreturn`) through the system-call gate,
  without a host signal; a fork child's record written by its parent
  before the child goes on, and the child writing only the state that
  holds something (a lock never taken is not taken), so it touches few
  pages, each a fault in a fresh child; a handled fault's handler in one
  mask change; `fork` + exit + wait within 2×, `fork` + `exec` + wait
  3×, git 1.5× and a handled `SIGSEGV` 2×.
- **M6 PR 6 — 4 KiB pages natively:** a program linked for 4 KiB pages
  runs natively, seeing 4096 in `AT_PAGESZ`: `mmap`, `mprotect` and
  `munmap` at 4 KiB granularity on 16 KiB pages, a host page whose parts
  differ becoming fwe's, its contents copied in, with the strictest of
  its parts' protections and fwe completing an access a part allows; a
  non-PIE program linked for 4 KiB pages below 4 GiB runs in the VM.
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
  Zink; `vkcube` and `glxgears` drawn on it in CI; `vkcube`'s frames
  within 1.5× of the same driver natively, a Vulkan submission's round
  trip (which waits on the GPU) 2×.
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
- **M7 PR 6 — Applications on the GPU, on fwe's own display:** a user
  installs fwe and nothing else. fwe's display (`fwe-display`) makes
  Linux programs' windows the Mac's: a Wayland compositor of fwe's, X
  programs through Xwayland with fwe as their window manager, Vulkan
  swapchains on Wayland surfaces. fwe's Vulkan driver gives what Zink and
  ANGLE need and MoltenVK lacks (transform feedback, last-vertex flat
  values, shaders MoltenVK translates wrongly rewritten), so OpenGL 3 and
  OpenGL ES 3 run on MoltenVK; images are shared between processes as
  dma-bufs, X programs' OpenGL reaching Zink by the display's DRI3; a
  fork child that opens the GPU moves into a fresh fwe. Firefox's and
  Chromium's WebGL, Zed, Extreme Tux Racer and Xonotic draw on the GPU in
  CI, and every command of the README and the user guide runs as written
  on a Homebrew install, or says why it cannot.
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
| a system call (`getpid`, `fstat`, `stat`, `pread`, an absent name's `stat`; one thread and several) | 1.5× |
| `open`+`close` (fwe opens a file non-blocking and looks at it: two host calls) | 1.5× |
| `mmap`+`munmap` (each a host mapping replaced: the guest's over a place reserved in its room, and the place back over it) | 2.5× |
| a `stat` through an image's layers (a look in each layer) | 2.5× |
| `fork` + exit + wait; a handled `SIGSEGV` (a host signal each way) | 2× |
| thread create and join; start-up with the host's allocator chosen beforehand | 3× |
| start-up (on macOS 26 fwe starts again, under the host allocator that leaves the guest's room alone) | 4× |
| `fork` + `exec` + wait (each `execve` in a fork child starts a fresh fwe) | 3× |
| git (its commands run by `fork` and `exec`) | 1.5× |
| Python's start-up | 2× |
| Python's start-up in a container (its root an image's layers) | 1.5× |
| `git status` in a large tree | 3× |
| SQLite, LuaJIT, an X frame and round trip, a Vulkan pass of 100 draws | 1.5× |
| a small file's life in `/tmp` | 1.5× |
| a shared memory file's life in `/tmp` (a mapping made and let go in it) | 2× |
| PostgreSQL (a server and its clients, processes that share memory and wake one another) | 2.5× |
| a JDK at work, Node.js (their code made at run time translated block by block as it first runs) | 2× |
| a C build (Lua), a Lua script, a Python script, xz | fwe's share of CPU samples 1.2× |
| translated code (calls and returns, a switch, calls through a register, a loop) against the same code natively | 1.3× |
| a function made at run time and run (no native counterpart; its first run a fault, whose cost moves with the runner) | 4 µs |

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
  little; a row whose rounds under fwe and natively alternate, on the
  median of its rounds' own ratios, which a runner's drift in speed over
  the run moves little.
- [ ] **Judged on what fwe costs:** a multithreaded workload's CPU time
  beside its wall time.
- [ ] **Budgets for every row with a native counterpart:** PostgreSQL,
  files' lives in `/tmp`, a Vulkan pass of 100 draws; the rows of a
  program with 4 KiB pages wait for PR 10.
- [ ] **The rows at their budgets' edge made faster,** their budgets
  kept, each row's range across runs under its budget: a System V
  segment (2.75–3.71× of 3.5×), git (1.21–1.58× of 1.5×), `mmap` +
  `munmap` (2.17–2.50× of 2.5×), `fork` + exit + wait (about 1.95× of
  2×).

**Done when:** ten consecutive benchmark runs on main pass, each row's
spread across them in the summary.

#### PR 10 — 4 KiB pages at the budgets

- [ ] **A program with 4 KiB pages within the budgets of the same calls
  at 16 KiB:** `mmap` + `munmap` (16–18× today), `fork` + exit + wait
  (3.8–5.6×), a handled `SIGSEGV` (1.8–2.7×); fwe keeps the parts of each
  16 KiB host page itself, and these rows have no budget until it does
  so at their cost.

**Done when:** the three rows hold the budgets of their 16 KiB
counterparts in CI.

### M7 — Graphical programs and sandboxes

CI runs each program on fwe's display, drives it through the display's
test interface and checks what it draws by screenshot.

#### PR 4 — Graphical Wine

Natively, so after M6 PR 7 (the VM has no GPU).

- [ ] **Direct3D's way to the GPU chosen by a probe:** what DXVK and
  VKD3D-Proton need of Vulkan against what MoltenVK has (geometry
  shaders and transform feedback among them); fwe's driver gives what
  they lack, or Direct3D goes through Wine's OpenGL 3 on Zink.
- [ ] Wine's Notepad, Minesweeper and `regedit`, and a Direct3D demo,
  natively through Wine's X11 driver, the demo on the GPU.

**Done when:** they draw in CI, the demo on the GPU, and the probe's
findings are in the docs.

### Across milestones — every test, every run

#### PR 1 — No intermittent failures

- [ ] **Each failure seen, reproduced and fixed at its cause,** with its
  rate: the Vulkan loader test, Chromium's video, Wine's Notepad in the
  VM, the `RLIMIT_SIGPENDING` test's child taking too few signals (1 run
  in 16, macOS 15), Weston's foot running nothing typed (1 run in 12),
  and those found running the suites again and again.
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
- **A cache of the Mac's own directories:** Mac programs change them
  behind fwe's back, and a kqueue watch tells of a change only after it,
  so each lookup there asks the host; an image's layers, which do not
  change, are kept.
- **`O_PATH` descriptors that open nothing:** an `O_PATH` descriptor
  names its file, which a host descriptor keeps through renames; a name
  kept instead would lose it.
- **Translator techniques measured and not adopted:** lookups without a
  load (4096 functions 19.5–20.3 ns against the table's 19.7), inline
  caches (a call through a register 1.01 ns against 1.02), traces (0.6% of
  javac's block runs).

# Roadmap

Each milestone's state, what is done, the pull requests left to
[PLAN.md](PLAN.md)'s 1.0 in the order they are taken, and what is not
planned. A pull request is done when its **Done when** criteria pass in
CI; a milestone, when its pull requests are merged. What runs today is
in [README.md](README.md#status); the current limitations, in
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
| M6 Native speed and coverage | Done |
| M7 Graphical programs and sandboxes | Done |
| M8 Virtual networking | Done |

## Done

- **M0 — Foundation:** CI, ELF loading, system calls trapped, an
  end-to-end harness.
- **M1 — Core userland:** processes, threads, memory, files in a Linux
  root, signals, pipes, glibc and musl dynamic linking.
- **M2 — Everyday software:** networking, terminals and job control,
  `epoll` and the descriptor-based event calls, `/proc` and `/sys`,
  virtual credentials, the hypervisor backend.
- **M3 — Containers:** namespaces, cgroups v2, overlay mounts, seccomp,
  capabilities.
- **M4 — Compatibility:** the rest of Linux's call table that macOS can
  carry, ptrace for `strace` and `gdb`, Docker, rootless Podman, Wine's
  console programs in the VM; every LTP system-call test that applies
  passes, the rest listed in `tools/ltp/exceptions.txt`.
- **M5 — Release:** benchmarks in CI, the system-call gate, the user
  guide with recipes CI runs, the Homebrew formula, `fwe --pull`, a
  signing and notarizing release workflow.
- **M6 PR 1 — Native speed:** benchmark budgets in CI; prepared images
  kept on disk; executables linked below 4 GiB moved above it when their
  link kept relocations; code made at run time run by translation
  ([docs/jit.md](docs/jit.md)).
- **M6 PR 2 — Kernel state in memory:** the process store, tmpfs,
  `/dev/shm`, memfds, System V IPC and the cgroup tree in memory every
  fwe process maps, none of it on disk.
- **M6 PR 3 — JIT runtimes faster:** the JDK and Node.js within 1.5× of
  macOS; a block's translation made with the program's words read once,
  and a flush that changes only moves' immediates changing their copies
  in place.
- **M6 PR 4 — File lookups without the host:** an image's layers looked
  at once and kept in shared memory; a file opened in two host calls.
- **M6 PR 5 — `fork` and signals:** `fork`, `wait4`, `waitid` and
  `rt_sigreturn` through the system-call gate without a host signal; a
  fork child touching few pages.
- **M6 PR 6 — 4 KiB pages natively:** a program linked for 4 KiB pages
  runs natively, fwe keeping the parts of each 16 KiB host page.
- **M6 PR 7 — Wine natively:** fwe's Wine (Wine's release with fwe's
  patch, which maps Windows' shared user data above 4 GiB; built by the
  release, put in a root by `fwe-fetch wine`) runs ARM64 Windows console
  programs natively, benchmarked against the same source built for
  macOS: its computing within 1.5×; its files, threads and wakes, where
  Wine does more than the macOS build (requests to its server, each
  file opened through the prefix's drive link), at the budgets below.
  Memory below 4 GiB is given to `MAP_FIXED` and reached by fault: a
  Windows program's own reads of 0x7ffe0000 work. `/dev/ntsync` serves
  Wine's synchronization objects between fwe's processes.
- **M6 PR 8 — Large images natively:** Chromium's page load and video
  frame within 1.5× of Chrome for Testing on macOS. Code beyond its
  stubs' reach runs natively, its sites traps fwe carries out; a kept
  image holds its stubs; kept translations come in a page at once; the
  kernel lock's writers' mutex goes to a running thread that finds it
  free, and in turn past 1 ms; the write-backs (`fsync` and the like) run
  without the kernel lock.
- **M6 PR 9 — Steady benchmarks:** rounds in turn until each row's ratio
  is known within 5%, each row's spread over the last ten runs on main
  beside it; every row with a native counterpart budgeted.
- **M6 PR 10 — 4 KiB pages at the budgets:** a program linked for 4 KiB
  pages within the budgets of `mmap`+`munmap` and a handled `SIGSEGV` at
  16 KiB, and its `fork` + exit + wait within 2.4×, its data placed on
  host pages of its own.
- **M7 PR 1 — A display:** X11 programs on an X server on the Mac,
  Weston and Xwayland in the guest, checked by screenshot.
- **M7 PR 2 — The GPU:** fwe's own Linux Vulkan driver, its commands run
  by the Mac's Vulkan driver in fwe's process; OpenGL through Zink.
- **M7 PR 3 — Browsers and application frameworks:** Chromium and
  Firefox with their sandboxes, Electron, VS Code, Zed, Tauri and Wails
  apps, benchmarked against their macOS builds.
- **M7 PR 4 — Graphical Wine:** Wine's Notepad, Minesweeper and
  `regedit` natively through fwe's Wine and its X11 driver on fwe's
  display, a Direct3D 9 demo on the GPU through Wine's OpenGL on Zink;
  Direct3D 11 at feature level 9_3, Direct3D 12 through vkd3d at 11_0;
  DXVK needs geometry shaders, which Metal has none of
  ([docs/linux-on-macos.md](docs/linux-on-macos.md#wine)).
- **M7 PR 5 — gVisor:** Podman runs containers in `runsc`, natively in
  its 16 KiB-page port and upstream in the VM (`fwe --gvisor`).
- **M7 PR 6 — Applications on the GPU, on fwe's display:** `fwe-display`
  makes Linux windows the Mac's (Wayland, X through Xwayland); OpenGL 3
  and OpenGL ES 3 on MoltenVK; dma-bufs between processes; WebGL in both
  browsers, Zed and games on the GPU; every README and user-guide command
  runs as written on a Homebrew install.
- **M7 PR 7 — Sound:** PulseAudio, ALSA and PipeWire programs play and
  record through `fwe-sound` on the Mac's devices.
- **M8 — Virtual networking:** veth pairs, bridges, netlink and
  nf_tables as fwe's records over host sockets; Docker and Compose
  networks, Podman pods and runsc's network work as on Linux.
- **No intermittent failures (across milestones):** a test that fails
  or times out leaves every live fwe process sampled and the process
  store dumped; the lock-free parts model-checked and the kernel's unit
  tests under ThreadSanitizer; end-to-end tests run many at once and
  with host calls made to fail at a set rate (`FWE_INJECT`); tests wait
  for events, not for time; each failure CI had shown failing in none
  of 85 to 597 runs since.
- **Specs and proofs (across milestones):** TLA+ specs of the protocols
  between processes and threads whose failures tests catch least (the
  signal limit's hold, the mailbox, the job stop, the shared futex table,
  the locks of shared memory), checked by TLC with each order the code no
  longer follows shown to break them; and the seccomp filter's check and
  run (`crates/seccomp`) proved in Lean, of the Rust's own translation by
  Aeneas: the check accepts exactly what Linux's checks accept, and
  neither it nor a run of a filter it accepted fails.
- **More specs and proofs (across milestones):** TLA+ specs of a `wait`'s
  wake by whichever thread takes the child's `SIGCHLD`, the shared
  descriptor table's hand-over, a thread's state as `/proc` shows it and
  the threads held out of the program's code around a fork, each with the
  orders the code no longer follows shown to break them; the 4 KiB page
  mode's host-page protections (`crates/pageprot`) proved in Lean: a host
  page never allows what one of its parts does not.
- **Specs and proofs of the address space (across milestones):** the code
  that places and protects the guest's memory (`crates/addrspace`) proved
  in Lean, of the Rust's own translation by Aeneas, for any ordered map
  and table pool that keep their traits' laws: the guest's mappings never
  overlap, and each edit maps or unmaps exactly its range; the room's
  places are free, aligned and outside the host's window, none overlaps
  another until it is let go, and a range let go goes back to the room
  only where the room is; the VM's page tables never let a map or unmap
  reach fwe's code page or map an IPA past the guest's, every walk stays
  in the pool, and a map gives each page of its range its IPA and
  permissions and changes no page outside it. The laws are of the map and
  the pool alone: what the code checks (a table inside the pool, a range
  given back outside the host's window) is proved from its check, a call
  panicking where it fails. An index and a pool built in Lean keep every
  law, so the proofs assume nothing contradictory, and fwe's own index,
  mappings and pool are tested against them.
- **Specs and proofs kept honest, `unsafe` narrowed (across milestones):**
  [CONTRIBUTING.md](CONTRIBUTING.md) says how the specs and proofs work,
  what they take on trust and how to write them. CI fails on a proof that
  rests on an axiom beyond Lean's own, takes code on trust, has a law with
  no model or a hypothesis no theorem shows can hold, or states other than
  `verify/lean/pinned.txt` says, and replays each module in Lean's kernel;
  and on a TLA+ action that never takes a step (which found the descriptor
  hand-over's kills and forgets unchecked, now modeled). The shared-memory
  handshakes the specs take as atomic are checked under Arm's memory model
  by herd7, each test tied to the lines of code it stands for; the shared
  futex table's spec is at the code's own steps, and a run's trace of them
  is checked to be a behaviour of it; the file store's crash recovery is
  specified. The system-call gate is proved in Lean to save every register
  the guest had and give each back, on a model of its instructions that CI
  runs against the hardware. 974 `unsafe` blocks are gone behind safe
  wrappers of host calls, and every other one names what its soundness
  rests on, which a lint checks. Two mappings of one file merge only
  through one open file, as on Linux, and `kcmp` tells open files apart
  exactly.
- **The file store whole across a killed holder (across milestones):** a
  change of a tmpfs's, `/dev/shm`'s, a memfd's or the cgroup tree's
  metadata that its holder dies partway through (the host's `SIGKILL`,
  which no lock defers) is undone whole by the next holder, from the
  arena's journal; a unit test leaves one half made and finds it undone,
  and `verify/tla/ArenaRecovery.tla` checks the protocol, each of its
  three orderings shown needed.

## Left to 1.0

### Owner's actions

- [ ] **The VM backend on real hardware:** the `hv_` tests pass in the
  self-hosted `hypervisor` job on a machine whose crash costs nothing
  ([docs/hypervisor.md](docs/hypervisor.md)); it needs a registered runner
  and the `FWE_HV_SELF_HOSTED` variable.
- [ ] **The first release:** the Developer ID secrets and a tagged
  release.

### Benchmark budgets

Held in CI against the same work natively on the same runner
(`tools/bench/run.py`); a row over its budget fails CI.

| Benchmark | Budget |
|---|---|
| a system call (`getpid`, `getppid`, `fstat`, `stat`, `pread`, an absent name's `stat`; one thread and several; at 4 KiB pages too); `open`+`close` | 1.5× |
| git; SQLite; a JDK at work; Node.js; LuaJIT; Python's start-up in a container; a small file's life in `/tmp`; an X frame and round trip; `vkcube`'s frame; a Vulkan frame, and a pass of 100 draws; a sound stream's latency; Chromium's page load and video frame; a Windows program's computing through fwe's Wine | 1.5× |
| a handled `SIGSEGV` (at 4 KiB pages too); Python's start-up; a shared memory file's life in `/tmp`; a Vulkan submission's round trip | 2× |
| `fork` + exit + wait | 2.2× |
| `fork` + exit + wait at 4 KiB pages | 2.4× |
| `mmap`+`munmap` (at 4 KiB pages too); a `stat` through an image's layers; PostgreSQL | 2.5× |
| thread create and join; a Windows program's wakes through fwe's Wine; start-up with the host's allocator chosen beforehand; `fork` + `exec` + wait; `git status` in a large tree; System V semaphores and messages; Electron's start-up | 3× |
| a System V segment made and removed | 3.5× |
| start-up | 4× |
| a Windows program's threads through fwe's Wine | 6× |
| a Windows program's files through fwe's Wine | 12× |
| a C build (Lua), a Lua script, a Python script, xz | fwe's share of CPU time 1.2× |
| translated code (calls and returns, a switch, calls through a register, a loop) against the same code natively | 1.3× |
| a function made at run time and run (no native counterpart) | 4 µs |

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
- **Geometry shaders and cull distances on the GPU:** Metal has none, and
  emulating them takes compute passes before each draw; Direct3D's
  feature levels from 10_0, DXVK and VKD3D-Proton need them.
- **kselftests and gVisor's suite as gates:** LTP is the gate.
- **A cache of the Mac's own directories:** Mac programs change them
  behind fwe's back and a kqueue watch reports a change only after it, so
  each lookup there asks the host; an image's layers, which do not
  change, are kept.
- **`O_PATH` descriptors that open nothing:** an `O_PATH` descriptor
  names its file, which a host descriptor keeps through renames.
- **Translator techniques measured and not adopted:** lookups without a
  load (4096 functions 19.5–20.3 ns against the table's 19.7), inline
  caches (a call through a register 1.01 ns against 1.02), traces (0.6% of
  javac's block runs), a branch's new target changed in place (5,331 of
  javac's 6,596 blocks a flush drops, made again in about 30 ms of its
  1.2 s), a kept translation taken at another address than it was made
  at, every address it holds moved (9,928 of javac's 39,634 generated
  blocks, about 55 ms).
- **JIT code run in place:** HotSpot's and V8's code is in memory
  writable and executable at once, which macOS runs only as `MAP_JIT`
  memory switched per thread, as Linux code never does; and a copy run at
  another address makes calls and returns there, against the `bl`
  offsets the JIT patches and the return addresses it walks. What it
  could win is bounded by what translation costs javac: making blocks,
  20% of its main thread's time, and lookups and `x16`/`x17` restores, 25%
  of its time in translated code.

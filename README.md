# fun-with-emulators

`fwe` runs unmodified Linux arm64 programs on macOS on Apple Silicon:
command-line programs and toolchains, language runtimes, containers
(Docker, Podman), graphical programs and their sound, Windows programs through Linux's
Wine, and gVisor's sandbox. It implements the Linux kernel's
user-space ABI instead of running a Linux kernel, as Wine does for
Windows. It is written in Rust. This page says what runs and how to
install, run and test `fwe`; the [documents](#documentation) hold the
rest.

## How it works

An Apple Silicon Mac runs the same instructions as an arm64 Linux
machine; only the kernel differs. A Linux program's code runs directly on
the processor, and `fwe` plays the kernel: each Linux process is one
`fwe` process, which carries out the program's system calls with macOS's
own and provides what macOS lacks (namespaces, cgroups, epoll, inotify,
System V IPC, keyrings and more).

```mermaid
%%{init: {"themeVariables": {"fontFamily": "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"}}}%%
flowchart TB
    prog["unmodified Linux arm64 program"]
    subgraph proc["one fwe process per Linux process"]
        native["native backend: the program's code in the fwe process"]
        vm["hypervisor backend: the program's code in a small VM"]
        kernel["fwe's Linux kernel: system calls, /proc, /sys, /dev"]
    end
    macos["macOS: processes, memory, files, sockets, the GPU"]
    prog -->|most programs| native
    prog -->|linked below 4 GiB| vm
    native -->|system calls| kernel
    vm -->|system calls| kernel
    kernel --> macos
```

A program linked at a fixed address below 4 GiB, which macOS reserves,
runs in a Hypervisor.framework VM; code made at run time (a JIT
compiler's) runs by translation ([docs/jit.md](docs/jit.md)).
[docs/linux-on-macos.md](docs/linux-on-macos.md) says which binaries run
where and how each Linux feature maps onto macOS.

## Status

What runs unmodified, its output checked in CI; [ROADMAP.md](ROADMAP.md)
has each milestone's state and what is left to 1.0.

- **Natively:** Debian's coreutils, bash, git, SQLite, lighttpd, rustc
  with Cargo, and apt; JIT runtimes, their generated code translated:
  Node.js, and Alpine's OpenJDK, LuaJIT, Racket and Guile; Windows
  console programs through fwe's Wine
  ([user guide](docs/user-guide.md#windows-programs)).
- **Containers:** crun, Podman (rootless too) and containerd; Docker
  Engine with BuildKit and Compose; container networks, reached from the
  Mac on published ports ([user guide](docs/user-guide.md#containers)).
- **Graphical, with sound:** Wayland and X11 clients (GTK, Qt, Tk) as
  Mac windows on fwe's display; Vulkan and OpenGL on the Mac's GPU
  through fwe's own Vulkan driver; games; Chromium and Firefox with
  their sandboxes, Electron, Visual Studio Code, Zed, Tauri and Wails
  apps; PulseAudio, ALSA and PipeWire programs through fwe's own sound
  server.
- **gVisor:** Podman runs containers in `runsc` ported to 16 KiB pages,
  rootless too.
- **In the VM**, on a software stand-in for Hypervisor.framework and not
  yet on real hardware: Debian's Python, GCC, clang and Go, Alpine's
  SBCL, Windows programs through Alpine's Wine (console and graphical),
  and upstream `runsc`.
- **Conformance:** every LTP system-call test that applies passes.

## Usage

<!-- not run: an overview: it installs the formula of GitHub's main branch (CI's Homebrew job installs this commit's), opens a shell and runs a program of the reader's -->
```sh
brew tap e6qu/fwe https://github.com/e6qu/fun-with-emulators
brew install --HEAD fwe
fwe -r ~/debian                            # a shell in a Debian userland, made the first time (~/debian new or empty)
fwe -r ~/debian apt-get install -y cowsay  # a command in it
fwe --pull ubuntu:24.04 ~/ubuntu           # a userland of any image
fwe ./hello                                # a Linux arm64 executable
fwe --strace ./hello                       # with its system calls traced
```

The [user guide](docs/user-guide.md) covers installing, userlands,
programs, containers and what does not work.

## Examples

Programs with windows draw on fwe's display, each window a Mac window
(X programs' through its X server), OpenGL and Vulkan on the Mac's GPU;
their sound plays through fwe's sound server. Both come with `fwe` and
need no setup. Each example runs in a userland (`fwe -r ~/debian`,
`fwe -r ~/alpine`, made the first time), as the
[user guide](docs/user-guide.md#a-linux-userland) explains. CI runs every
example as written here, with nothing installed but fwe and what Homebrew
installs with it (the VM's on its software stand-in), and checks that its
window draws and, for a game, that it plays sound.

### Extreme Tux Racer

A Debian game drawn with OpenGL, on the Mac's GPU through Mesa's Zink
(`libgl1-mesa-dri`). Its music plays through OpenAL's PulseAudio client
(`libpulse0`, which OpenAL only recommends).

<!-- example: tuxracer, window "Extreme Tux Racer", sound -->
```sh
fwe -r ~/debian 'apt-get update -qq && apt-get install -qq -y --no-install-recommends extremetuxracer libgl1-mesa-dri libpulse0'
fwe -r ~/debian /usr/games/etr
```

### Xonotic

An arena shooter from Alpine (its data is 1.2 GB), drawn as Tux Racer
is, its music played through SDL's PulseAudio client (`mesa-gl` brings
the OpenGL and X libraries SDL loads as it starts):

<!-- example: xonotic, window "Xonotic", sound -->
```sh
fwe -r ~/alpine apk add -q xonotic-sdl xonotic-data mesa-gl mesa-dri-gallium libpulse
fwe -r ~/alpine xonotic-sdl
```

### vkcube, on the GPU

Vulkan programs draw on the Mac's GPU through fwe's own Vulkan driver,
on MoltenVK (which Homebrew installs with `fwe`):

<!-- example: vkcube, window 500x500 -->
```sh
fwe -r ~/debian 'apt-get update -qq && apt-get install -qq -y --no-install-recommends vulkan-tools'
fwe -r ~/debian vkcube
```

### PuTTY, a Windows program

PuTTY's build for Windows on Arm, run by Alpine's Wine. Alpine's Wine
needs memory below 4 GiB, which macOS keeps from every arm64 program, so
it runs in fwe's VM (`--vm`), which needs `fwe` signed with
the hypervisor entitlement (Homebrew's is) on a Mac that offers the
hypervisor ([user guide](docs/user-guide.md#programs-linked-below-4-gib)).
The VM is tested only on CI's software stand-in for
Hypervisor.framework.

<!-- example: putty, window "PuTTY Configuration", vm -->
```sh
fwe -r ~/alpine apk add -q wine font-dejavu libxcursor libxi libxinerama libxrandr libxcomposite
fwe-fetch putty ~/alpine
fwe --vm -r ~/alpine -e WINEDLLOVERRIDES=mscoree,mshtml= wine putty/putty.exe
```

`fwe-fetch`, installed with `fwe`, fetches a Windows program from its
publisher into the userland's `/root` (where its commands start),
checked against a pinned SHA-256 (`fwe-fetch --list` names the programs
it knows); none of them is kept in this repository.

### OpenTTD, a Windows game with sound

OpenTTD's build for Windows on Arm, with its free graphics and sounds
(OpenGFX and OpenSFX, which it reads from its `baseset` directory), run
by Alpine's Wine in fwe's VM as PuTTY is. Wine plays the game's sounds
through its PulseAudio driver. Its music (OpenMSX) needs a MIDI device,
which Wine has none of here.

<!-- example: openttd, window "OpenTTD", vm, sound -->
```sh
fwe -r ~/alpine apk add -q wine font-dejavu libpulse libxcursor libxi libxinerama libxrandr libxcomposite
fwe-fetch openttd ~/alpine
fwe --vm -r ~/alpine -e WINEDLLOVERRIDES=mscoree,mshtml= wine openttd/openttd.exe
```

### Windows File Manager and Minesweeper

Microsoft's File Manager, open source since 2018 (MIT), in its build for
Windows on Arm, fetched from Microsoft's GitHub releases:

<!-- example: winfile, window "File Manager", vm -->
```sh
fwe -r ~/alpine apk add -q wine font-dejavu libxcursor libxi libxinerama libxrandr libxcomposite
fwe-fetch winfile ~/alpine
fwe --vm -r ~/alpine -e WINEDLLOVERRIDES=mscoree,mshtml= wine winfile/Winfile.exe
```

Microsoft's Minesweeper, Solitaire and WordPad have no legal source
outside Windows. Wine brings its own, built for ARM64:
Minesweeper (`winemine`), WordPad (`wordpad`), Notepad (`notepad`) and a
file manager (`winefile`):

<!-- example: winemine, window "WineMine", vm -->
```sh
fwe -r ~/alpine apk add -q wine font-dejavu libxcursor libxi libxinerama libxrandr libxcomposite
fwe --vm -r ~/alpine -e WINEDLLOVERRIDES=mscoree,mshtml= wine winemine
```

## Testing

<!-- ci: tests -->
```sh
cargo test
```

- **On Apple Silicon macOS** it runs the end-to-end tests too: they build
  the programs in `guests/` (with the Xcode command line tools' `clang`)
  and run them under `fwe`, downloading distribution programs first
  (`guests/*/fetch`).
- **Container, Wine, JDK, debugger, display and image tests** run only
  where their variable is set (`FWE_PODMAN_TESTS` and the like), as CI
  sets it.
- **The hypervisor backend's tests** run on a software stand-in (`brew
  install unicorn`), and on the real framework only with
  `FWE_HV_TESTS=1`, on a machine meant for it
  ([docs/hypervisor.md](docs/hypervisor.md#tests-and-ci)).
- **On other hosts** only the unit tests run.
- **Under stress,** CI runs the end-to-end tests again with fwe built
  to provoke failures (`cargo build --features fwe/inject`: its points of
  contention yield now and then, its host waits end as a signal would,
  and the calls carrying its own messages fail with `EINTR` or `EAGAIN`
  or move part of a stream's bytes, as the host can; `FWE_INJECT=N`
  yields once in `N` passes and fails once in `4N`, 64 by default),
  twice as many at once as the runner has CPUs, beside CPU hogs; and the
  kernel crate's unit tests under ThreadSanitizer.
- **Model checks:** the process store's lock-free protocols (a record
  read as writers reuse its blocks, a fork child's go word) and the
  private futexes' wait, wake and requeue are checked
  by [loom](https://github.com/tokio-rs/loom) against every order their
  threads' steps can take: `RUSTFLAGS="--cfg loom" cargo test -p
  fwe-kernel --lib models`.
- **Specs and proofs** ([verify](verify)): TLA+ specs of protocols
  between threads and processes, checked by TLC over every state their
  bounds allow, each with the orders the code no longer follows shown to
  break them (`tools/check-tla.sh`); and Lean proofs of Rust code kept to
  what Aeneas translates (`crates/seccomp`: a seccomp filter's check
  accepts what Linux's accepts, and neither it nor a run once checked
  fails; `crates/pageprot`: a host page of four 4 KiB pages never allows
  what one of them does not; `crates/addrspace`: the guest's mappings
  never overlap, the room's places are free and outside the host's
  window, and the VM's page tables keep fwe's own pages), proved of the
  translation
  `tools/gen-lean.sh` makes again in CI (`tools/check-lean.sh`); the
  system-call gate's assembly proved on a model of its instructions that
  CI runs against the hardware; the specs' shared-memory handshakes
  checked under Arm's memory model by herd7 (`tools/check-litmus.sh`).
  What each takes on trust, and how to write one:
  [CONTRIBUTING.md](CONTRIBUTING.md).
- **Failure rates:** `python3 tools/ci-rates.py` gives each test's rate
  of failure over CI's recent runs (an LTP test that passed only when run
  again counts as failed). A test that times out prints its processes'
  stacks and fwe's process store (`fwe --probe records`).
- **Host memory:** the tests, LTP's runner and the benchmarks
  (`tools/hostmem.py`) start no guest with less than 20% of memory
  available or more than 50% wired; a run that crosses either ends its
  processes and fails, naming what holds the memory, before the Mac runs
  short and panics.

[AGENTS.md](AGENTS.md) lists every check CI runs.

LTP's system-call tests run under `fwe` against `tools/ltp/baseline.txt`;
CI fails if a test in the baseline stops passing:

<!-- not run: CI builds LTP and fwe as here, and runs LTP's runner in eight shards (--shard) -->
```sh
tools/ltp/build.sh target/ltp      # needs zig 0.17.0: LTP in an Alpine root
cargo build --profile checked -p fwe   # optimized, its checks kept
tools/ltp/run.py --fwe target/checked/fwe --root target/ltp/root
```

## Documentation

| Document | Contents |
|---|---|
| [docs/user-guide.md](docs/user-guide.md) | Installing fwe, a Linux userland, running programs and containers, what does not work |
| [PLAN.md](PLAN.md) | Goal, approach, scope, the 1.0 finish line, principles, how progress is measured |
| [ROADMAP.md](ROADMAP.md) | What is done and the pull requests left to 1.0 |
| [docs/linux-on-macos.md](docs/linux-on-macos.md) | Which binaries run where, which instructions are rewritten, how the VM is used, how each Linux feature maps onto macOS |
| [docs/architecture.md](docs/architecture.md) | How each part of fwe works, and its known limitations |
| [docs/jit.md](docs/jit.md) | How code a program makes at run time runs by translation, what it costs, the runtimes tested |
| [docs/hypervisor.md](docs/hypervisor.md) | The hypervisor backend, its safety rules, and running it |
| [docs/comparisons.md](docs/comparisons.md) | fwe beside Wine, WSL, Linux VMs, gVisor, QEMU, Rosetta, FreeBSD's Linuxulator and others |
| [docs/linking.md](docs/linking.md) | Background: how programs are built and loaded on Linux and macOS on arm64 |
| [docs/arm64.md](docs/arm64.md) | Background: the arm64 instruction set as fwe's work needs it |

## Layout

| Path | Contents |
|---|---|
| `crates/abi` | Linux arm64 ABI: system-call numbers, errno values, flags, structures |
| `crates/elf` | ELF parsing, load planning, unwind tables, build IDs |
| `crates/kernel` | Linux system calls on top of the host, and the GPU device behind fwe's Vulkan driver |
| `crates/native` | The native backend (loader, code rewriting, translator, traps) and the hypervisor backend with its stand-in |
| `crates/fwe` | The `fwe` command and the end-to-end tests |
| `driver/vulkan` | fwe's Linux Vulkan driver, which fwe builds with `clang` and serves to guests |
| `guests/asm`, `guests/c`, `guests/rust`, `guests/windows` | Test programs the tests build |
| `guests/musl`, `guests/glibc`, `guests/debian`, `guests/alpine`, `guests/ioccc`, `guests/apps` | Vendored or fetched programs the tests run, with their provenance |
| `tools/gen-abi.py`, `tools/gen-cpuid.py`, `tools/gen-vulkan.py`, `tools/gen-spirv.py` | Generate the ABI tables from Linux's UAPI headers, the ID registers from Linux's sources, the Vulkan driver's calls from Vulkan's registry, and SPIR-V's opcodes and enumerants from its grammar |
| `tools/fwe-fetch` | Fetches the Windows programs the examples run, checked against pinned SHA-256s |
| `tools/gvisor` | Builds gVisor's runsc, upstream and ported to 16 KiB pages |
| `tools/check-mermaid.mjs`, `tools/check-links.py` | Check the documents' diagrams and links |
| `tools/debian-manifest.py` | Makes the Debian manifests in `guests/debian/fetch` from Debian's package index |
| `tools/ltp` | Builds LTP and runs its system-call tests against the baseline |
| `tools/bench` | The benchmarks and their budgets (`run.py`, run in CI), and `vm.sh`, which runs them beside a Linux VM on your Mac |
| `tools/display` | Screenshots and window closing for the display tests |
| `tools/x18forms` | Generates the guest that checks each `x18` form real binaries hold, rewritten and translated |
| `tools/hostmem.py`, `tools/hv-record-listen.py` | The host-memory watch of LTP's runner and the benchmarks; the listener for the hypervisor flight recorder's datagrams |
| `docs/` | The documents above |
| `notes/research/` | Dated research notes on other projects, kept as written |

## License

Copyright (C) 2026 Adrian Mârza.

fwe is free software under the GNU Affero General Public License, version
3 or (at your option) any later version (`AGPL-3.0-or-later`), see
[LICENSE](LICENSE). The patches fwe carries for other programs are under
those programs' licenses: `tools/gvisor/asahi-16k.patch` under gVisor's
(Apache 2.0) and `tools/pipewire/fwe-pulse-tunnel.patch` under PipeWire's
(MIT). The binaries under `guests/` carry their own licenses, noted in each
directory's README.

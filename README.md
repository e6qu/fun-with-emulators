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

What runs unmodified, its output checked in CI:

- **Natively:** Debian's coreutils, bash, git, SQLite, lighttpd, rustc
  with Cargo, apt and Node.js; Alpine's Node.js, OpenJDK, LuaJIT, Racket
  and Guile, whose JIT compilers' code runs translated.
- **In the VM:** Debian's Python, GCC, clang and Go, and Alpine's SBCL,
  on a software stand-in for Hypervisor.framework; not yet on real
  hardware.
- **Containers, natively:** crun, Podman and containerd run the `alpine`
  image; Podman builds, pushes, pulls and runs images, rootless too;
  Docker Engine runs and builds images (BuildKit) and brings up Docker
  Compose projects. Containers on Docker's and Podman's networks reach
  each other by name, and the Mac reaches their published ports. The
  [user guide](docs/user-guide.md#containers) shows how to run them and
  where they keep their images and containers.
- **Windows:** Wine runs ARM64 Windows console programs in the VM
  (`fwe --vm`, on the stand-in), and Notepad, PuTTY, OpenTTD with its
  sounds, Microsoft's File Manager and Wine's Minesweeper on fwe's
  display.
- **Graphical, natively:** on fwe's own display, each window a Mac
  window: Wayland clients, and X11 clients through Xwayland (GTK, Qt,
  Tk); Weston with its own clients; Vulkan (`vkcube`) and OpenGL 3 and
  OpenGL ES 3 (through Zink) on the Mac's GPU, through fwe's own Vulkan
  driver; Extreme Tux Racer and Xonotic. An X server on the Mac (XQuartz,
  Xvfb) serves them too.
- **Sound, natively:** PulseAudio's, ALSA's and PipeWire's programs play
  on the Mac's output and record from its input through fwe's own
  PulseAudio server; games play their music, browsers their videos'
  sound.
- **Browsers and applications, natively:** Chromium and Firefox with
  their sandboxes, showing pages, playing video and drawing WebGL on the
  GPU; Electron, Visual
  Studio Code and Zed editing files; Tauri and Wails apps, built under fwe,
  drawing through WebKitGTK.
- **gVisor:** Podman runs containers in gVisor's `runsc`, rootless too,
  the JDK at work in one, natively in runsc's port to 16 KiB pages;
  upstream `runsc` runs a program in its sandbox in the VM (`runsc do`,
  on the stand-in).
- **Conformance:** every LTP system-call test that applies passes.

Native speed and Wine natively, graphical Wine with it, are left to 1.0
([ROADMAP.md](ROADMAP.md)).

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

Programs with windows draw on fwe's display: each window is a Mac
window, X programs' through its X server, and OpenGL and Vulkan draw on
the Mac's GPU. Their sound plays on the Mac's output through fwe's sound
server. Both come with `fwe`, and nothing is set for them. Each example
runs programs in a userland (`fwe -r ~/debian`, `fwe -r ~/alpine`, made
the first time), as the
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

An arena shooter from Alpine (its data is 1.2 GB), drawn with OpenGL on
the Mac's GPU as Tux Racer is, its music played through SDL's PulseAudio
client (`mesa-gl` brings the OpenGL and X libraries SDL loads as it
starts):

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

PuTTY's build for Windows on Arm, run by Alpine's Wine. Wine needs memory
below 4 GiB, which macOS keeps from every arm64 program, so it runs in
fwe's VM (`--vm`), which needs `fwe` signed with
the hypervisor entitlement (Homebrew's is) on a Mac that offers the
hypervisor ([user guide](docs/user-guide.md#programs-linked-below-4-gib)).
The VM has been tested only on CI's software stand-in for
Hypervisor.framework. Once Wine runs natively
([M6 PR 7](ROADMAP.md)), the example runs without `--vm`.

<!-- example: putty, window "PuTTY Configuration", vm -->
```sh
fwe -r ~/alpine apk add -q wine font-dejavu libxcursor libxi libxinerama libxrandr libxcomposite
fwe-fetch putty ~/alpine
fwe --vm -r ~/alpine -e WINEDLLOVERRIDES=mscoree,mshtml= wine putty/putty.exe
```

`fwe-fetch`, installed with `fwe`, fetches a Windows program from its
publisher into the userland's `/root` (where its commands start) and
checks it against the SHA-256 it pins before keeping it
(`fwe-fetch --list` names the programs it knows); nothing of these
programs is kept in this repository.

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

Microsoft's own Minesweeper, Solitaire and WordPad have no legal source
outside Windows. Wine brings its own, built for ARM64 with it:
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
- **Host memory:** the tests, LTP's runner and the benchmarks
  (`tools/hostmem.py`) start no guest with less than 20% of memory
  available or more than 50% wired, and a run that crosses either ends
  its processes and fails, naming what holds the memory, before the Mac
  runs short and panics.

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

MIT, see [LICENSE](LICENSE). The binaries under `guests/` carry their own
licenses, noted in each directory's README.

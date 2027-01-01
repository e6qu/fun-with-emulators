# Using fwe

`fwe` runs Linux programs built for arm64 on a Mac with Apple Silicon,
without a Linux VM: the program's own code runs on the Mac's processor,
and `fwe` plays the Linux kernel for it. This guide covers installing
`fwe`, a Linux userland, running programs and containers, and what does
not work; how `fwe` maps each Linux feature onto macOS is in
[linux-on-macos.md](linux-on-macos.md). CI runs every command block as
written, or the block says why not (`tools/doc-blocks.py`): the recipes
with their output checked (`user_guide_recipes` in
`crates/fwe/tests/guests.rs`), the examples on fwe's display with their
window or sound checked (`readme_examples`).

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in BCP 14
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)
when, and only when, they appear in all capitals, as shown here.

## Installing

### With Homebrew

From the project's repository as a tap:

<!-- not run: it installs the formula of GitHub's main branch; CI's Homebrew job installs this commit's -->
```sh
brew tap e6qu/fwe https://github.com/e6qu/fun-with-emulators
brew install --HEAD fwe   # the main branch
```

Homebrew builds `fwe` from source, signs it with the entitlements it
needs (the hypervisor's, for programs that run in a VM:
[Programs linked below 4 GiB](#programs-linked-below-4-gib)), and
installs beside it the add-ons fwe starts as programs need them:
`fwe-display`, its display, and `fwe-sound`, its sound server
([Sound](#sound)); MoltenVK, the Mac's Vulkan driver fwe draws on the
GPU with; and `fwe-fetch` ([Windows programs](#windows-programs)).
`fwe-basic` is fwe alone, without the add-ons or MoltenVK: its programs
reach no display, sound server or GPU, and fwe says which add-on would
serve a connection it refuses.
Once a release is published, `brew install fwe` installs that instead.

### From a release

A release's archive on GitHub holds a signed `fwe`, its add-ons
`fwe-display` and `fwe-sound` ([Sound](#sound)), and `fwe-fetch`
([Windows programs](#windows-programs)):
unpack it and put them on your `PATH`, side by side. A release signed
without a Developer ID is not notarized, and macOS refuses to run it
while it carries its quarantine mark, so the mark MUST be removed first:

<!-- ci: quarantine -->
```sh
xattr -d com.apple.quarantine fwe fwe-sound fwe-display
```

### From source

Building REQUIRES Rust 1.95 or later and the Xcode command line tools'
`clang`, which builds fwe's Linux Vulkan driver. The Rust toolchain's
`rust-lld` links the driver (rustup's toolchains have it); with a
toolchain that lacks it, `FWE_LLD` MUST name an `ld.lld`, such as
Homebrew's `lld`. Then build `fwe` and its add-ons, its display and its
sound server, and sign `fwe` with the entitlements:

<!-- ci: from-source -->
```sh
cargo build --release -p fwe -p fwe-display -p fwe-sound
codesign --sign - --force --options runtime \
  --entitlements hypervisor.entitlements target/release/fwe
```

## A Linux userland

Linux programs expect a Linux filesystem around them: their libraries,
`/etc`, `/usr/bin`. A *userland* is a directory holding one, with fwe's
configuration for it. `fwe -r DIR COMMAND` runs a command in userland
`DIR`; the first time, `fwe -r ~/debian` makes `~/debian` from Debian
13's image, and `fwe -r ~/alpine` makes `~/alpine` from Alpine 3.24's,
where the directory is missing or empty. A bare root an earlier fwe
pulled there becomes a userland as it is first opened; a directory
holding other files is refused, so one of your own is never taken (name
another, or move it aside):

<!-- tested: debian -->
```sh
fwe -r ~/debian 'apt-get update -qq && apt-get install -qq -y cowsay >/dev/null && /usr/games/cowsay -f tux hi | head -2'
```

```text
 ____
< hi >
```

<!-- tested: alpine -->
```sh
fwe -r ~/alpine apk add -q --no-progress git
fwe -r ~/alpine git --version | cut -d" " -f1-2
```

```text
git version
```

A command runs as a Linux login session's would:

- **`fwe -r ~/debian`** alone opens the root user's login shell.
- **A program's name** is looked up in the session's `PATH` inside the
  userland (`fwe -r ~/debian apt-get update`); a path is the userland's
  own (`/usr/games/cowsay`).
- **One argument with a space in it** is a command line, run by the
  userland's `/bin/sh` (`fwe -r ~/debian 'ls | wc -l'`).
- **The environment** is Linux's, not the Mac's: the root user's `HOME`,
  `SHELL`, `USER` and `LOGNAME` from the userland's `/etc/passwd`,
  Linux's default `PATH`, `LANG=C.UTF-8` (which every Linux C library
  has built in), the Mac's `TERM` and `COLORTERM`, then the configuration's
  `[env]`, then each `-e NAME=VALUE` given (`fwe -r ~/debian -e
  DEBIAN_FRONTEND=noninteractive apt-get upgrade -y`). The display and
  sound reach it as below.
- **It starts** in the user's home, `/root`.

The userland's files:

```text
~/debian/
  fwe.toml   its configuration
  debian/    the root filesystem: the session's /
  state/     fwe's record of the image the root was made from
  logs/      what --strace writes, unless --strace-file names a file
```

`fwe.toml` takes these keys, and refuses others:

```toml
image = "debian:trixie"   # the image fwe --pull makes and updates the root from
root = "debian"           # the root filesystem: a directory beside fwe.toml
cwd = "/srv"              # where sessions start (default: the user's home)
path = "/usr/bin:/bin"    # the sessions' PATH (default: Linux's)

[env]                     # variables the sessions are given
EDITOR = "vi"
```

`fwe --pull IMAGE DIR` makes a userland of any image with a linux/arm64
variant (`ubuntu:24.04`, `ghcr.io/owner/name:tag`), fetched from its
registry (Docker Hub unless named otherwise) into a new or empty `DIR`,
or updates userland `DIR` to `IMAGE`. A directory that is itself a root
an earlier fwe pulled becomes a userland as it is pulled again: its
files move into `DIR/NAME`, `NAME` being the directory's own.

`fwe --root DIR PROGRAM` runs `PROGRAM`, a path on the Mac inside `DIR`,
with `DIR` as its `/` and fwe's own environment passed on unchanged: for
a bare root filesystem, and for scripts that set every variable
themselves.

Beyond unpacking, `--pull`:

- keeps the owners and modes of files owned by users other than root,
  and of set-ID programs (`su`, `passwd`), as Linux programs see them, in
  extended attributes `fwe` reads. The guest sees your own files as
  root's, and runs as root unless it changes user;
- writes `/etc/resolv.conf` with your Mac's current name servers, and
  `/etc/hosts` where the image has none, as a container runtime does at a
  container's start;
- on a case-insensitive volume (macOS's default), keeps the first of
  files whose names differ only in case and notes the others, as Linux
  on a volume that ignores case would (ext4's case folding, FAT). Debian's
  image has one such file, a manual page. A case-sensitive APFS volume
  keeps them all:

  <!-- ci: case-sensitive -->
  ```sh
  hdiutil create -size 20g -fs 'Case-sensitive APFS' -volname linux -type SPARSE linux.sparseimage
  hdiutil attach linux.sparseimage    # then pull into /Volumes/linux/...
  ```

Pulling into a userland makes its root exactly the image named, so what
was changed inside it is replaced; layers fwe already has are not
downloaded again, and `fwe.toml`, `state` and `logs` stay. An unchanged
image leaves the root as it is. A root with no record of its image (an
earlier `fwe`'s) is replaced whole; any other directory with files is
refused.

## Running programs

- **A program built for Linux on arm64** (an ELF file) runs directly:
  `fwe ./program`. A statically linked one needs nothing more; a
  dynamically linked one needs its dynamic linker and libraries, so it
  MUST run in a root of the distribution it was built for, copied into
  it.
- **Threads, processes, signals, pipes, sockets, terminals and job
  control** behave as on Linux; `fork`, `exec` and `wait` make real Mac
  processes, one `fwe` for each Linux process.
- **Programs that make code as they run** (the JIT compilers of Node.js,
  Java, LuaJIT, Racket, Guile) run natively too ([jit.md](jit.md)).
- **Page size:** a program sees the Mac's 16 KiB pages, as on Linux on
  Apple Silicon, unless it was linked for 4 KiB pages (its segments
  aligned to less, as with `-z max-page-size=4096`): then it gets 4 KiB
  pages, natively ([4 KiB pages](linux-on-macos.md#4-kib-pages)).
- **Daemons:** one that detaches outlives the `fwe` command that started
  it, as on Linux. No Linux init or service manager runs; to keep a Linux
  daemon running as a macOS service, a `launchd` job runs `fwe` with the
  daemon in the foreground
  ([init, orphans and daemons](linux-on-macos.md#init-orphans-and-daemons)).
- **Networking** uses the Mac's: a server listening on a port is
  reachable from the Mac on that port, and outgoing connections go out as
  the Mac's do.
- **Files** outside the userland's root are out of the program's reach.
  Without `-r` or `--root`, the program sees the Mac's filesystem as its
  own.

### Programs linked below 4 GiB

macOS keeps the lowest 4 GiB of a process's address space for itself. A
program linked to load there (a non-PIE executable, such as Debian's
Python, GCC, clang and Go, or Alpine's SBCL) runs in a small VM instead,
through Hypervisor.framework. `fwe` chooses the VM by itself, and
`fwe --strace` says why. A static program linked there with its
relocations kept (`-Wl,--emit-relocs`) runs natively, moved above 4 GiB.

For the VM, `fwe` MUST be signed with the hypervisor entitlement
(Homebrew's and the releases' are) and run on a Mac that offers the
hypervisor (`sysctl kern.hv_support` prints `1`); otherwise `fwe` says
the program needs the hypervisor backend and exits with status 126. A
program linked for 4 KiB pages below 4 GiB runs in the VM too. `fwe
--vm` runs every program in the VM, whose pages are 4 KiB: for programs
that share memory at any 4 KiB offset (upstream gVisor), which 4 KiB
pages natively refuse, and for Alpine's Wine, which needs memory below
4 GiB ([Windows programs](#windows-programs)). CI's machines offer no
hypervisor, so CI tests the VM backend only on a software stand-in for
Hypervisor.framework.

### Programs in gVisor

`fwe --gvisor` runs a program in [gVisor](https://gvisor.dev), Google's
Linux kernel in user space, as a container runtime's sandbox does
(`runsc do`, its Sentry on the systrap platform). A userland's program
runs as its session finds it, with the session's environment
(`--root` takes a path in the root, with fwe's environment):

<!-- ci: gvisor -->
```sh
fwe --gvisor -r ~/alpine "uname -r; dmesg | head -1 | sed 's/^\[[^]]*\] //'"
```

```text
4.19.0-gvisor
Starting gVisor...
```

- **Which gVisor:** upstream gVisor runs on 4 KiB pages only, and `fwe`
  runs programs on 16 KiB pages, as Linux on Apple Silicon does, so
  natively `--gvisor` runs fwe's 16 KiB port of it
  (`tools/gvisor/asahi-16k.patch`), and with `--vm` (4 KiB pages)
  upstream gVisor. `--runsc` asks for upstream (with `--vm` only),
  `--runsc-patched` for the port (natively or with `--vm`).
- **Where it comes from:** `fwe` fetches the build the first time from
  its own version's release page, checked against the SHA-256s the
  release lists, into `~/Library/Caches/fwe/gvisor`, with gVisor's
  license (Apache 2.0), those of the Go modules built into it
  (`licenses/`) and a `NOTICE` of what was built from what. A build of
  `fwe` whose version has no release MUST be given builds made by
  `tools/gvisor/build.py` (`upstream/` and `asahi-16k/` in one
  directory) through `FWE_GVISOR`.
- **The root:** runsc is a Go PIE whose dynamic linker is musl's
  (`/lib/ld-musl-aarch64.so.1`): an Alpine root has it, and `--gvisor`
  refuses a root without it. runsc runs as the root's root user, with
  gVisor's cgroups, its state in the root's `/var/run/runsc`.
- **Network:** none but loopback, unless `--gvisor-network=host` gives
  the sandbox the Mac's, through fwe's sockets. That is runsc's rootless
  mode (`runsc --rootless`), in which `runsc do` shares its caller's
  network and the sandbox runs as `nobody` in a user namespace of its
  own.
- **gVisor's own network stack** (`sandbox`) is refused: it sends the
  sandbox's packets on a veth end through a packet socket (`AF_PACKET`),
  which fwe has none of. runsc run as root in a root, `runsc
  --network=host do`, makes its veth pair, namespace and NAT rules as on
  Linux, and its sandbox uses that namespace's sockets.
- **Debugging:** `--runsc-debug-log=DIR` has runsc write its debug log, a
  file per process, into `DIR`, a directory in the root.

For containers, runsc is Podman's runtime as on Linux
([Containers](#containers)): installed in the root with its `gvisor-bin`
beside it and named in its `containers.conf`. The 16 KiB port, from
`fwe`'s cache after a `--gvisor` run (or from `FWE_GVISOR`'s
`asahi-16k/`), into the Alpine root of the [Podman recipe](#podman):

<!-- not run: it copies the build a --gvisor run fetches from a release, and none is published yet; the runsc 16 KiB job gives Podman the port so -->
```sh
build=~/Library/Caches/fwe/gvisor/"$(fwe --version | cut -d' ' -f2)"/asahi-16k
cp -cpR "$build/runsc" "$build/gvisor-bin" ~/alpine/alpine/usr/local/bin/
printf '[engine.runtimes]\nrunsc = ["/usr/local/bin/runsc"]\n' >> ~/alpine/alpine/etc/containers/containers.conf
```

Then `podman --runtime runsc` runs a container in gVisor, with
`--runtime-flag ignore-cgroups` for a rootless run, as on Linux.

### Windows programs

Windows programs built for ARM64 run natively through fwe's Wine, those
with windows too, and through Alpine's Wine in the VM. fwe's Wine,
fetched into a userland, runs Windows' `cmd`:

<!-- ci: wine -->
```sh
fwe-fetch wine ~/alpine
fwe -r ~/alpine wine cmd /c echo hello
```

```text
hello
```

- **fwe's Wine:** Wine's release with fwe's patch
  (`tools/wine/fwe-low-memory.patch`), which moves Windows' shared user
  data above 4 GiB, where Wine's own code reads it; a program that reads
  it at Windows' address (0x7ffe0000) still runs, each such read taking
  microseconds ([The low 4 GiB](linux-on-macos.md#the-low-4-gib)). It is
  built for musl, so it needs an Alpine root. Console programs need
  nothing more; a program's windows need Alpine's X libraries and a font
  ([below](#programs-with-windows)), its sound `libpulse`, and its
  OpenGL, Vulkan and Direct3D Mesa (`mesa-gl`, `mesa-dri-gallium`,
  `vulkan-loader`), which draws on the Mac's GPU through fwe's Vulkan
  driver.
- **Where it comes from:** `fwe-fetch wine DIR` fetches it from the
  release page of the `fwe` beside it, checked against the SHA-256 the
  release lists, into the root's `/usr/local`, whose `bin/wine` comes
  first on fwe's `PATH`, with Wine's license (LGPL 2.1 or later), a
  `NOTICE` and the patch in `/usr/local/share/doc/fwe-wine`. A fetch
  replaces the last one's files. A build of `fwe` whose version has no
  release MUST be given a build made by `tools/wine/build.py` through
  `FWE_WINE`.
- **Alpine's Wine** maps Windows' shared user data at Windows' address and
  its first thread's block below 2 GiB, memory macOS keeps from every
  arm64 program, so it runs in the VM (`--vm`).

Wine's own Notepad, through fwe's Wine on the display
([below](#programs-with-windows)):

<!-- example: guide-notepad, window "Notepad" -->
```sh
fwe -r ~/alpine apk add -q font-dejavu libxcursor libxi libxinerama libxrandr libxcomposite
fwe-fetch wine ~/alpine
fwe -r ~/alpine -e WINEDLLOVERRIDES=mscoree,mshtml= wine notepad
```

(`WINEDLLOVERRIDES` keeps Wine from offering to install Mono and Gecko,
which a program of Wine's own does not use.)

A program of your own runs as `wine /path/in/the/root/program.exe`.
Wine runs ARM64 programs only: an x86 or x64 one (Total Commander's
builds, for one) needs an x86 emulator Alpine's Wine does not have.
Paint.NET's ARM64 build needs Wine 11.21 or later (fwe's Wine is 12.0,
Alpine 3.24's 11.0), and each of its builds stops working 12 weeks after it is made,
so no pinned copy stays usable.

`fwe-fetch NAME DIR` fetches a Windows program the
[README's examples](../README.md#examples) run (PuTTY, OpenTTD,
Microsoft's File Manager) from its publisher into `DIR/NAME`, checked
against the SHA-256 it pins: a file that does not match is deleted and
the fetch fails. `fwe-fetch --list` names them. Wine's own Minesweeper (`winemine`), WordPad (`wordpad`),
Notepad and file manager (`winefile`) come with it.
`zig cc -target aarch64-windows-gnu` builds such a program from C (CI's
`wine` job runs `guests/windows/winprog.c` this way). Windows programs
draw through Wine's X11 driver and play sound through its PulseAudio
driver, as Linux programs do ([Sound](#sound)).

### Programs with windows

Programs with windows draw on `fwe-display`, fwe's display, installed
beside `fwe` and started by it: each window is a Mac window, taking the
Mac's keyboard and pointer. A program finds it where a Linux session has
its display, with nothing set: Wayland programs on its Wayland socket
(`WAYLAND_DISPLAY` `wayland-0`), X programs on its X server (`DISPLAY`
`:0`), Xwayland, which the display runs in a userland it makes the first
time (`~/Library/Caches/fwe/xwayland`):

<!-- example: guide-xterm, window "xterm", text -->
```sh
fwe -r ~/alpine apk add -q xeyes xterm font-dejavu
fwe -r ~/alpine xterm -fa monospace
```

X11 clients, Tk (tkinter), GTK 3 and 4, Qt, browsers and Wayland
programs draw this way, OpenGL and Vulkan on the Mac's GPU
([The GPU](#the-gpu)).

Without `fwe-display` beside `fwe`, programs draw through an X server on
the Mac: XQuartz (`brew install --cask xquartz`), or any X server
listening on a Unix socket. `fwe` gives a program the display its own
`DISPLAY` names, which XQuartz sets for every program you start once it
is installed; the program sees it as Linux's display `:0` (`:N` for the
Mac's `:N`). XQuartz lets in only clients with its cookie: a program
that brings none is sent with yours, from `~/.Xauthority` (or the file
`XAUTHORITY` names in fwe's environment), as `ssh -X` sends a forwarded
program's. Images go to the server through shared memory (MIT-SHM)
where the server takes it by descriptor (MIT-SHM 1.2, as Xvfb's does).
Wayland programs run in a Weston started in the userland with its X11
back end (`weston --backend=x11`), which draws in a window on the X
server; `--xwayland` adds Xwayland for X11 programs inside it. OpenGL
there is Mesa's software renderer (`LIBGL_ALWAYS_SOFTWARE=1`), which
needs a server with GLX that Mesa can use: Homebrew's Xvfb has no GLX,
and Mesa finds none of XQuartz's GLX configurations usable, so OpenGL
programs draw on one of the userland's own X servers, run by fwe:
Xephyr, which shows its screen in a window on XQuartz, or Xvfb:

<!-- example: guide-xephyr, window "Xephyr" -->
```sh
fwe -r ~/alpine apk add -q xorg-server-xephyr mesa-dri-gallium mesa-demos
fwe -r ~/alpine 'Xephyr :1 -screen 800x600 & until [ -S /tmp/.X11-unix/X1 ]; do sleep 0.1; done
   DISPLAY=:1 LIBGL_ALWAYS_SOFTWARE=1 glxgears; kill $!'
```

### The GPU

Vulkan programs run natively draw on the Mac's GPU through fwe's own
Linux Vulkan driver, which passes each Vulkan command to the Mac's
Vulkan driver: KosmicKrisp (Homebrew's `mesa`, on macOS 26 with an Apple
GPU) where it is installed, otherwise MoltenVK, which Homebrew installs
with `fwe`. fwe puts its driver where a
Linux Vulkan loader looks (`/etc/vulkan/icd.d`), so a program finds the
GPU with nothing set; `FWE_VULKAN_DRIVER`, in fwe's environment (not the
session's), names another driver's manifest. (Alpine's `vulkan-tools`
loads Vulkan's loader as it starts, without depending on it.)

<!-- example: guide-vkcube, window "vkcube" 500x500 -->
```sh
fwe -r ~/alpine apk add -q vulkan-tools vulkan-loader
fwe -r ~/alpine vkcube
```

OpenGL programs use the GPU through Mesa's Zink. A Wayland or X program
on fwe's display finds it with nothing set (Mesa takes Zink for the GPU's
render node, which the display names, and the display's X server offers
DRI3). On another X server an X program needs
`MESA_LOADER_DRIVER_OVERRIDE=zink`, with `LIBGL_KOPPER_DRI2=1` on a server
without DRI3, as Xvfb is.

### Sound

Programs play sound on the Mac's output and record from its input
through `fwe-sound`, fwe's sound server, installed beside `fwe` and
started by it: a PulseAudio server on the output and input devices
chosen in System Settings, following them as they change. A program
finds it where a Linux session has its PulseAudio server, with nothing
set. PulseAudio's
programs play on it directly, ALSA's through ALSA's PulseAudio plugin,
and PipeWire's through a PipeWire daemon in the userland with its
PulseAudio tunnel:

<!-- example: guide-sound, sound -->
```sh
fwe -r ~/debian apt-get install -qq -y pulseaudio-utils alsa-utils libasound2-plugins
fwe -r ~/debian paplay /usr/share/sounds/alsa/Front_Center.wav
fwe -r ~/debian aplay -D pulse /usr/share/sounds/alsa/Front_Center.wav
```

`pactl info` names the server `PulseAudio (on fwe)`; its sink is `fwe`,
the sink's monitor `fwe.monitor` and the input `fwe.input`. The first
program that records from the input makes macOS ask whether the app you
run `fwe` from (your terminal) can use the microphone; until it can, the
input records silence.

PipeWire's tunnel to the server is a module in PipeWire's
configuration, in the session's `~/.config/pipewire/pipewire.conf.d/mac.conf`
(`~/debian/debian/root/.config/...` on the Mac):

```
context.modules = [
  { name = libpipewire-module-fwe-pulse-tunnel
    args = { tunnel.mode = sink, pulse.server.address = "unix:/run/pulse/native",
             pulse.latency = 1000, node.name = mac } }
]
```

The module is fwe's tunnel: PipeWire's own `module-pulse-tunnel`, built
from Debian 13's PipeWire 1.4 with fwe's patch
(`tools/pipewire/fwe-pulse-tunnel.patch`), which `fwe` shows in a Debian
or Ubuntu root's PipeWire module directory. PipeWire's own tunnel, loaded
from the configuration, can make its stream on libpulse's thread while
PipeWire's daemon is still starting, which ends it; fwe's makes its
connection once the daemon runs. `fwe` fetches the module the first time
PipeWire loads it, from its own version's release page, checked against
the SHA-256s the release lists, into `~/Library/Caches/fwe/pipewire`,
with PipeWire's license (MIT) and a `NOTICE` of what was built from what.
A build of `fwe` whose version has no release MUST be given a module
built by `tools/pipewire/build.py` through `FWE_PIPEWIRE`.

The tunnel keeps half its `pulse.latency` at the server and as much of
its own, and fills with silence what the server asks for before it has
it. Its default, 200 ms, leaves gaps when the Mac is busy; a second does
not. A sound's last `pulse.latency` is not played once its program
stops.

Without `fwe-sound` beside `fwe`, programs play through a PulseAudio
server on the Mac (`brew install pulseaudio`, then
`brew services start pulseaudio`): `fwe` hands them the server your own
PulseAudio programs find (its socket in `~/.config/pulse`), or the Unix
socket `PULSE_SERVER` names in fwe's environment, with your cookie
(`~/.config/pulse/cookie`, or `PULSE_COOKIE`).

## Containers

Podman and Docker run in a userland that has them, as root, their
containers made by crun or runc with `overlay` storage, in Linux
namespaces and cgroups of fwe's. Their images, containers and volumes
are files inside the userland's root ([Where containers are
kept](#where-containers-are-kept)).

### Podman

In an Alpine userland:

<!-- tested: podman -->
```sh
fwe -r ~/alpine apk add -q --no-progress podman
cat > ~/alpine/alpine/etc/containers/storage.conf <<'EOF'
[storage]
driver = "overlay"
runroot = "/run/containers/storage"
graphroot = "/var/lib/containers/storage"
EOF
cat > ~/alpine/alpine/etc/containers/containers.conf <<'EOF'
[engine]
cgroup_manager = "cgroupfs"
events_logger = "file"
EOF
fwe -r ~/alpine podman run --rm --network=none docker.io/library/alpine:3.24 \
  sh -c 'echo hello from a container; cat /etc/alpine-release | cut -d. -f1-2'
fwe -r ~/alpine podman info --format '{{.Store.GraphRoot}}'
```

```text
hello from a container
3.24
/var/lib/containers/storage
```

- `cgroup_manager = "cgroupfs"`: there is no systemd to ask.
- `--network=none`: a container on a network takes `nftables` and
  `aardvark-dns` in the root too ([Container networks](#container-networks)).

Each `podman` command is a process of its own, as on Linux: nothing runs
between commands but the containers started detached (`podman run -d`)
and their `conmon`. podman also builds images, pushes and pulls them,
runs pods, and runs rootless as another user of the userland.

### Docker

Docker Engine's daemon, `dockerd`, runs in the userland in the
background, as a service would on Linux, and the `docker` command talks
to it through its socket, `/run/docker.sock`. In an Alpine userland:

<!-- tested: docker -->
```sh
fwe -r ~/alpine apk add -q --no-progress docker
fwe -r ~/alpine 'dockerd --storage-driver=overlay2 >/var/log/dockerd.log 2>&1 &'
until [ -S ~/alpine/alpine/run/docker.sock ]; do sleep 1; done
fwe -r ~/alpine docker run --rm alpine:3.24 sh -c 'echo hello from docker'
fwe -r ~/alpine docker info --format '{{.Driver}} {{.DockerRootDir}}'
fwe -r ~/alpine 'kill $(cat /run/docker.pid)'
while [ -e ~/alpine/alpine/run/docker.pid ]; do sleep 1; done
```

```text
hello from docker
overlay2 /var/lib/docker
```

- The daemon outlives the `fwe` command that started it, and runs until
  it is stopped (the `kill` above, or `fwe -r ~/alpine pkill dockerd`).
  Its log is the userland's `/var/log/dockerd.log`.
- `--storage-driver=overlay2`: Docker's own image store on overlay
  mounts, which fwe makes.
- Containers get Docker's default bridge network, its own `docker
  network`s and Compose's ([Container networks](#container-networks)),
  `docker build` builds with BuildKit, and `docker compose` brings up
  projects, with the `docker-cli-buildx` and `docker-cli-compose`
  packages.

### Where containers are kept

Everything a container engine keeps is in the userland's root, at the
paths it uses on Linux; on the Mac, under the root's directory
(`~/alpine/alpine` for `~/alpine`):

| What | In the userland | On the Mac |
|---|---|---|
| Podman's images, containers and volumes | `/var/lib/containers/storage` | `~/alpine/alpine/var/lib/containers/storage` |
| Podman's, for a user running it rootless | `~/.local/share/containers/storage` (that user's home) | e.g. `~/alpine/alpine/home/user/.local/share/containers/storage` |
| Podman's containers while they run | `/run/containers/storage`, `/run/libpod` | under `~/alpine/alpine/run` |
| Docker's images (`overlay2`), containers, volumes and build cache | `/var/lib/docker` | `~/alpine/alpine/var/lib/docker` |
| Docker's containerd | `/var/lib/docker/containerd`, `/run/docker` | under the two above |

- Each image layer and each container's writable layer is a directory of
  plain files, which fwe stacks as Linux's overlay file system would;
  owners and modes other than your own are in extended attributes, as
  `--pull` keeps them. Their size is what `du -sh` of the directory says.
- They are removed as on Linux (`podman system prune -a`, `docker system
  prune -a`), or with the userland: removing its directory removes them.
- Pulling an image into the userland again (`fwe --pull`) replaces its
  root, and with it everything the engines kept there: a userland whose
  containers matter is not pulled again.

### Container networks

Containers on networks of their own run as on Linux: Docker's bridge
networks and Compose's, Podman's networks and pods, and runsc's own
network as root. Podman's networks take `nftables` and `aardvark-dns` in
the root, and netavark told to use nftables in `containers.conf`:

```toml
[network]
firewall_driver = "nftables"
```

- Each container has its address on a bridge in the root's namespace,
  and containers reach each other by address and by name (Docker's and
  aardvark-dns's resolvers).
- A published port (`-p 127.0.0.1:8080:80`) listens on the Mac, so
  programs on the Mac reach the container through it.
- Connections out leave from the Mac's address, as the network's NAT rule
  (masquerade) gives them.
- A rootless Podman's networks (pasta, slirp4netns) need a TUN device,
  which fwe has none of: rootless containers run with `--network=host` or
  `--network=none`.

## Seeing what a program does

`--strace` traces a program's system calls, apart from what it prints:

<!-- tested: strace -->
```sh
fwe --strace -r ~/alpine echo traced                          # each system call, to standard error
fwe --strace=failures -r ~/alpine echo traced                 # only the calls that fail, and fwe's notes
fwe --strace=failures,execve -r ~/alpine echo traced          # those, and every call named
fwe --strace --strace-file=trace.log -r ~/alpine echo traced  # every process of the run, to a file
```

```text
traced
traced
traced
traced
```

A call `fwe` does not implement fails with `ENOSYS`, as on a Linux kernel
that lacks it, and `--strace` names it.

## What does not work

- **Networking at the packet level:** no packet passes through fwe, so
  there are no packet sockets (`AF_PACKET`), TUN devices or macvlan
  links, and firewall rules see each connection's first packet only
  ([limitations](architecture.md#namespaces-cgroups-and-sandboxing)).
- **io_uring** and **fanotify**: refused, and programs fall back to
  ordinary calls and inotify.
- **Linux's devices and drivers**: no `/dev/kvm`, FUSE or kernel
  modules. The only GPU is fwe's (Vulkan through fwe's driver, OpenGL
  through Mesa's Zink on it). Files live on the Mac's filesystem, so disk filesystems
  (ext4, btrfs) and block devices are not there.
- **Resource limits of cgroups** but the process count: accepted, not
  enforced.
- **A sandbox**: namespaces, seccomp and the rest keep well-behaved
  programs apart, as containers expect, but a program run natively
  shares the `fwe` process and acts as your user; untrusted code SHOULD
  run in a Linux VM ([isolation and security](linux-on-macos.md#isolation-and-security),
  [comparisons](comparisons.md)).
- **ALSA's devices** (`/dev/snd`): ALSA's programs play only through
  ALSA's PulseAudio plugin ([Sound](#sound)).
- **The GPU in the VM**: a program in the VM has no GPU.
- **Geometry shaders** (the Mac's GPU has none): OpenGL 3.2 and later,
  Windows programs that need Direct3D 10 or 11 at feature level 10_0 or
  above, and DXVK and VKD3D-Proton do not run
  ([Wine](linux-on-macos.md#wine)).
- **Programs for other processors** (x86-64, x86 Windows programs): `fwe`
  runs arm64 code only.
- **Raw IP sockets** (`SOCK_RAW`, as `traceroute` and packet tools open
  them): macOS gives them only to its root user, and `fwe` runs as you,
  so they fail with `EPERM`. `ping` needs none: it uses an ICMP datagram
  socket, once `net.ipv4.ping_group_range` admits its group (Linux's
  default admits none). Running `fwe` under `sudo` is not supported: it
  gives raw sockets, but every program would act as the Mac's root, able
  to change any file and the system itself.
- **Chosen process ids** outside a pid namespace of fwe's: there pids are
  the Mac's.
- **More than 8448 open descriptors** in one process.

The full list is in the [roadmap](../ROADMAP.md#not-planned-for-10);
where `fwe` differs from Linux in detail is in the
[architecture's known limitations](architecture.md#known-limitations).

## Troubleshooting

- **`fwe: ... is not a userland`**: the directory given to `-r` holds
  files fwe did not pull (a directory of your own of that name); name a
  new or empty directory, or move the files aside.
- **`fwe: no NAME in the userland's PATH`**: the userland has no such
  program; install it with the userland's package manager, or name it by
  its path in the userland.
- **`fwe: ...: No such file or directory` for a program with `--root`**:
  name it by its path on the Mac (`~/debian/debian/bin/bash`).
- **"needs the hypervisor backend"**: the program is linked below 4 GiB;
  see [Programs linked below 4 GiB](#programs-linked-below-4-gib).
- **A program says a call is not implemented**: run it with
  `--strace=failures` and look for `ENOSYS`; please report it with the
  trace.
- **Name lookups fail in a root**: check its `/etc/resolv.conf`; `--pull`
  wrote the name servers your Mac had when it ran.

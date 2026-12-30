"""fwe's PipeWire tunnel module, `libpipewire-module-fwe-pulse-tunnel.so`:
PipeWire's own `module-pulse-tunnel` from Debian 13's PipeWire source, with
fwe's patch (`fwe-pulse-tunnel.patch`), which fwe shows in a Linux root's
PipeWire module directory (crates/kernel/src/pipewire.rs). Nothing of
PipeWire is kept in fwe's repository.

    python3 tools/pipewire/build.py CACHE ROOTS OUT

The patch:

- the tunnel makes its PulseAudio connection from PipeWire's main loop
  once that runs, not as the module loads: PipeWire's daemon loads its
  configuration's modules before its loop runs, and PipeWire runs what is
  invoked on a loop not yet running in the invoking thread, so a server
  stream ready by then had libpulse's thread make the PipeWire stream,
  alongside the main thread's own use of the same connection (a message
  of one written into the other's: "malformed message footer", the
  tunnel ended);
- what libpulse's thread handed the main loop before it was stopped (a
  stream to make, volumes to set) is dropped once the tunnel is being
  destroyed, or its stream is: it set the volume of a destroyed stream.

The module is built for aarch64 Linux on this machine, by clang and an
ELF linker (`FWE_LLD` names an `ld.lld`; else the Rust toolchain's
`rust-lld`, as `crates/kernel/build.rs` links fwe's Vulkan driver), against
the headers and libraries of Debian's packages
(`guests/debian/fetch/pipewire-dev.txt`, fetched into `CACHE` and unpacked
in `ROOTS`). `OUT` receives the module, PipeWire's license, a `NOTICE` of
what was built from what, and the patch.
"""
import importlib.util
import os
import shutil
import subprocess
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
PATCH = os.path.join(HERE, "fwe-pulse-tunnel.patch")
MODULE = "libpipewire-module-fwe-pulse-tunnel.so"
# Debian 13's PipeWire, the version of the manifest's packages.
VERSION = "1.4.2"
SOURCE = (
    [
        "https://deb.debian.org/debian/pool/main/p/pipewire/pipewire_1.4.2.orig.tar.bz2",
        "https://snapshot.debian.org/archive/debian/20261213T000000Z/pool/main/p/pipewire/"
        "pipewire_1.4.2.orig.tar.bz2",
    ],
    "aa9098001e1bc2f7742140727e19bcd57812b686840923afda2be6c227b88bf0",
)
# What the module is made of, in the source: meson's `pipewire_module_pulse_tunnel`.
FILES = (
    "src/modules/module-pulse-tunnel.c",
    "src/modules/module-protocol-pulse/format.c",
    "src/modules/module-protocol-pulse/format.h",
    "src/modules/module-protocol-pulse/defs.h",
    "COPYING",
)
COMPILED = FILES[:2]
LIB = "usr/lib/aarch64-linux-gnu"

spec = importlib.util.spec_from_file_location("roots", os.path.join(HERE, "..", "bench", "roots.py"))
rootfs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rootfs)


def step(cmd, what, **kw):
    """Run `cmd`; its failure ends the build with what it printed."""
    print(f"== {what}", flush=True)
    r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       errors="replace", **kw)
    if r.returncode != 0:
        sys.exit(f"{what}: exit {r.returncode}\n{r.stdout[-4000:]}\n{r.stderr[-8000:]}")
    return r


def lld():
    """The ELF linker's command."""
    if os.environ.get("FWE_LLD"):
        return [os.environ["FWE_LLD"]]
    out = lambda what: subprocess.run(["rustc", "--print", what], capture_output=True,
                                      text=True, check=True).stdout.strip()
    path = os.path.join(out("sysroot"), "lib/rustlib", out("host-tuple"), "bin/rust-lld")
    if not os.path.exists(path):
        sys.exit(f"{path} is not there: name an ld.lld with FWE_LLD")
    return [path, "-flavor", "gnu"]


def library(root, name):
    """The file a library's development link (`lib<name>.so`) leads to in
    `root`: linked by its file, its soname needed."""
    link = os.path.join(root, LIB, f"lib{name}.so")
    target = os.path.realpath(link)
    if not target.startswith(os.path.realpath(root)) or not os.path.isfile(target):
        sys.exit(f"{link}: no library of the root's ({target})")
    return target


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    cache, roots, out = (os.path.abspath(a) for a in sys.argv[1:])
    sysroot = rootfs.debian_system("pipewire-dev", cache, roots)
    tarball = rootfs.fetch(*SOURCE, cache)
    work = os.path.join(roots, "pipewire-build")
    rootfs.removed(work)
    os.makedirs(work)
    prefix = f"pipewire-{VERSION}/"
    with tarfile.open(tarball) as t:
        for name in FILES:
            member = t.getmember(prefix + name)
            dest = os.path.join(work, name)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with t.extractfile(member) as src, open(dest, "wb") as f:
                shutil.copyfileobj(src, f)
    step(["git", "apply", "-p1", PATCH], "apply fwe-pulse-tunnel.patch", cwd=work)
    with open(os.path.join(work, "config.h"), "w") as f:
        f.write(f'#define PACKAGE_VERSION "{VERSION}"\n')
    # As meson builds PipeWire's modules: C11 with GNU extensions,
    # _GNU_SOURCE, position-independent, symbols hidden but the module's
    # entry (SPA_EXPORT).
    inc = os.path.join(sysroot, "usr/include")
    objects = []
    for source in COMPILED:
        obj = os.path.join(work, os.path.basename(source) + ".o")
        step(["clang", "--target=aarch64-linux-gnu", f"--sysroot={sysroot}", "-std=gnu11",
              "-O2", "-fPIC", "-fvisibility=hidden", "-D_GNU_SOURCE", "-Wall",
              "-mbranch-protection=standard", "-ffile-prefix-map=" + work + "=.",
              f"-I{work}", f"-I{work}/src/modules",
              f"-isystem{inc}/pipewire-0.3", f"-isystem{inc}/spa-0.2",
              f"-isystem{inc}/aarch64-linux-gnu", f"-isystem{inc}",
              "-c", os.path.join(work, source), "-o", obj], f"cc {source}")
        objects.append(obj)
    os.makedirs(out, exist_ok=True)
    module = os.path.join(out, MODULE)
    libs = [library(sysroot, n) for n in ("pipewire-0.3", "pulse")]
    libs += [os.path.join(sysroot, LIB, n) for n in ("libm.so.6", "libc.so.6")]
    step(lld() + ["-shared", "-soname", MODULE, "--hash-style=both", "-z", "now",
                  "-z", "relro", "-z", "defs", "--as-needed", "--build-id=sha1", "-s",
                  "-o", module] + objects + libs, "link " + MODULE)
    shutil.copy(os.path.join(work, "COPYING"), os.path.join(out, "COPYING"))
    shutil.copy(PATCH, os.path.join(out, "fwe-pulse-tunnel.patch"))
    with open(os.path.join(out, "NOTICE"), "w") as f:
        f.write(f"{MODULE}: PipeWire {VERSION}'s module-pulse-tunnel (src/modules/"
                "module-pulse-tunnel.c, module-protocol-pulse/format.c), from Debian's "
                f"source (pipewire_{VERSION}.orig.tar.bz2, SHA-256 {SOURCE[1]}), with "
                "fwe-pulse-tunnel.patch (here). PipeWire is under the MIT License "
                "(COPYING, here).\n")
    print(module)


if __name__ == "__main__":
    main()

"""Wine for fwe's native runs of it: Wine's release source with fwe's patch
(`fwe-low-memory.patch`), built for Alpine Linux on arm64 (musl); nothing
of Wine is kept in fwe's repository.

    python3 tools/wine/build.py CACHE ROOTS OUT

The patch:

- Windows' shared user data (`KUSER_SHARED_DATA`) is mapped above 4 GiB,
  where Wine's own modules (ntdll's Unix side, `win32u`, `kernel32`,
  `kernelbase`) read it through ntdll's export of where it is
  (`__wine_user_shared_data`); a second copy at 0x7ffe0000, which a Windows
  program reads at that address itself, is mapped when the system gives
  memory there (fwe gives it, reached by fault: `crates/kernel/src/lowmem.rs`)
  and left out otherwise, with a warning;
- the preloader reserves nothing below 8 GiB on aarch64, so Wine's own
  memory goes where macOS maps memory for an arm64 program, not below 4 GiB.

The build runs in an Alpine root (`guests/alpine/fetch/wine-build.txt`:
clang 22 with lld, which build Wine's Windows modules too, and flex and
bison) by `chroot`, as root in a privileged container
(tools/in-container.sh), so on arm64 Linux only (CI's runners). `CACHE`
and `ROOTS` are where fetched files and unpacked Alpine roots go, as for
tools/bench/roots.py. `OUT` receives `usr/` as Wine installs itself there
(to be laid over an Alpine root), Wine's license (`COPYING.LIB`,
`LICENSE`), a `NOTICE` of what was built from what, and the patch, as the
LGPL's section 2 asks of a changed library.

Wine is configured for aarch64 alone (no WoW64: 32-bit Windows programs
run in fwe's VM), with its X11 driver, the system's fonts (FreeType,
fontconfig), OpenGL (EGL, GLX), Vulkan and PulseAudio's sound, and
without Wayland, printing or the rest. Its Unix side needs musl, its X11
driver (`winex11.so`) libX11 and libXext, and its sound driver
(`winepulse.so`) libpulse; FreeType, fontconfig, EGL, libGL,
libvulkan and X's other extensions it loads by name when a program needs
them, so a root without them runs console programs still.
"""
import importlib.util
import os
import shlex
import shutil
import subprocess
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
IN_CONTAINER = os.path.normpath(os.path.join(HERE, "..", "in-container.sh"))
PATCH = os.path.join(HERE, "fwe-low-memory.patch")
VERSION = "12.0-rc3"
SOURCE = (
    f"https://dl.winehq.org/wine/source/12.0/wine-{VERSION}.tar.xz",
    "99e8c611ad69ceeabc62862d9bea4b11e8b81d8e3c3f9dcdf503311dfd3b60e5",
)
# What Wine is built without: printing, devices, networks' security and
# the rest a program's windows, drawing and sound do not need.
WITHOUT = (
    "alsa", "capi", "coreaudio", "cups", "dbus", "ffmpeg", "gettext", "gettextpo", "gphoto",
    "gnutls", "gssapi", "gstreamer", "hwloc", "inotify", "krb5", "netapi", "opencl", "oss",
    "pcap", "pcsclite", "sane", "sdl", "udev", "usb", "v4l2", "va", "wayland",
)
# What Wine's own files need beyond musl and one another, each file by name:
# its X11 driver links libX11 and libXext, its sound driver libpulse; every
# other library of the system's it loads by name (dlopen) when it is there.
NEEDS = {"winex11.so": {"libX11.so.6", "libXext.so.6"}, "winepulse.so": {"libpulse.so.0"}}
# The features configure has to find, so a build that lacks one fails here
# rather than giving a Wine without it.
WITH = ("x", "freetype", "fontconfig", "opengl", "vulkan", "pulse")
# The most seconds one step is given: Wine's build takes most of an hour
# on CI's runners.
STEP_LIMIT = 3 * 3600
ENV = ["env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/root"]

spec = importlib.util.spec_from_file_location("roots", os.path.join(HERE, "..", "bench", "roots.py"))
rootfs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rootfs)


def step(cmd, what, **kw):
    """Run `cmd`; its failure, or its running past `STEP_LIMIT`, ends the
    build with what it printed."""
    print(f"== {what}", flush=True)
    try:
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           errors="replace", timeout=STEP_LIMIT, **kw)
    except subprocess.TimeoutExpired as e:
        out, err = (x.decode(errors="replace") if isinstance(x, bytes) else x or ""
                    for x in (e.stdout, e.stderr))
        sys.exit(f"{what}: still running after {STEP_LIMIT} s, ended\n{out[-4000:]}\n"
                 f"{err[-8000:]}")
    if r.returncode != 0:
        sys.exit(f"{what}: exit {r.returncode}\n{r.stdout[-4000:]}\n{r.stderr[-8000:]}")
    return r


def in_root(root, script):
    """The command that runs shell `script` in Alpine root `root`, natively
    by `chroot`, as root in a privileged container (tools/in-container.sh)
    with the root at its own path, its `/dev` and a `/proc` mounted in it in
    the container's mount namespace, so nothing stays mounted."""
    inner = " ".join(shlex.quote(a) for a in ["chroot", root] + ENV + ["/bin/sh", "-c", script])
    mounts = (f"mount --rbind /dev {shlex.quote(root)}/dev && "
              f"mount -t proc proc {shlex.quote(root)}/proc && exec {inner}")
    return [IN_CONTAINER, "-v", root, "--", "sh", "-c", mounts]


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    cache, roots, out = (os.path.abspath(a) for a in sys.argv[1:])
    root = rootfs.alpine_root("wine-build", cache, roots)
    tarball = rootfs.fetch(*SOURCE, cache)
    # The source and the install in the root, at paths of its own; made
    # afresh, as root (the container's) leaves them.
    src, dest = "/tmp/wine-src", "/tmp/wine-out"
    step(in_root(root, f"rm -rf {src} {dest}"), "clear the root's build")
    os.makedirs(os.path.join(root, src.lstrip("/")))
    with tarfile.open(tarball) as t:
        t.extractall(os.path.join(root, src.lstrip("/")), filter="tar")
    tree = f"{src}/wine-{VERSION}"
    step(["patch", "-p1", "-i", PATCH], "apply fwe-low-memory.patch",
         cwd=os.path.join(root, tree.lstrip("/")))
    flags = " ".join([f"--without-{w}" for w in WITHOUT] + [f"--with-{w}" for w in WITH])
    step(in_root(root, f"cd {tree} && CC=clang CXX=clang++ ./configure --prefix=/usr "
                       f"--enable-archs=aarch64 --disable-tests {flags}"), "configure")
    # Wine's Unix modules need ntdll.so (and some each other) by name, with
    # no search path of their own: glibc's loader finds a loaded library by
    # its soname, musl's only by searching its paths, which do not hold
    # Wine's directory. They are linked to look in their own directory,
    # as Wine links them on macOS (`-rpath @loader_path/`). makedep writes
    # the variable's value into each module's rule, so the rules are made
    # again (`make depend`) once it is set.
    step(in_root(root, f"cd {tree} && sed -i \"s/^UNIXLDFLAGS *=.*/& -Wl,-rpath,'\\$\\$ORIGIN'/\" Makefile"
                       " && make depend"
                       " && grep -v '^UNIXLDFLAGS' Makefile | grep -q \"rpath,'\\$\\$ORIGIN'\""),
         "the Unix modules' search path")
    step(in_root(root, f"cd {tree} && make -j$(nproc)"), "make")
    step(in_root(root, f"cd {tree} && make install DESTDIR={dest}"), "make install")
    rootfs.removed(out)
    os.makedirs(out)
    shutil.copytree(os.path.join(root, dest.lstrip("/"), "usr"), os.path.join(out, "usr"),
                    symlinks=True)
    for f in ("COPYING.LIB", "LICENSE"):
        shutil.copy(os.path.join(root, tree.lstrip("/"), f), os.path.join(out, f))
    shutil.copy(PATCH, os.path.join(out, os.path.basename(PATCH)))
    with open(os.path.join(out, "NOTICE"), "w") as f:
        f.write(f"usr/: Wine {VERSION} (https://www.winehq.org), built from its release "
                f"source (wine-{VERSION}.tar.xz, SHA-256 {SOURCE[1]}) with "
                "fwe-low-memory.patch (here), which changes ntdll, win32u, kernel32, "
                "kernelbase and the preloader. Wine is under the GNU Lesser General "
                "Public License 2.1 or later (COPYING.LIB, LICENSE, here).\n")
    # Its Unix side (its modules and programs) needs nothing but musl, its
    # own modules and what `NEEDS` lists; readelf passes over the files
    # that are not ELF.
    needed = step(in_root(root, f"for f in $(find {dest}/usr -type f \\( -name '*.so' -o -path '*/bin/*' \\)); "
                                "do readelf -d \"$f\" 2>/dev/null | "
                                "sed -n \"s|.*NEEDED.*\\[\\(.*\\)\\]|${f##*/} \\1|p\"; done"),
                  "the libraries it needs").stdout.splitlines()
    own = {f for _, _, fs in os.walk(os.path.join(out, "usr")) for f in fs}
    found = {}
    for line in needed:
        name, lib = line.split()
        if lib != "libc.musl-aarch64.so.1" and lib not in own:
            found.setdefault(name, set()).add(lib)
    if found != NEEDS:
        sys.exit(f"Wine's files need {found}, not {NEEDS}")
    # Each module that needs one of Wine's own looks for it in its own
    # directory, where musl's loader finds it.
    unsearched = step(in_root(root, f"for f in $(find {dest}/usr -type f -name '*.so'); do "
                                    "d=$(readelf -d \"$f\" 2>/dev/null); "
                                    "printf '%s\\n' \"$d\" | grep NEEDED | grep -qv 'libc.musl-aarch64.so.1' || continue; "
                                    "printf '%s\\n' \"$d\" | grep -q 'PATH.*\\[\\$ORIGIN\\]' || echo \"$f\"; done"),
                      "the modules' search paths").stdout.split()
    if unsearched:
        sys.exit("Wine modules without $ORIGIN in their search path:\n" + "\n".join(unsearched))
    print(f"built: {sorted(os.listdir(os.path.join(out, 'usr')))}")


if __name__ == "__main__":
    main()

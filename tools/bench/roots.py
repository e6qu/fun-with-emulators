"""Downloads and root filesystems, shared by the benchmarks
(tools/bench/run.py) and the builds of what fwe vendors (tools/wine,
tools/gvisor, tools/pipewire): a file fetched once into a cache and checked
against its SHA-256, and the roots the manifests under guests/alpine/fetch
and guests/debian/fetch list, unpacked as the end-to-end tests make theirs.
Apart from the benchmarks, so a change to them leaves those builds' cache
keys as they are."""

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))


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

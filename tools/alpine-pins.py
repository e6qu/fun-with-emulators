#!/usr/bin/env python3
"""Check the Alpine manifests' pins (guests/alpine/fetch/*.txt) against
the mirror, and update those it has replaced:

    python3 tools/alpine-pins.py            # list the pins the mirror lacks
    python3 tools/alpine-pins.py --update   # repin them

Alpine's mirror (dl-cdn.alpinelinux.org) serves only each package's
latest build in a release, so a pinned build goes when the release
rebuilds it. Each repository's APKINDEX (v3.24/main/aarch64 and the like)
names the build it has now; a pin whose build it no longer lists is
replaced by that build, its SHA-256 computed from the file fetched. Each
new build's dependencies (`D:`) are then looked for among what the
manifest provides (its packages' names and `p:` provides, and the
packages its minirootfs has installed): one missing is reported, to be
added to the manifest. A minirootfs (`releases/`) is never repinned: it
names its own version.
"""
import argparse
import hashlib
import io
import re
import sys
import tarfile
import urllib.request
from pathlib import Path

MIRROR = "https://dl-cdn.alpinelinux.org/alpine/"
FETCH = Path(__file__).resolve().parent.parent / "guests" / "alpine" / "fetch"
APK = re.compile(r"^(?P<name>.+)-(?P<ver>[^-]+-r\d+)\.apk$")


def get(url):
    with urllib.request.urlopen(url, timeout=120) as r:
        return r.read()


def records(text):
    """An APKINDEX's or installed database's records, as field maps."""
    for record in text.split("\n\n"):
        fields = {}
        for line in record.splitlines():
            if len(line) > 2 and line[1] == ":":
                fields[line[0]] = line[2:]
        if "P" in fields:
            yield fields


def index(repo, cache={}):
    """Repository `repo` (`v3.24/main/aarch64`): each package's record, by
    name, as its APKINDEX lists it now."""
    if repo not in cache:
        with tarfile.open(fileobj=io.BytesIO(get(f"{MIRROR}{repo}/APKINDEX.tar.gz"))) as t:
            text = t.extractfile("APKINDEX").read().decode()
        cache[repo] = {r["P"]: r for r in records(text)}
    return cache[repo]


def minirootfs(path, cache={}):
    """The records of the packages minirootfs `path` has installed."""
    if path not in cache:
        with tarfile.open(fileobj=io.BytesIO(get(MIRROR + path))) as t:
            text = t.extractfile("./lib/apk/db/installed").read().decode()
        cache[path] = list(records(text))
    return cache[path]


def provided(fields):
    """The names a package's record provides: its own, and its `p:` ones
    (without their versions)."""
    names = {fields["P"]}
    names.update(p.split("=")[0] for p in fields.get("p", "").split())
    return names


def missing(deps, provides):
    """The dependencies in `deps` nothing in `provides` meets (a conflict,
    `!name`, is not one)."""
    out = []
    for d in deps:
        if d.startswith("!"):
            continue
        name = re.split(r"[<>=~]", d, maxsplit=1)[0]
        if name not in provides:
            out.append(d)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--update", action="store_true", help="repin what the mirror replaced")
    args = ap.parse_args()
    stale = 0
    for manifest in sorted(FETCH.glob("*.txt")):
        lines = manifest.read_text().splitlines(keepends=True)
        pins = []
        for i, line in enumerate(lines):
            if line.startswith("#") or not line.strip():
                continue
            path, _ = line.split()
            pins.append((i, path))
        provides, renewed = set(), []
        for i, path in pins:
            repo, _, file = path.rpartition("/")
            if "/releases/" in path:
                for fields in minirootfs(path):
                    provides |= provided(fields)
                continue
            m = APK.match(file)
            now = index(repo).get(m["name"]) if m else None
            if now is None:
                print(f"{manifest.name}: {path} is gone from {repo}")
                stale += 1
                continue
            provides |= provided(now)
            if now["V"] == m["ver"]:
                continue
            stale += 1
            print(f"{manifest.name}: {m['name']} {m['ver']} -> {now['V']}")
            if args.update:
                new = f"{repo}/{m['name']}-{now['V']}.apk"
                lines[i] = f"{new} {hashlib.sha256(get(MIRROR + new)).hexdigest()}\n"
                renewed.append(now)
        for fields in renewed:
            for d in missing(fields.get("D", "").split(), provides):
                print(f"  {manifest.name}: {fields['P']} {fields['V']} needs {d}, not in the manifest")
        if renewed:
            manifest.write_text("".join(lines))
    print(f"{stale} pin(s) the mirror no longer has" + (", repinned" if args.update else ""))
    return 1 if stale and not args.update else 0


if __name__ == "__main__":
    sys.exit(main())

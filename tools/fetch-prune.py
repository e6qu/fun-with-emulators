#!/usr/bin/env python3
"""Remove from a fetch cache (target/fetched-packages, as CI restores it)
the packages no manifest names any more:

    python3 tools/fetch-prune.py target/fetched-packages

CI's cache of fetched packages is restored from the newest earlier one
when the manifests change, so a package a mirror has since replaced is
still there to test with; this keeps that cache from growing with every
build the manifests have moved past. Only packages (`.apk`, `.deb`) and
downloads left unfinished (`.part`) are removed: the other files a test
fetches (applications' archives, sources) are named by the tests.
"""
import sys
from pathlib import Path

GUESTS = Path(__file__).resolve().parent.parent / "guests"


def named():
    """The cache names of every file the manifests list (as the tests name
    them: an Alpine file with `alpine-` before it)."""
    names = set()
    for manifest in GUESTS.glob("*/fetch/*.txt"):
        prefix = "alpine-" if manifest.parent.parent.name == "alpine" else ""
        for line in manifest.read_text().splitlines():
            if line.startswith("#") or not line.strip():
                continue
            names.add(prefix + line.split()[0].rsplit("/", 1)[-1])
    return names


def main(cache):
    keep = named()
    gone = 0
    if not Path(cache).is_dir():
        return
    for f in Path(cache).iterdir():
        if f.name.endswith(".part") or f.suffix in (".apk", ".deb") and f.name not in keep:
            f.unlink()
            gone += 1
    print(f"{gone} file(s) no manifest names removed from {cache}")


if __name__ == "__main__":
    main(sys.argv[1])

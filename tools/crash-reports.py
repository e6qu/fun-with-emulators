#!/usr/bin/env python3
"""Where fwe itself crashed: the macOS crash reports given (fwe*.ips), the
newest first, each with its faulting thread's registers and frames, but
those of a process that ended itself with the guest's fatal signal (one
line each: the guest's, not fwe's). At most ten are shown whole.

    python3 tools/crash-reports.py ~/Library/Logs/DiagnosticReports/fwe*.ips
"""
import json
import os
import sys


def main(paths):
    shown = 0
    for f in sorted(paths, key=os.path.getmtime, reverse=True):
        try:
            r = json.loads(open(f).read().split("\n", 1)[1])
        except (OSError, ValueError, IndexError):
            continue
        imgs, th = r["usedImages"], r["threads"][r["faultingThread"]]
        frames = [(imgs[fr["imageIndex"]].get("name"), fr.get("symbol"), fr.get("imageOffset", 0))
                  for fr in th["frames"]]
        ex = r.get("exception", {})
        if any(s and "kill_self" in s for _, s, _ in frames):
            print(f"{f}: {ex.get('signal')}, the guest's (kill_self)")
            continue
        if shown == 10:
            continue
        shown += 1
        print(f"=== {f} (parent {r.get('parentProc')} {r.get('parentPid')})")
        print(ex, r.get("termination", {}).get("indicator"))
        print("state", {k: v for k, v in th.get("threadState", {}).items()
                        if k in ("pc", "lr", "sp", "far", "esr", "x")})
        for name, sym, off in frames[:25]:
            print(name, sym, hex(off))


if __name__ == "__main__":
    main([p for p in sys.argv[1:] if os.path.exists(p)])

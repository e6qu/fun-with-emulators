#!/usr/bin/env python3
"""Where fwe itself crashed: the macOS crash reports given (fwe*.ips),
newest first, each with its faulting thread's registers and frames. A
process that ended itself with the guest's fatal signal gets one line (the
crash is the guest's, not fwe's); one that fwe ended of the guest's
fault, the note fwe left in it (`asi`, crates/native/src/crashinfo.rs):
the fault as Linux logs it and where the guest's frames are. At most ten
of fwe's own are shown whole.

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
        # fwe's own note only: the host's libraries leave theirs too (a fork
        # child's "crashed on child side of fork pre-exec"), whatever crashed.
        exe = os.path.basename(r.get("procPath", "fwe"))
        asi = r.get("asi", {})
        note = "\n".join(line for name, lines in asi.items() if name == exe for line in lines)
        others = "; ".join(line for name, lines in asi.items() if name != exe for line in lines)
        if any(s and "kill_self" in s for _, s, _ in frames):
            print(f"{f}: {ex.get('signal')}, the guest's (kill_self)")
            continue
        if note:
            # The guest's own fault, which fwe ended the process of.
            print(f"{f}: {ex.get('signal')}, the guest's fault (parent {r.get('parentProc')} "
                  f"{r.get('parentPid')}):\n  " + note.replace("\n", "\n  "))
            continue
        if shown == 10:
            continue
        shown += 1
        print(f"=== {f} (parent {r.get('parentProc')} {r.get('parentPid')})"
              + (f", the host's note: {others}" if others else ""))
        print(ex, r.get("termination", {}).get("indicator"))
        print("state", {k: v for k, v in th.get("threadState", {}).items()
                        if k in ("pc", "lr", "sp", "far", "esr", "x")})
        for name, sym, off in frames[:25]:
            print(name, sym, hex(off))


if __name__ == "__main__":
    main([p for p in sys.argv[1:] if os.path.exists(p)])

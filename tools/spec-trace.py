#!/usr/bin/env python3
"""The steps of a TLA+ spec that a run of fwe took, as a module for TLC.

    tools/spec-trace.py TRACE SPEC

TRACE is a trace file of a run (`--strace-file`), whose lines
`[fwe PID] TIME tTID spec SPEC STEP NAME=N ...` are steps of verify/tla's
SPEC.tla (`fwe_kernel::trace::spec_step`). Printed: module SPECLog, whose
`Log` holds each thread's steps (a thread is a process's pid and its tid),
in the order the thread took them, each a record of the step's name (`k`)
and its numbers. Threads are numbered from 1 as they first appear. The
order between threads is not taken from the file (lines of two threads
are written in the order their writes land, not their steps): TLC finds an
order in which they make a behaviour of the spec, or none
(verify/tla/trace/SPECTrace.tla). No steps of SPEC is an error.
"""
import re
import sys

LINE = re.compile(r"^\[fwe (\d+)\] \S+ t(-?\d+) spec (\w+) (\w+)((?: \w+=-?\d+)*)\s*$")


def main(path, spec):
    threads = {}
    for line in open(path, errors="replace"):
        m = LINE.match(line)
        if not m or m.group(3) != spec:
            continue
        fields = [("k", f'"{m.group(4)}"')]
        for f in m.group(5).split():
            name, value = f.split("=")
            fields.append((name, value))
        record = "[" + ", ".join(f"{n} |-> {v}" for n, v in fields) + "]"
        threads.setdefault((m.group(1), m.group(2)), []).append(record)
    if not threads:
        sys.exit(f"{path}: no step of {spec}")
    steps = sum(len(t) for t in threads.values())
    out = [f"---- MODULE {spec}Log ----",
           f"(* {steps} steps of {spec} by {len(threads)} threads, from {path.split('/')[-1]} *)",
           "Log == <<"]
    seqs = []
    for (pid, tid), recs in threads.items():
        seqs.append(f"  (* fwe {pid}, thread {tid} *)\n  <<\n    " + ",\n    ".join(recs) + "\n  >>")
    out.append(",\n".join(seqs))
    out.append(">>")
    out.append("====")
    print("\n".join(out))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])

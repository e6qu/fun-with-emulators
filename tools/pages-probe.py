#!/usr/bin/env python3
"""What a program's memory calls ask of 4 KiB pages on 16 KiB host pages.

Reads fwe's traces (`fwe --strace --strace-file=...`, every call) of a run
whose pages are 4 KiB (in the VM), replays each process's mmap, mprotect,
munmap, mremap and brk at 4 KiB granularity (a fork child starting from its
parent's, an execve from nothing), and reports:

- the calls whose address, length or file offset is not a multiple of
  16 KiB, by call;
- the 16 KiB host pages whose 4 KiB parts differ: in protection, in what
  backs them (anonymous, or a file at an offset that does not run on from
  the part before), or mapped beside unmapped parts; the most at once in a
  process, and how many distinct ones a process had in all;
- of those, the ones whose parts differ only in protection, and the ones
  where one part is writable and another is not.

    tools/pages-probe.py TRACE...
"""

import re
import sys
from collections import Counter, defaultdict

PAGE = 4096
HOST = 16384
LINE = re.compile(r"^\[fwe (\d+)\] (\w+)\((.*)\) = (.*)$")
MAP_FIXED = 0x10
MAP_ANONYMOUS = 0x20
PROT_WRITE = 2


def ints(args):
    out = []
    for a in args.split(", "):
        a = a.strip()
        try:
            out.append(int(a, 0))
        except ValueError:
            out.append(None)
    return out


def result(text):
    text = text.strip().split()[0]
    try:
        v = int(text, 0)
    except ValueError:
        return None
    return None if v < 0 else v


class Space:
    """A process's 4 KiB pages: page number -> (protection, backing), the
    backing ("anon", None) or ("file", fd's mapping id, page offset)."""

    def __init__(self, pages=None):
        self.pages = dict(pages or {})

    def map(self, addr, length, prot, backing):
        for i in range(length // PAGE):
            b = backing if backing[0] == "anon" else (backing[0], backing[1], backing[2] + i)
            self.pages[addr // PAGE + i] = (prot, b)

    def unmap(self, addr, length):
        for i in range(length // PAGE):
            self.pages.pop(addr // PAGE + i, None)

    def protect(self, addr, length, prot):
        for i in range(length // PAGE):
            p = addr // PAGE + i
            if p in self.pages:
                self.pages[p] = (prot, self.pages[p][1])

    def mixed(self):
        """The host pages whose parts differ, each with how: (protection
        only, a writable part beside one that is not)."""
        hosts = defaultdict(list)
        for p in self.pages:
            hosts[p // (HOST // PAGE)].append(p)
        out = {}
        per = HOST // PAGE
        for h, ps in hosts.items():
            parts = [self.pages.get(h * per + k) for k in range(per)]
            present = [x for x in parts if x is not None]
            if len(present) == per:
                prots = {x[0] for x in present}
                kinds = {x[1][0] for x in present}
                runs = True
                if kinds == {"file"}:
                    ids = {x[1][1] for x in present}
                    offs = [x[1][2] for x in present]
                    runs = len(ids) == 1 and all(b == a + 1 for a, b in zip(offs, offs[1:]))
                same_backing = len(kinds) == 1 and runs
                if len(prots) == 1 and same_backing:
                    continue
                only_prot = same_backing
            else:
                prots = {x[0] for x in present}
                only_prot = False
            writes = {bool(p & PROT_WRITE) for p in prots}
            out[h] = (only_prot, len(writes) > 1)
        return out


def main(paths):
    spaces = {}
    odd = Counter()
    calls = Counter()
    peak = defaultdict(int)
    seen = defaultdict(set)
    only_prot = defaultdict(set)
    write_mix = defaultdict(set)
    files = {}
    next_file = [0]

    def space(pid):
        return spaces.setdefault(pid, Space())

    def file_id(pid, fd):
        # Each mapping of a descriptor its own file: offsets compare
        # within one mapping's call.
        next_file[0] += 1
        return (pid, fd, next_file[0])

    def look(pid):
        m = space(pid).mixed()
        peak[pid] = max(peak[pid], len(m))
        for h, (prot_only, write) in m.items():
            seen[pid].add(h)
            if prot_only:
                only_prot[pid].add(h)
            if write:
                write_mix[pid].add(h)

    for path in paths:
        with open(path, errors="replace") as f:
            for line in f:
                m = LINE.match(line.rstrip("\n"))
                if not m:
                    continue
                pid, call, args, ret = int(m[1]), m[2], m[3], m[4]
                a = ints(args)
                r = result(ret)
                if call in ("clone", "clone3", "fork", "vfork") and r:
                    spaces[r] = Space(space(pid).pages)
                    continue
                if call == "execve" and ret.strip().startswith("0"):
                    spaces[pid] = Space()
                    continue
                if r is None and call != "munmap":
                    continue
                if call == "mmap" and len(a) >= 6 and r is not None:
                    addr, length, prot, flags, fd, off = a[:6]
                    length = -(-length // PAGE) * PAGE
                    calls["mmap"] += 1
                    if r % HOST or length % HOST or (not flags & MAP_ANONYMOUS and off % HOST):
                        odd["mmap"] += 1
                        if flags & MAP_FIXED:
                            odd["mmap fixed"] += 1
                        if not flags & MAP_ANONYMOUS and off % HOST:
                            odd["mmap file offset"] += 1
                    backing = ("anon", None) if flags & MAP_ANONYMOUS or fd == 0xffffffffffffffff \
                        else ("file", file_id(pid, fd), off // PAGE)
                    space(pid).map(r, length, prot, backing)
                elif call == "munmap" and len(a) >= 2 and ret.strip().startswith("0"):
                    addr, length = a[:2]
                    length = -(-length // PAGE) * PAGE
                    calls["munmap"] += 1
                    if addr % HOST or length % HOST:
                        odd["munmap"] += 1
                    space(pid).unmap(addr, length)
                elif call == "mprotect" and len(a) >= 3 and ret.strip().startswith("0"):
                    addr, length, prot = a[:3]
                    length = -(-length // PAGE) * PAGE
                    calls["mprotect"] += 1
                    if addr % HOST or length % HOST:
                        odd["mprotect"] += 1
                    space(pid).protect(addr, length, prot)
                elif call == "mremap" and len(a) >= 3 and r is not None:
                    old, old_len, new_len = a[:3]
                    calls["mremap"] += 1
                    if old % HOST or old_len % HOST or new_len % HOST or r % HOST:
                        odd["mremap"] += 1
                    s = space(pid)
                    keep = [s.pages.get(old // PAGE + i) for i in range(old_len // PAGE)]
                    s.unmap(old, -(-old_len // PAGE) * PAGE)
                    for i, x in enumerate(keep[: new_len // PAGE]):
                        if x:
                            s.pages[r // PAGE + i] = x
                    for i in range(len(keep), new_len // PAGE):
                        s.pages[r // PAGE + i] = (keep[-1][0] if keep and keep[-1] else 3, ("anon", None))
                else:
                    continue
                look(pid)

    print("calls:", ", ".join(f"{k} {v}" for k, v in sorted(calls.items())))
    print("not at 16 KiB:", ", ".join(f"{k} {v}" for k, v in sorted(odd.items())) or "none")
    total = sum(len(s) for s in seen.values())
    print(f"host pages whose 4 KiB parts differ: {total} in {len(seen)} of {len(spaces)} processes")
    print(f"  differing only in protection: {sum(len(s) for s in only_prot.values())}")
    print(f"  a writable part beside one that is not: {sum(len(s) for s in write_mix.values())}")
    worst = sorted(seen, key=lambda p: -len(seen[p]))[:10]
    for pid in worst:
        print(f"  process {pid}: {len(seen[pid])} in all, {peak[pid]} at once, "
              f"{len(only_prot[pid])} protection only, {len(write_mix[pid])} write-mixed")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1:])

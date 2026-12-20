#!/usr/bin/env python3
"""Check that every `unsafe` block and `unsafe impl` of the workspace's
crates carries a classified safety comment.

Each one MUST have a `// SAFETY: [class] ...` comment directly above it
(or above the statement it is part of, as clippy's
`undocumented_unsafe_blocks` accepts), whose class is one of:

- `ffi`: a host or foreign call; the comment states the contract kept.
- `ptr`: raw pointers into fwe's own memory (`from_raw_parts`, pointer
  reads and writes, `transmute`).
- `guest`: the guest's memory.
- `shared`: memory shared with other processes, the host kernel or
  signal handlers.
- `asm`: inline assembly, or machine code fwe writes and runs.
- `speed`: an unchecked form where the checked one costs, tagged
  `[speed: BENCHMARK]` with the benchmark that shows the cost.

A block holding `asm!`, `naked_asm!` or `global_asm!` MUST be tagged
`asm`, and a block tagged `asm` MUST hold one of them or run machine code
fwe made (a `transmute` of an address to a function pointer).

Usage: tools/check-unsafe.py [--counts] [FILE...]
(default: every `.rs` file under `crates/`). Prints each failure as
FILE:LINE: message and exits non-zero on any; `--counts` prints how many
of each class there are.
"""

import pathlib
import re
import sys

CLASSES = ("ffi", "ptr", "guest", "shared", "asm", "speed")
TAG = re.compile(r"SAFETY:\s*\[([a-z]+)(?::\s*([^\]]*))?\]")
ASM = re.compile(r"\b(?:asm|naked_asm|global_asm)!")
# A function pointer made of an address: `transmute::<_, fn(..)>(at)`, or
# `let f: fn(..) = transmute(at)`.
MACHINE_CODE = re.compile(r"\btransmute\b[^;]*?\bfn\s*\(|\bfn\s*\([^;]*?=\s*(?:std::mem::)?transmute\b")


def mask(text):
    """The text with comments and the insides of string and character
    literals blanked (newlines kept, so offsets and lines stay), and the
    comments as (start, end) spans."""
    out = list(text)
    comments = []
    i = 0
    n = len(text)

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            comments.append((i, j))
            blank(i, j)
            i = j
        elif text.startswith("/*", i):
            depth = 0
            j = i
            while j < n:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                    if depth == 0:
                        break
                else:
                    j += 1
            comments.append((i, j))
            blank(i, j)
            i = j
        elif c in "rbc" and re.match(r"(?:br|cr|r)#*\"", text[i:i + 300]) and not (
            i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_")
        ):
            m = re.match(r"(?:br|cr|r)(#*)\"", text[i:])
            hashes = m.group(1)
            start = i + m.end()
            end = text.find('"' + hashes, start)
            end = n if end < 0 else end
            blank(start, end)
            i = end + 1 + len(hashes)
        elif c == '"' or (
            c in "bc"
            and text.startswith('"', i + 1)
            and not (i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_"))
        ):
            j = i + (1 if c == '"' else 2)
            start = j
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            blank(start, j)
            i = j + 1
        elif c == "'":
            # A character literal, or a lifetime / label.
            if text.startswith("\\", i + 1):
                j = i + 2
                while j < n and text[j] != "'":
                    j += 1
                blank(i + 1, j)
                i = j + 1
            elif i + 2 < n and text[i + 2] == "'":
                blank(i + 1, i + 2)
                i += 3
            elif i + 1 < n and ord(text[i + 1]) > 127:
                j = text.find("'", i + 1)
                blank(i + 1, j)
                i = j + 1
            else:
                i += 1
        else:
            i += 1
    return "".join(out), comments


UNSAFE = re.compile(r"\bunsafe\b")


def find_unsafe(masked):
    """(kind, start, open, close) of each `unsafe` block ("block": the
    offsets of `unsafe`, its `{` and its `}`) and `unsafe impl` ("impl")."""
    found = []
    for m in UNSAFE.finditer(masked):
        k = m.end()
        while k < len(masked) and masked[k] in " \t\n":
            k += 1
        if masked.startswith("{", k):
            depth = 0
            j = k
            while j < len(masked):
                if masked[j] == "{":
                    depth += 1
                elif masked[j] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            found.append(("block", m.start(), k, j))
        elif re.match(r"impl\b", masked[k:k + 5]):
            found.append(("impl", m.start(), k, k))
    return found


class Source:
    def __init__(self, path, text):
        self.path = path
        self.text = text
        self.masked, self.comments = mask(text)
        self.line_starts = [0]
        for k, ch in enumerate(text):
            if ch == "\n":
                self.line_starts.append(k + 1)
        self.lines = text.split("\n")
        self.mlines = self.masked.split("\n")
        # Per line: the line comment it holds, if it is nothing else.
        self.comment_only = {}
        for a, b in self.comments:
            ln = self.line_of(a)
            if self.mlines[ln].strip() == "" and self.text[a:a + 2] == "//":
                self.comment_only[ln] = self.text[a:b]
        # Per line: a trailing line comment after code.
        self.trailing = {}
        for a, b in self.comments:
            ln = self.line_of(a)
            if self.mlines[ln].strip() != "" and self.text[a:a + 2] == "//":
                self.trailing[ln] = self.text[a:b]

    def line_of(self, off):
        lo, hi = 0, len(self.line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.line_starts[mid] <= off:
                lo = mid
            else:
                hi = mid - 1
        return lo

    def comment_run_above(self, ln):
        """The (first, last) lines of the run of line comments right
        above line `ln` (attributes between are skipped), or None."""
        k = ln - 1
        while k >= 0 and self.mlines[k].strip().startswith("#[") and k not in self.comment_only:
            k -= 1
        if k < 0 or k not in self.comment_only:
            return None
        last = k
        while k - 1 >= 0 and (k - 1) in self.comment_only:
            k -= 1
        return (k, last)

    def safety_comment(self, start):
        """The text of the safety comment that serves the `unsafe` at
        offset `start`, and its first line, or (None, None).

        It is the run of line comments directly above the line of
        `unsafe`, or above the start of the statement that line
        continues, from its `SAFETY:` line on; or a `// SAFETY:` comment
        that ends the line before, or that is on the line of `unsafe`.
        """
        ln = self.line_of(start)
        if ln in self.trailing and "SAFETY:" in self.trailing[ln]:
            return self.trailing[ln], ln
        k = ln
        for _ in range(8):
            run = self.comment_run_above(k)
            if run is not None:
                first, last = run
                for s in range(first, last + 1):
                    if "SAFETY:" in self.comment_only[s]:
                        body = "\n".join(self.comment_only[t] for t in range(s, last + 1))
                        return body, s
                return None, None
            if k - 1 in self.trailing and "SAFETY:" in self.trailing[k - 1]:
                return self.trailing[k - 1], k - 1
            prev = self.mlines[k - 1].rstrip() if k > 0 else ""
            if prev == "" or prev.endswith((";", "}", "{")):
                return None, None
            k -= 1
        return None, None


def rust_files(args):
    if args:
        return [pathlib.Path(a) for a in args]
    return sorted(p for p in pathlib.Path("crates").rglob("*.rs") if "target" not in p.parts)


def check(paths):
    failures = []
    counts = {c: 0 for c in CLASSES}
    for path in paths:
        src = Source(path, path.read_text())
        for kind, start, open_, close in find_unsafe(src.masked):
            ln = src.line_of(start) + 1
            where = f"{path}:{ln}"
            body, _ = src.safety_comment(start)
            if body is None:
                failures.append(f"{where}: unsafe {kind} without a `// SAFETY: [class]` comment")
                continue
            m = TAG.search(body)
            if m is None:
                failures.append(f"{where}: safety comment without a [class] tag")
                continue
            cls, bench = m.group(1), m.group(2)
            if cls not in CLASSES:
                failures.append(f"{where}: unknown class [{cls}]")
                continue
            counts[cls] += 1
            if kind == "impl":
                continue
            inner = src.masked[open_:close + 1]
            if cls == "speed" and not (bench and bench.strip()):
                failures.append(f"{where}: [speed] without a benchmark: [speed: BENCHMARK]")
            if ASM.search(inner) and cls != "asm":
                failures.append(f"{where}: inline assembly in a block tagged [{cls}], not [asm]")
            if cls == "asm" and not (ASM.search(inner) or MACHINE_CODE.search(inner)):
                failures.append(f"{where}: [asm] block without assembly or machine code")
    return failures, counts


def main():
    args = [a for a in sys.argv[1:] if a != "--counts"]
    failures, counts = check(rust_files(args))
    for f in failures:
        print(f)
    if "--counts" in sys.argv[1:]:
        for c in CLASSES:
            print(f"{c}: {counts[c]}")
        print(f"total: {sum(counts.values())}")
    if failures:
        print(f"{len(failures)} unsafe block(s) or impl(s) fail the check", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

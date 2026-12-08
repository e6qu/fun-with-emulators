#!/usr/bin/env python3
"""The shell blocks of the README and the user guide, and how CI runs them.

Every ```sh block of README.md and docs/user-guide.md is marked, on the
line before it, with how CI runs it as written:

  <!-- example: NAME, ... -->  on fwe's display (`readme_examples`)
  <!-- tested: NAME -->        a recipe whose output follows it
                                (`user_guide_recipes`)
  <!-- ci: NAME -->            a workflow step, which takes it from here:
                                `tools/doc-blocks.py show FILE NAME`
  <!-- not run: REASON -->     not run, for the reason given

  tools/doc-blocks.py check
      fails on a block without a mark, and on a `ci:` block no workflow
      in .github/workflows shows.
  tools/doc-blocks.py show FILE NAME [--output]
      prints block NAME of FILE (with --output, the ```text block after
      it: what it prints).
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCUMENTS = ["README.md", "docs/user-guide.md"]
MARK = re.compile(r"<!-- (example|tested|ci|not run): ([^>]*?) -->$")


def blocks(path):
    """Each ```sh block of document `path`: (line, mark kind, mark text,
    its text, the ```text block after it or None)."""
    lines = (ROOT / path).read_text().split("\n")
    out = []
    i = 0
    while i < len(lines):
        if lines[i].strip() != "```sh":
            i += 1
            continue
        indent = lines[i][: len(lines[i]) - len(lines[i].lstrip())]
        j = i - 1
        while j >= 0 and not lines[j].strip():
            j -= 1
        m = MARK.match(lines[j].strip()) if j >= 0 else None
        end = i + 1
        while lines[end].strip() != "```":
            end += 1
        text = "\n".join(l[len(indent):] for l in lines[i + 1 : end])
        k = end + 1
        while k < len(lines) and not lines[k].strip():
            k += 1
        output = None
        if k < len(lines) and lines[k].strip() == "```text":
            stop = k + 1
            while lines[stop].strip() != "```":
                stop += 1
            output = "\n".join(l[len(indent):] for l in lines[k + 1 : stop])
        out.append((i + 1, m.group(1) if m else None, m.group(2) if m else None, text, output))
        i = end + 1
    return out


def check():
    workflows = "\n".join(p.read_text() for p in (ROOT / ".github/workflows").glob("*.yml"))
    bad = []
    for path in DOCUMENTS:
        for line, kind, mark, _, _ in blocks(path):
            if kind is None:
                bad.append(f"{path}:{line}: a block with no mark of how CI runs it")
            elif kind == "ci" and f"tools/doc-blocks.py show {path} {mark}" not in workflows:
                bad.append(f"{path}:{line}: block {mark}: no workflow runs it")
            elif kind == "not run" and not mark.strip():
                bad.append(f"{path}:{line}: a block not run, with no reason")
    for b in bad:
        print(b, file=sys.stderr)
    return 1 if bad else 0


def show(path, name, output):
    for _, kind, mark, text, after in blocks(path):
        if kind == "ci" and mark == name:
            if output and after is None:
                sys.exit(f"{path}: block {name} shows no output")
            print(after if output else text)
            return 0
    sys.exit(f"{path}: no block marked ci: {name}")


if __name__ == "__main__":
    args = sys.argv[1:]
    if args == ["check"]:
        sys.exit(check())
    if len(args) in (3, 4) and args[0] == "show" and args[3:] in ([], ["--output"]):
        sys.exit(show(args[1], args[2], args[3:] == ["--output"]))
    sys.exit(__doc__)

#!/usr/bin/env python3
"""Check the links between the repository's Markdown files: each relative
link names a file that exists, and each `#anchor` a heading (or an HTML
`id`/`name`) of the file it points into, as GitHub makes heading anchors.

    python3 tools/check-links.py [FILE.md ...]

With no files, every tracked Markdown file but the research notes
(`notes/research`, kept as written). Links to other sites are not
fetched. Exits 1 if any link is broken, listing each.
"""
import os
import re
import subprocess
import sys
from urllib.parse import unquote

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LINK = re.compile(r"(?<!!)\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
REF = re.compile(r"^\s*\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+.*)?$", re.M)
FENCE = re.compile(r"^(```|~~~).*?^\1[ \t]*$", re.M | re.S)
HTML_ID = re.compile(r"<[^>]+\s(?:id|name)=\"([^\"]+)\"")


def slug(heading):
    """GitHub's anchor for a heading's text."""
    text = re.sub(r"<[^>]+>", "", heading)
    # Links and images keep their text; code keeps its content.
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = text.replace("`", "")
    text = text.strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def anchors(path, cache={}):
    if path not in cache:
        text = FENCE.sub("", open(path, encoding="utf-8").read())
        seen, out = {}, set()
        for m in re.finditer(r"^#{1,6}\s+(.*?)\s*#*\s*$", text, re.M):
            s = slug(m.group(1))
            n = seen.get(s, 0)
            seen[s] = n + 1
            out.add(s if n == 0 else f"{s}-{n}")
        out.update(HTML_ID.findall(text))
        cache[path] = out
    return cache[path]


def tracked():
    out = subprocess.run(["git", "ls-files", "*.md"], cwd=ROOT, capture_output=True, text=True,
                         check=True).stdout.split()
    return [f for f in out if not f.startswith("notes/research/")]


def main():
    files = sys.argv[1:] or tracked()
    broken = []
    for f in files:
        path = os.path.join(ROOT, f) if not os.path.isabs(f) else f
        text = FENCE.sub("", open(path, encoding="utf-8").read())
        # Inline code holds no links.
        text = re.sub(r"`[^`\n]*`", "", text)
        targets = LINK.findall(text) + REF.findall(text)
        for t in targets:
            if re.match(r"^[a-z][a-z0-9+.-]*:", t, re.I):
                continue
            file_part, _, anchor = t.partition("#")
            target = path if not file_part else os.path.normpath(
                os.path.join(os.path.dirname(path), unquote(file_part)))
            rel = os.path.relpath(path, ROOT)
            if not os.path.exists(target):
                broken.append(f"{rel}: {t}: no such file")
                continue
            if anchor and target.endswith(".md") and unquote(anchor) not in anchors(target):
                broken.append(f"{rel}: {t}: no such heading")
    for b in broken:
        print(b)
    print(f"{len(files)} files, {len(broken)} broken links")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())

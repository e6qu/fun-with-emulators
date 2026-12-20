#!/usr/bin/env python3
"""What the Lean proofs of verify/lean state and take, for tools/check-lean.sh.

    tools/lean-pins.py check          the proofs' own files take nothing on trust
    tools/lean-pins.py query FILE     write FILE, a Lean file that prints what is pinned
    tools/lean-pins.py answers FILE   Lean's answers to it (FILE) are as pinned

The files a tool wrote from fwe's code (their first line says so: Aeneas's
translation, tools/gen-gate.py's gate) are the code; the rest, with the
model of the instructions in verify/arm/Arm, are the proofs. A proof file MUST NOT declare an axiom, an `opaque`
constant or code Lean's kernel does not check (`implemented_by`, `extern`,
`unsafe`), MUST NOT prove by native evaluation (`native_decide`,
`bv_decide`, `Lean.ofReduceBool`) or turn the kernel's check off
(`debug.skipKernelTC`), and MUST NOT leave a proof unfinished (`sorry`,
`admit`): `check` fails, naming the place, on any of these outside
comments and strings.

A law is a structure a proof file declares with fields that claim
something (not a proposition, which an invariant is, and not data) that a
theorem outside the model files takes as a hypothesis:
what the proofs assume of code they do not see (an index, a pool). Each law
MUST have a model, a definition of a `*Model.lean` file whose type is the
law, so that the laws are shown to hold together: `check` fails on a law
with none. A proposition (a structure `: Prop`: an invariant, or what fwe's
other code or the machine leaves) a theorem takes as a hypothesis MUST be
shown to hold, or to follow, by some theorem that has it but as a
hypothesis: `check` fails on one no theorem does.

`query` writes, for every theorem of a proof file, its statement (`#check`)
and its axioms (`#print axioms`), and for every definition and structure of
a proof file, the definition (`#print`): the proofs' claims and what their
words mean. `answers` takes Lean's answers: every theorem MUST rest on
Lean's own three axioms only (propositional extensionality, choice,
quotient soundness), and the answers MUST be verify/lean/pinned.txt, so
that a change to what is proved, or to what it rests on, is a change of
that file, seen in review; it prints the difference and the file as it
would now be.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LEAN = ROOT / "verify" / "lean"

FORBIDDEN = [
    ("axiom", r"\baxiom\b"),
    ("opaque", r"\bopaque\b"),
    ("implemented_by", r"\bimplemented_by\b"),
    ("extern", r"@\[\s*extern\b|\bextern\s*\""),
    ("unsafe", r"\bunsafe\b"),
    ("native_decide", r"\bnative_decide\b|\bdecide\s*\+native\b"),
    ("bv_decide", r"\bbv_decide\b"),
    ("ofReduceBool", r"\bofReduceBool\b|\bofReduceNat\b"),
    ("skipKernelTC", r"\bskipKernelTC\b"),
    ("sorry", r"\bsorry\b"),
    ("admit", r"\badmit\b"),
]

MODIFIERS = r"(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|noncomputable|partial|nonrec)\s+)*"
THEOREM = re.compile(r"^" + MODIFIERS + r"(?:theorem|lemma)\s+(\S+)")
DEFINITION = re.compile(r"^" + MODIFIERS + r"(def|abbrev|structure|inductive|class)\s+(\S+)")


def proof_files():
    """The proofs' own files, and the model of the instructions
    (verify/arm/Arm) they are on: not those a tool wrote from fwe's code."""
    files = sorted(LEAN.glob("Fwe/*/*.lean")) + sorted((ROOT / "verify" / "arm").glob("Arm/*.lean"))
    for f in files:
        first = f.read_text().split("\n", 1)[0]
        if "AUTOMATICALLY GENERATED" not in first:
            yield f


def code_only(text):
    """`text` with its comments and strings blanked, lines kept in place."""
    out, i, depth, n = [], 0, 0, len(text)
    while i < n:
        if depth == 0 and text.startswith("--", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif text.startswith("/-", i):
            depth += 1
            out.append("  ")
            i += 2
        elif depth > 0 and text.startswith("-/", i):
            depth -= 1
            out.append("  ")
            i += 2
        elif depth > 0:
            out.append("\n" if text[i] == "\n" else " ")
            i += 1
        elif text[i] == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append('"' + " " * (j - i - 1) + '"')
            i = j + 1
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def declarations(f):
    """(kind, full name, line) of each declaration of `f`, its namespaces
    as the file's `namespace` and `end` lines nest them."""
    spaces, found = [], []
    for no, line in enumerate(code_only(f.read_text()).split("\n"), 1):
        if m := re.match(r"^namespace\s+(\S+)", line):
            spaces.append(m.group(1))
        elif m := re.match(r"^end\s+(\S+)", line):
            if spaces and spaces[-1] == m.group(1):
                spaces.pop()
        elif m := THEOREM.match(line):
            found.append(("theorem", ".".join(spaces + [m.group(1)]), no))
        elif m := DEFINITION.match(line):
            found.append((m.group(1), ".".join(spaces + [m.group(2)]), no))
    return found


def check():
    bad = []
    for f in proof_files():
        rel = f.relative_to(ROOT)
        code = code_only(f.read_text())
        for no, line in enumerate(code.split("\n"), 1):
            for what, pattern in FORBIDDEN:
                if re.search(pattern, line):
                    bad.append(f"{rel}:{no}: {what}")
    # The laws, and the models of them.
    laws = {}
    for f in proof_files():
        if f.name.endswith("Model.lean"):
            continue
        text = f.read_text()
        code = code_only(text)
        for m in re.finditer(r"^structure\s+(\S+)([^\n]*)", code, re.M):
            # Its fields: the indented lines that follow.
            body = re.match(r"(?:\n[ \t]+[^\n]*)*", code[m.end():]).group(0)
            fields = re.findall(r"^\s+\S+\s*:\s*(.*)$", body, re.M)
            claims = any(re.search(r"∀|∃|=|↔|≤|<|¬", t) for t in fields)
            if claims and not re.search(r":\s*Prop\b", m.group(2)):
                laws[m.group(1)] = f
    users = "\n".join(code_only(f.read_text()) for f in proof_files()
                      if not f.name.endswith("Model.lean"))
    models = "\n".join(code_only(f.read_text()) for f in proof_files()
                       if f.name.endswith("Model.lean"))
    for law, f in sorted(laws.items()):
        if not re.search(r"\(\s*\w+\s*:\s*" + re.escape(law) + r"\b", users):
            continue
        if not re.search(r"^(?:noncomputable\s+)?def\s+\S+[^\n]*:\s*" + re.escape(law) + r"\b",
                         models, re.M):
            bad.append(f"{f.relative_to(ROOT)}: law {law} has no model (a definition of a "
                       f"*Model.lean file whose type is {law})")
    # The propositions a theorem takes as a hypothesis: each shown to hold,
    # or to follow, somewhere (in a theorem that has it but as a binder).
    statements = []
    for f in proof_files():
        code = code_only(f.read_text())
        statements += re.findall(r"^" + MODIFIERS + r"(?:theorem|lemma)\s+\S+(.*?):=", code, re.M | re.S)
    props = {}
    for f in proof_files():
        for m in re.finditer(r"^structure\s+(\S+)([^\n]*)", code_only(f.read_text()), re.M):
            if re.search(r":\s*Prop\b", m.group(2)):
                props[m.group(1)] = f
    for name, f in sorted(props.items()):
        word = r"(?<![\w.])" + re.escape(name) + r"\b"
        binder = r"[({]\s*[\w\u0080-\uffff]+\s*:\s*" + re.escape(name) + r"\b"
        used = sum(len(re.findall(binder, t)) for t in statements)
        said = sum(len(re.findall(word, t)) for t in statements)
        if used and said == used:
            bad.append(f"{f.relative_to(ROOT)}: {name} is taken as a hypothesis, and no theorem "
                       f"shows it holds or follows")
    for b in bad:
        print(b)
    if bad:
        print("the proofs take something on trust (above)", file=sys.stderr)
        return 1
    return 0


def query(path):
    lines = ["import Fwe", "set_option format.width 200", "set_option pp.proofs false", ""]
    count = 0
    for f in proof_files():
        rel = f.relative_to(ROOT / "verify")
        for kind, name, _ in declarations(f):
            # A marker each answer follows, which names it.
            lines.append(f'#eval IO.println "=== {rel} {kind} {name}"')
            if kind == "theorem":
                lines.append(f"#check @{name}")
                lines.append(f"#print axioms {name}")
                count += 1
            else:
                lines.append(f"#print {name}")
    pathlib.Path(path).write_text("\n".join(lines) + "\n")
    print(count)
    return 0


STANDARD = {"propext", "Classical.choice", "Quot.sound"}


def answers(raw_path):
    """Lean's answers to the query (`raw_path`, as `lake env lean` printed
    them): every theorem's axioms Lean's own three, and the whole the same
    as verify/lean/pinned.txt."""
    raw = pathlib.Path(raw_path).read_text()
    # (Each message's first line names the file and place it came from.)
    text = re.sub(r"(?m)^\S+\.lean:\d+:\d+:\s*(?:info:\s*)?", "", raw)
    sections = re.split(r"(?m)^=== ", text)
    bad, theorems = [], 0
    for sec in sections[1:]:
        head = sec.split("\n", 1)[0]
        parts = head.split()
        if len(parts) != 3:
            bad.append(f"an answer not of the query: {head}")
            continue
        if parts[1] != "theorem":
            continue
        theorems += 1
        body = " ".join(sec.split())
        if "does not depend on any axioms" in body:
            continue
        m = re.search(r"depends on axioms: \[([^\]]*)\]", body)
        if not m:
            bad.append(f"{parts[2]}: its axioms were not read")
            continue
        beyond = {a.strip() for a in m.group(1).split(",")} - STANDARD
        if beyond:
            bad.append(f"{parts[2]} rests on {', '.join(sorted(beyond))}, beyond Lean's own")
    for b in bad:
        print(b)
    if bad:
        print("a theorem rests on more than Lean's own axioms (above)", file=sys.stderr)
        return 1
    now = "=== " + "=== ".join(sections[1:]) if len(sections) > 1 else ""
    now = "\n".join(line.rstrip() for line in now.strip().split("\n")) + "\n"
    pinned = LEAN / "pinned.txt"
    was = pinned.read_text() if pinned.exists() else ""
    if now != was:
        import difflib
        sys.stdout.writelines(difflib.unified_diff(
            was.splitlines(True), now.splitlines(True), "verify/lean/pinned.txt", "now"))
        print("--- verify/lean/pinned.txt as the proofs now are ---")
        print(now, end="")
        print("--- end ---")
        print("what the proofs state or rest on changed: review the difference and "
              "commit verify/lean/pinned.txt", file=sys.stderr)
        return 1
    print(f"{theorems} theorems, on Lean's own axioms, as pinned")
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "answers":
        sys.exit(answers(sys.argv[2]))
    if sys.argv[1:] == ["check"]:
        sys.exit(check())
    if len(sys.argv) == 3 and sys.argv[1] == "query":
        sys.exit(query(sys.argv[2]))
    sys.exit(__doc__)

"""The A64 assembly fwe's system-call gate is written in, as instructions
of the Lean model of verify/arm/Arm/Model.lean (`Arm.Insn`): for
tools/gen-gate.py and tools/arm-cosim.py.

`insn(text, labels, syms, here)` is the Lean term of one instruction;
`routine(lines, syms)` takes a routine's lines (labels, directives and
instructions) and gives its instructions and where each label is. A form
the model does not have is an error, naming it.
"""
import re

SYS = {"tpidrro_el0": ".tpidrro", "nzcv": ".nzcv", "fpsr": ".fpsr", "fpcr": ".fpcr"}


def reg(r, sp_ok=False):
    """A general register's number: 31 for `sp` (where `sp_ok`) and `xzr`."""
    r = r.strip().lower()
    if r in ("sp",) and sp_ok:
        return 31
    if r in ("xzr", "wzr"):
        return 31
    m = re.fullmatch(r"[xw](\d+)", r)
    if not m or int(m.group(1)) > 30:
        raise ValueError(f"not a general register: {r}")
    return int(m.group(1))


def qreg(r):
    m = re.fullmatch(r"q(\d+)", r.strip().lower())
    if not m or int(m.group(1)) > 31:
        raise ValueError(f"not a SIMD&FP register: {r}")
    return int(m.group(1))


def imm(s):
    s = s.strip()
    if not s.startswith("#"):
        raise ValueError(f"not an immediate: {s}")
    return int(s[1:], 0)


def mem_operand(s):
    """`[Xn|SP, #off]`, `[Xn]` or `[Xn, Xm]`: (base, offset or None, index register or None)."""
    m = re.fullmatch(r"\[\s*(\w+)\s*(?:,\s*([^\]]+))?\]", s.strip())
    if not m:
        raise ValueError(f"not a memory operand: {s}")
    base = reg(m.group(1), sp_ok=True)
    rest = (m.group(2) or "").strip()
    if not rest:
        return base, 0, None
    if rest.startswith("#"):
        return base, imm(rest), None
    return base, None, rest


def split_operands(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def target(label, labels, here):
    """A branch target's place: `Nf`/`Nb` the next/previous local label N."""
    m = re.fullmatch(r"(\d+)([fb])", label)
    if m:
        places = labels.get(m.group(1), [])
        if m.group(2) == "f":
            after = [p for p in places if p > here]
            if after:
                return min(after)
        else:
            before = [p for p in places if p <= here]
            if before:
                return max(before)
        raise ValueError(f"no label for {label}")
    if label in labels:
        return labels[label][0]
    return None


def insn(text, labels, syms, here):
    """The Lean term of instruction `text` at place `here`."""
    op, _, rest = text.strip().partition(" ")
    op = op.lower()
    ops = split_operands(rest)

    def sym(name):
        if name not in syms:
            syms[name] = len(syms)
        return syms[name]

    if op in ("ldr", "str") and len(ops) == 2:
        t = ops[0].lower()
        mm = re.fullmatch(r"\[\s*(\w+)\s*,\s*(\w+)@PAGEOFF\s*\]", ops[1])
        if mm and op == "ldr":
            return f".ldrlo {reg(t)} {reg(mm.group(1), True)} {sym(mm.group(2))}"
        base, off, index = mem_operand(ops[1])
        if index is not None:
            if op != "ldr" or t.startswith("w"):
                raise ValueError(f"not a modeled form: {text}")
            return f".ldrr {reg(t)} {base} {reg(index)}"
        kind = op + ("w" if t.startswith("w") else "")
        return f".{kind} {reg(t)} {base} {off}"
    if op in ("ldp", "stp") and len(ops) == 3:
        base, off, index = mem_operand(ops[2])
        if index is not None:
            raise ValueError(f"not a modeled form: {text}")
        if ops[0].lower().startswith("q"):
            return f".{op}q {qreg(ops[0])} {qreg(ops[1])} {base} {off}"
        return f".{op} {reg(ops[0])} {reg(ops[1])} {base} {off}"
    if op == "mrs":
        return f".mrs {reg(ops[0])} {SYS[ops[1].lower()]}"
    if op == "msr":
        return f".msr {SYS[ops[0].lower()]} {reg(ops[1])}"
    if op == "and":
        return f".andi {reg(ops[0], True)} {reg(ops[1])} {imm(ops[2]):#x}#64"
    if op == "add":
        return f".addi {reg(ops[0], True)} {reg(ops[1], True)} {imm(ops[2])}"
    if op == "mov":
        if ops[1].startswith("#"):
            return f".movz {reg(ops[0])} {imm(ops[1])}"
        if "sp" in (ops[0].lower(), ops[1].lower()):
            return f".addi {reg(ops[0], True)} {reg(ops[1], True)} 0"
        raise ValueError(f"not a modeled form: {text}")
    if op == "cmp":
        if ops[1].startswith("#"):
            return f".cmpi {reg(ops[0], True)} {imm(ops[1])}"
        return f".cmp {reg(ops[0])} {reg(ops[1])}"
    if op == "adrp":
        mm = re.fullmatch(r"(\w+)@PAGE", ops[1])
        if not mm:
            raise ValueError(f"not a modeled form: {text}")
        return f".adrp {reg(ops[0])} {sym(mm.group(1))}"
    if op == "b":
        to = target(ops[0], labels, here)
        return f".b {to}" if to is not None else f".bsym {sym(ops[0])}"
    if op in ("b.eq", "b.ne"):
        return f".bcc .{op[2:]} {target(ops[0], labels, here)}"
    if op == "cbnz":
        return f".cbnz {reg(ops[0])} {target(ops[1], labels, here)}"
    if op == "bl":
        return f".bl {sym(ops[0])}"
    if op == "blr":
        return f".blr {reg(ops[0])}"
    if op == "ret" and not ops:
        return ".ret"
    if op == "brk":
        return f".brk {imm(ops[0])}"
    raise ValueError(f"not a modeled form: {text}")


def routine(lines, syms):
    """A routine's instructions (Lean terms, in order) and its labels'
    places, from its lines: `NAME:` labels, `.directive`s, instructions."""
    labels, body = {}, []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("."):
            continue
        if line.endswith(":"):
            labels.setdefault(line[:-1], []).append(len(body))
            continue
        body.append(line)
    return [insn(t, labels, syms, i) for i, t in enumerate(body)], labels, body

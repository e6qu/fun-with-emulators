#!/usr/bin/env python3
"""Generate crates/abi/src/cpuid.rs: the arm64 ID registers as Linux shows
them to user space, which reads them through an emulated `mrs`
(Documentation/arch/arm64/cpu-feature-registers.rst).

Usage: tools/gen-cpuid.py LINUX_SOURCE_DIR

LINUX_SOURCE_DIR MUST hold Linux's arch/arm64/kernel/cpufeature.c,
arch/arm64/tools/sysreg and arch/arm64/include/uapi/asm/hwcap.h (v6.12 made
the file in the repository). From them come, for each register Linux
emulates (op0 3, op1 0, CRn 0, CRm 2 to 7), its fields as cpufeature.c's
tables give them (position, width, sign, whether user space sees the
hardware's value, and the safe value it sees otherwise), and, from its
`arm64_elf_hwcaps` table, the field and least value each hwcap stands for.
A `FTR_VISIBLE_IF_IS_ENABLED` field is taken as visible, as a kernel built
with the option shows it.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "crates" / "abi" / "src" / "cpuid.rs"


def parse_sysreg(text: str):
    """Registers: name -> (op0, op1, crn, crm, op2), and fields:
    (reg, field) -> (shift, width, {enum name: value})."""
    regs, fields = {}, {}
    reg = None
    field = None
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        kind = parts[0]
        if kind == "Sysreg":
            reg = parts[1]
            regs[reg] = tuple(int(p) for p in parts[2:7])
        elif kind in ("SysregFields", "EndSysreg", "EndSysregFields"):
            reg = None if kind.startswith("End") else parts[1]
        elif reg and kind in ("Field", "Enum", "UnsignedEnum", "SignedEnum"):
            hi, _, lo = parts[1].partition(":")
            lo = lo or hi
            field = (reg, parts[2])
            fields[field] = (int(lo), int(hi) - int(lo) + 1, {})
        elif reg and field and re.fullmatch(r"0b[01]+", kind) and len(parts) > 1:
            fields[field][2][parts[1]] = int(kind, 2)
        elif kind == "EndEnum":
            field = None
    return regs, fields


def field_of(fields, macro: str):
    """(reg, field) of a `<REG>_<FIELD>_SHIFT` macro."""
    name = macro.removesuffix("_SHIFT")
    for (reg, field) in fields:
        if name == f"{reg}_{field}":
            return reg, field
    raise SystemExit(f"no field for {macro}")


def value(fields, expr: str) -> int:
    expr = expr.strip()
    if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", expr):
        return int(expr, 0)
    for (reg, field), (_, _, enums) in fields.items():
        prefix = f"{reg}_{field}_"
        if expr.startswith(prefix) and expr[len(prefix):] in enums:
            return enums[expr[len(prefix):]]
    raise SystemExit(f"no value for {expr}")


def calls(body: str, names: tuple[str, ...]):
    """Each call of macro `names[0]` (signed) or `names[1]` in `body`: whether
    it is the first, and its arguments, split where the parentheses
    balance."""
    at = 0
    while True:
        m = re.compile(r"\b(" + "|".join(names) + r")\(").search(body, at)
        if not m:
            return
        depth, i, args, arg = 1, m.end(), [], ""
        while depth:
            c = body[i]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            if depth == 1 and c == ",":
                args.append(arg.strip())
                arg = ""
            elif depth:
                arg += c
            i += 1
        args.append(arg.strip())
        yield m.group(1) == names[0], args
        at = i


def parse_tables(src: str, fields):
    """ftr table name -> [(shift, width, signed, visible, safe)]."""
    tables = {}
    for m in re.finditer(r"static const struct arm64_ftr_bits (\w+)\[\] = \{(.*?)\};", src, re.S):
        entries = []
        body = re.sub(r"/\*.*?\*/", "", m.group(2), flags=re.S)
        for signed, args in calls(body, ("S_ARM64_FTR_BITS", "ARM64_FTR_BITS")):
            vis, _, _, shift, width, safe = args
            visible = vis != "FTR_HIDDEN"
            if re.fullmatch(r"\d+", shift):
                at = int(shift)
            else:
                reg, field = field_of(fields, shift)
                at = fields[(reg, field)][0]
            entries.append((at, int(width), signed, visible, value(fields, safe)))
        tables[m.group(1)] = entries
    return tables


def parse_hwcap_bits(text: str):
    """`HWCAP_X` / `HWCAP2_X` -> (word, bit)."""
    bits = {}
    for m in re.finditer(r"#define (HWCAP2?|HWCAP3)_(\w+)\s+\(1(?:UL)? << (\d+)\)", text):
        word = {"HWCAP": 0, "HWCAP2": 1, "HWCAP3": 2}[m.group(1)]
        bits[(m.group(1), m.group(2))] = (word, int(m.group(3)))
    return bits


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    linux = Path(sys.argv[1])
    regs, fields = parse_sysreg((linux / "arch/arm64/tools/sysreg").read_text())
    src = (linux / "arch/arm64/kernel/cpufeature.c").read_text()
    hwcap = (linux / "arch/arm64/include/uapi/asm/hwcap.h").read_text()
    tables = parse_tables(src, fields)

    # The registers Linux tracks, with their tables.
    tracked = []
    block = src[src.index("} arm64_ftr_regs[] = {") :]
    block = block[: block.index("};")]
    for m in re.finditer(r"ARM64_FTR_REG(?:_OVERRIDE)?\(SYS_(\w+),\s*(\w+)", block):
        name, table = m.group(1), m.group(2)
        # (Registers outside the emulated space, such as `CNTFRQ_EL0`, are
        # described in asm/sysreg.h, not here.)
        if name not in regs:
            continue
        op0, op1, crn, crm, op2 = regs[name]
        if (op0, op1, crn) == (3, 0, 0) and 2 <= crm <= 7:
            tracked.append((name, crm, op2, tables[table]))

    # The hwcaps, each a field's least value.
    bits = parse_hwcap_bits(hwcap)
    start = src.index("arm64_elf_hwcaps[] = {")
    end = src.index("};", start)
    caps = []
    for m in re.finditer(
        r"HWCAP_CAP\((\w+), (\w+), (\w+), CAP_HWCAP, KERNEL_HWCAP_(\w+)\)", src[start:end]
    ):
        reg, field, least, cap = m.groups()
        op0, op1, crn, crm, op2 = regs[reg]
        shift, width, enums = fields[(reg, field)]
        key = ("HWCAP", cap) if ("HWCAP", cap) in bits else ("HWCAP2", cap)
        if key not in bits:
            key = ("HWCAP3", cap)
        word, bit = bits[key]
        signed = any(
            t[0] == shift and t[2] for (n, _, _, t2) in tracked if n == reg for t in t2
        )
        caps.append((f"{key[0]}_{cap}", crm, op2, shift, width, signed, enums[least], word, bit))

    out = [
        "// Generated by tools/gen-cpuid.py from Linux's arch/arm64 sources: do not edit.",
        "//! The arm64 ID registers as Linux shows them to user space, which",
        "//! reads them through an `mrs` the kernel emulates (op0 3, op1 0, CRn 0,",
        "//! CRm 2 to 7; `Documentation/arch/arm64/cpu-feature-registers.rst`).",
        "",
        "/// A field of an ID register: where it is, whether it is signed, whether",
        "/// user space sees the hardware's value of it, and the value it sees",
        "/// otherwise (the field's safe value).",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub struct Field {",
        "    pub shift: u8,",
        "    pub width: u8,",
        "    pub signed: bool,",
        "    pub visible: bool,",
        "    pub safe: u8,",
        "}",
        "",
        "/// An ID register Linux tracks: its `CRm` and `op2`, and its fields.",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct Reg {",
        "    pub name: &'static str,",
        "    pub crm: u8,",
        "    pub op2: u8,",
        "    pub fields: &'static [Field],",
        "}",
        "",
        "/// A hwcap and the field it stands for: set when the field holds at",
        "/// least `least` (compared signed for a signed field). `word` is the",
        "/// auxiliary vector entry (0 `AT_HWCAP`, 1 `AT_HWCAP2`, 2 `AT_HWCAP3`),",
        "/// `bit` the bit in it.",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct Cap {",
        "    pub name: &'static str,",
        "    pub crm: u8,",
        "    pub op2: u8,",
        "    pub shift: u8,",
        "    pub width: u8,",
        "    pub signed: bool,",
        "    pub least: u8,",
        "    pub word: u8,",
        "    pub bit: u8,",
        "}",
        "",
        "/// The ID registers Linux tracks in the space it emulates.",
        "pub const REGS: &[Reg] = &[",
    ]
    for name, crm, op2, entries in tracked:
        out.append(f'    Reg {{ name: "{name}", crm: {crm}, op2: {op2}, fields: &[')
        for shift, width, signed, visible, safe in entries:
            out.append(
                f"        Field {{ shift: {shift}, width: {width}, signed: {str(signed).lower()}, "
                f"visible: {str(visible).lower()}, safe: {safe} }},"
            )
        out.append("    ] },")
    out.append("];")
    out.append("")
    out.append("/// Linux's hwcaps of fields of the registers in [`REGS`].")
    out.append("pub const CAPS: &[Cap] = &[")
    for name, crm, op2, shift, width, signed, least, word, bit in caps:
        out.append(
            f'    Cap {{ name: "{name}", crm: {crm}, op2: {op2}, shift: {shift}, width: {width}, '
            f"signed: {str(signed).lower()}, least: {least}, word: {word}, bit: {bit} }},"
        )
    out.append("];")
    OUT.write_text("\n".join(out) + "\n")
    print(f"wrote {OUT}: {len(tracked)} registers, {len(caps)} hwcaps")


if __name__ == "__main__":
    main()

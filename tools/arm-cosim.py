#!/usr/bin/env python3
"""Check the Lean model of verify/arm against the hardware: each form of
instruction the model has, run from random registers and memory.

    tools/arm-cosim.py gen DIR       write DIR/cases.S and DIR/main.c
    tools/arm-cosim.py lean DIR      write verify/arm/Cases.lean from DIR/out.txt

Between the two, on an arm64 Mac: `clang -O1 -o DIR/cosim DIR/main.c DIR/cases.S`
and `DIR/cosim > DIR/out.txt`; after, `lake exe cosim` in verify/arm runs the
model from each case's registers and memory and fails on any that ends
other than the hardware did (tools/check-lean.sh cosim does it all).

Each case runs one instruction (two for `adrp` and a load at a symbol's
page offset) in a routine of cases.S that sets every general register but
x16 (the cases' context) and x18 (the platform's), the stack pointer as
it is, the flags, FPSR, FPCR and every SIMD&FP register, from the context,
runs it, and stores them all back; memory is the context's 64 cells, which
a base register points into. Branches are told by which way they went.
The calls, returns and traps (`bl`, `blr`, `ret`, `brk`, `b` to another
routine) end a routine's run in the model, which says nothing more of
them, and are not run here.
"""
import pathlib
import random
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import arm_asm  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
REGS = [r for r in range(31) if r not in (16, 18)]
# The context: x0-x30, sp, nzcv, fpsr, fpcr, tpidrro, taken, the real sp,
# the flags, FPSR and FPCR as the case began, then q0-q31, then memory.
X, SP, NZCV, FPSR, FPCR, TPIDRRO, TAKEN, REALSP = 0, 248, 256, 264, 272, 280, 288, 296
EFF_NZCV, EFF_FPSR, EFF_FPCR = 304, 312, 320
Q, MEM, CELLS = 336, 848, 64
SIZE = MEM + 8 * CELLS


def cases(rng):
    """(instructions, base register, its offset into memory, index register, its value)."""
    out = []

    def some(n=1, exclude=()):
        pool = [r for r in REGS if r not in exclude]
        return rng.sample(pool, n)

    for _ in range(24):
        n, = some()
        t, = some()
        out.append(([f"ldr x{t}, [x{n}, #{8 * rng.randrange(0, 62)}]"], n, 0, None, 0))
        t, = some(exclude=(n,))
        out.append(([f"str x{t}, [x{n}, #{8 * rng.randrange(0, 62)}]"], n, 0, None, 0))
        out.append(([f"str xzr, [x{n}, #{8 * rng.randrange(0, 62)}]"], n, 0, None, 0))
        t, = some()
        out.append(([f"ldr w{t}, [x{n}, #{4 * rng.randrange(0, 124)}]"], n, 0, None, 0))
        t, = some(exclude=(n,))
        out.append(([f"str w{t}, [x{n}, #{4 * rng.randrange(0, 124)}]"], n, 0, None, 0))
        t1, t2 = some(2, exclude=(n,))
        out.append(([f"ldp x{t1}, x{t2}, [x{n}, #{8 * rng.randrange(0, 62)}]"], n, 0, None, 0))
        t1, t2 = some(2, exclude=(n,))
        out.append(([f"stp x{t1}, x{t2}, [x{n}, #{8 * rng.randrange(0, 62)}]"], n, 0, None, 0))
        q1, q2 = rng.sample(range(32), 2)
        out.append(([f"ldp q{q1}, q{q2}, [x{n}, #{16 * rng.randrange(0, 30)}]"], n, 0, None, 0))
        out.append(([f"stp q{q1}, q{q2}, [x{n}, #{16 * rng.randrange(0, 30)}]"], n, 0, None, 0))
        t, m = some(2, exclude=(n,))
        out.append(([f"ldr x{t}, [x{n}, x{m}]"], n, 0, m, 8 * rng.randrange(0, 64)))
        for sysreg in ("nzcv", "fpsr", "fpcr", "tpidrro_el0"):
            t, = some()
            out.append(([f"mrs x{t}, {sysreg}"], None, 0, None, 0))
        for sysreg in ("nzcv", "fpsr", "fpcr"):
            t, = some()
            out.append(([f"msr {sysreg}, x{t}"], None, 0, None, 0))
        d, s = some(2)
        mask = rng.choice(["0xfffffffffffffff8", "0xfffffffffffffff0", "0xff", "0xfff"])
        out.append(([f"and x{d}, x{s}, #{mask}"], None, 0, None, 0))
        out.append(([f"add x{d}, x{s}, #{rng.randrange(0, 4096)}"], None, 0, None, 0))
        out.append(([f"mov x{d}, sp"], None, 0, None, 0))
        out.append(([f"mov sp, x{s}"], None, 0, None, 0))
        out.append(([f"mov x{d}, #{rng.randrange(0, 65536)}"], None, 0, None, 0))
        out.append(([f"cmp x{s}, #{rng.randrange(0, 4096)}"], None, 0, None, 0))
        a, b = some(2)
        out.append(([f"cmp x{a}, x{b}"], None, 0, None, 0))
        out.append(([f"cmp x{a}, x{a}"], None, 0, None, 0))
        out.append(([f"b.eq {{taken}}"], None, 0, None, 0))
        out.append(([f"b.ne {{taken}}"], None, 0, None, 0))
        t, = some(exclude=(17,))
        out.append(([f"cbnz x{t}, {{taken}}"], None, 0, None, 0))
        t1, t2 = some(2)
        out.append(([f"adrp x{t1}, _cosim_static@PAGE",
                     f"ldr x{t2}, [x{t1}, _cosim_static@PAGEOFF]"], None, 0, None, 0))
    return out


def harness(k, insns):
    """Case `k`'s routine: everything set from the context (x0), the case's
    instructions run, everything stored back."""
    a = [".p2align 4", f".globl _case_{k}", f"_case_{k}:"]
    a += ["stp x29, x30, [sp, #-16]!"] + [f"stp x{r}, x{r + 1}, [sp, #-16]!" for r in (27, 25, 23, 21, 19)]
    a += [f"stp d{r}, d{r + 1}, [sp, #-16]!" for r in (8, 10, 12, 14)]
    a += ["mrs x9, fpcr", "mrs x10, fpsr", "stp x9, x10, [sp, #-16]!"]
    a += ["mov x16, x0", "mov x17, sp", f"str x17, [x16, #{REALSP}]", f"str x17, [x16, #{SP}]",
          "mrs x17, tpidrro_el0", f"str x17, [x16, #{TPIDRRO}]"]
    for reg, field, eff in (("nzcv", NZCV, EFF_NZCV), ("fpsr", FPSR, EFF_FPSR), ("fpcr", FPCR, EFF_FPCR)):
        a += [f"ldr x17, [x16, #{field}]", f"msr {reg}, x17", f"mrs x17, {reg}", f"str x17, [x16, #{eff}]"]
    a += [f"ldp q{i}, q{i + 1}, [x16, #{Q + 16 * i}]" for i in range(0, 32, 2)]
    a += [f"ldp x{i}, x{i + 1}, [x16, #{8 * i}]" for i in range(0, 16, 2)]
    a += [f"ldr x17, [x16, #{8 * 17}]"]
    a += [f"ldp x{i}, x{i + 1}, [x16, #{8 * i}]" for i in range(19, 31, 2)]
    branch = any("{taken}" in i for i in insns)
    for i in insns:
        a.append(i.replace("{taken}", f"Ltaken_{k}"))
    if branch:
        a += [f"str xzr, [x16, #{TAKEN}]", f"b Ldone_{k}", f"Ltaken_{k}:",
              f"str x16, [x16, #{TAKEN}]", f"Ldone_{k}:"]
    a += [f"stp x{i}, x{i + 1}, [x16, #{8 * i}]" for i in range(0, 16, 2)]
    a += [f"str x17, [x16, #{8 * 17}]"]
    a += [f"stp x{i}, x{i + 1}, [x16, #{8 * i}]" for i in range(19, 31, 2)]
    a += ["mov x17, sp", f"str x17, [x16, #{SP}]", f"ldr x17, [x16, #{REALSP}]", "mov sp, x17"]
    for reg, field in (("nzcv", NZCV), ("fpsr", FPSR), ("fpcr", FPCR)):
        a += [f"mrs x17, {reg}", f"str x17, [x16, #{field}]"]
    a += [f"stp q{i}, q{i + 1}, [x16, #{Q + 16 * i}]" for i in range(0, 32, 2)]
    a += ["ldp x9, x10, [sp], #16", "msr fpcr, x9", "msr fpsr, x10"]
    a += [f"ldp d{r}, d{r + 1}, [sp], #16" for r in (14, 12, 10, 8)]
    a += [f"ldp x{r}, x{r + 1}, [sp], #16" for r in (19, 21, 23, 25, 27)] + ["ldp x29, x30, [sp], #16", "ret"]
    return "\n".join("    " + l if not l.endswith(":") else l for l in a)


MAIN = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct ctx { uint64_t w[%(words)d]; } __attribute__((aligned(16)));
uint64_t cosim_static[2] = {0x0123456789abcdefull, 0xfedcba9876543210ull};
static uint64_t seed = 0x9e3779b97f4a7c15ull;
static uint64_t rnd(void) {
    seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
    return seed;
}
%(decls)s
struct meta { void (*fn)(struct ctx *); int base, index; uint64_t index_value; };
static const struct meta cases[] = {
%(table)s
};
static void dump(const char *what, const struct ctx *c) {
    printf("%%s", what);
    for (int i = 0; i < %(words)d; i++) printf(" %%llx", (unsigned long long)c->w[i]);
    printf("\n");
}
int main(void) {
    printf("static %%llx\n", (unsigned long long)(uintptr_t)cosim_static);
    for (unsigned k = 0; k < sizeof cases / sizeof cases[0]; k++) {
        static struct ctx c;
        for (int i = 0; i < %(words)d; i++) c.w[i] = rnd();
        uint64_t mem = (uint64_t)(uintptr_t)&c.w[%(mem)d];
        if (cases[k].base >= 0) c.w[cases[k].base] = mem;
        if (cases[k].index >= 0) c.w[cases[k].index] = cases[k].index_value;
        c.w[%(taken)d] = 0;
        cases[k].fn(&c);
        printf("case %%u mem %%llx\n", k, (unsigned long long)mem);
        dump("out", &c);
    }
    return 0;
}
"""


def gen(d):
    d = pathlib.Path(d)
    d.mkdir(parents=True, exist_ok=True)
    cs = cases(random.Random(20261220))
    asm = [".text"] + [harness(k, c[0]) for k, c in enumerate(cs)]
    (d / "cases.S").write_text("\n".join(asm) + "\n")
    decls = "\n".join(f"void case_{k}(struct ctx *);" for k in range(len(cs)))
    table = ",\n".join(
        f"    {{case_{k}, {-1 if c[1] is None else c[1]}, {-1 if c[3] is None else c[3]}, {c[4]}ull}}"
        for k, c in enumerate(cs))
    (d / "main.c").write_text(MAIN % {"words": SIZE // 8, "decls": decls, "table": table,
                                      "mem": MEM // 8, "taken": TAKEN // 8})
    (d / "cases.txt").write_text("\n".join(" ; ".join(c[0]) for c in cs) + "\n")


def lean(d):
    """Cases.lean: each case's instructions, the state it began in (the
    context as main.c filled it, with the flags, FPSR and FPCR as the
    hardware took them) and the one it ended in."""
    d = pathlib.Path(d)
    texts = (d / "cases.txt").read_text().splitlines()
    lines = (d / "out.txt").read_text().splitlines()
    static = int(lines[0].split()[1], 16)
    entries = []
    k = 0
    for i in range(1, len(lines), 2):
        _, num, _, mem = lines[i].split()
        out = [int(w, 16) for w in lines[i + 1].split()[1:]]
        insns = []
        syms = {"_cosim_static": 0}
        body = [t.strip() for t in texts[int(num)].split(" ; ")]
        for j, t in enumerate(body):
            insns.append(arm_asm.insn(t.replace("{taken}", "1000"), {"1000": [1000]}, syms, j))
        entries.append((int(num), body, insns, int(mem, 16), out))
        k += 1
    # The inputs: main.c's generator, again.
    seed = [0x9e3779b97f4a7c15]

    def rnd():
        s = seed[0]
        s ^= (s << 13) & (2**64 - 1)
        s ^= s >> 7
        s ^= (s << 17) & (2**64 - 1)
        seed[0] = s
        return s

    cs = cases(random.Random(20261220))
    words = SIZE // 8
    out = ["import Arm", "", "/-! Made by tools/arm-cosim.py from a run on the hardware. -/", "",
           "set_option maxRecDepth 100000", "",
           "namespace Cosim", "open Arm", "",
           f"def static : Word := {static:#x}#64", "",
           "structure Case where",
           "  text : String", "  insns : List Insn", "  mem : Word",
           "  before : Array Word", "  after : Array Word", ""]
    chunks = []
    for (num, body, insns, mem, after), c in zip(entries, cs):
        before = [rnd() for _ in range(words)]
        if c[1] is not None:
            before[c[1]] = mem
        if c[3] is not None:
            before[c[3]] = c[4]
        before[TAKEN // 8] = 0
        # The flags, FPSR and FPCR as the hardware took them, the stack
        # pointer and TPIDRRO_EL0 as they were: what the case began with.
        for field, eff in ((NZCV, EFF_NZCV), (FPSR, EFF_FPSR), (FPCR, EFF_FPCR)):
            before[field // 8] = after[eff // 8]
        before[SP // 8] = after[REALSP // 8]
        before[TPIDRRO // 8] = after[TPIDRRO // 8]
        def arr(ws):
            return "#[" + ", ".join(f"{w:#x}#64" for w in ws) + "]"
        text = " ; ".join(body).replace('"', "")
        chunks.append(f'  {{ text := "{text}", insns := [{", ".join("(" + i + ")" for i in insns)}], '
                      f"mem := {mem:#x}#64,\n    before := {arr(before)},\n    after := {arr(after)} }}")
    per = 8
    names = []
    for j in range(0, len(chunks), per):
        name = f"cases{j // per}"
        names.append(name)
        out.append(f"def {name} : Array Case := #[")
        out.append(",\n".join(chunks[j:j + per]))
        out.append("]")
        out.append("")
    out.append("def all : Array Case := " + " ++ ".join(names))
    out.append("")
    out.append("end Cosim")
    (ROOT / "verify" / "arm" / "Cases.lean").write_text("\n".join(out) + "\n")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "gen":
        gen(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "lean":
        lean(sys.argv[2])
    else:
        sys.exit(__doc__)

/-!
# The AArch64 instructions fwe's system-call gate runs

A model of the A64 instructions in the forms fwe's system-call gate and
the stubs that call it take (crates/native/src/gate.rs,
crates/native/src/rewrite.rs), at EL0, as the Arm Architecture Reference
Manual has them:

- loads and stores of a register (64 and 32 bits) and of a pair of general
  or SIMD&FP (128-bit) registers, at a base register (or the stack
  pointer) and an unsigned or signed offset, and loads at a base and an
  offset register;
- `mrs` and `msr` of `TPIDRRO_EL0` (read only), `NZCV`, `FPSR` and `FPCR`;
- `and` with a bitmask, `add` of an immediate (`mov` to or from the stack
  pointer), `movz`, `cmp` with an immediate or a register;
- `adrp` and a load at a symbol's offset in its page;
- `b`, `b.eq`, `b.ne`, `cbnz` within the routine; `b` to another routine,
  `bl`, `blr`, `ret` and `brk`, which end the routine's run here.

What the model takes, beyond the manual: memory is a cell of 8 bytes at
each address that is a multiple of 8, and an access that is not aligned to
its size (8 bytes for a pair of general registers or a SIMD&FP register,
which is two cells) is not modeled (`Stop.fault`); a symbol's address is
the linker's (`Ctx.sym`); which bits of `FPCR` and `FPSR` a write sets is
the machine's (`Ctx.fpcrMask`, `Ctx.fpsrMask`). tools/arm-cosim.py runs each
form on the hardware, from random registers and memory, and `cosim` checks
the model gives what the hardware gave: the model is taken as the
hardware's on that evidence.

A register is its number: 0 to 30 the general registers; 31 the stack
pointer as a base, as `add`'s and `and`'s destination and as `add`'s and
`cmp`'s source with an immediate, and the zero register elsewhere, as the
manual has each encoding.
-/

namespace Arm

abbrev Word := BitVec 64

/-- The system registers read or written. -/
inductive Sys where
  | tpidrro | nzcv | fpsr | fpcr
  deriving DecidableEq, Repr

/-- A branch's condition. -/
inductive Cond where
  | eq | ne
  deriving DecidableEq, Repr

/-- An instruction. Offsets are in bytes, as the assembly writes them;
`to` is an instruction's place in the routine; `sym` a symbol's number. -/
inductive Insn where
  /-- `ldr Xt, [Xn|SP, #off]` -/
  | ldr (t n off : Nat)
  /-- `str Xt|XZR, [Xn|SP, #off]` -/
  | str (t n off : Nat)
  /-- `ldr Xt, [Xn|SP, Xm|XZR]` -/
  | ldrr (t n m : Nat)
  /-- `ldr Wt, [Xn|SP, #off]`: the word, zero-extended -/
  | ldrw (t n off : Nat)
  /-- `str Wt|WZR, [Xn|SP, #off]` -/
  | strw (t n off : Nat)
  /-- `ldp Xt1, Xt2, [Xn|SP, #off]` -/
  | ldp (t₁ t₂ n off : Nat)
  /-- `stp Xt1|XZR, Xt2|XZR, [Xn|SP, #off]` -/
  | stp (t₁ t₂ n off : Nat)
  /-- `ldp Qt1, Qt2, [Xn|SP, #off]` -/
  | ldpq (t₁ t₂ n off : Nat)
  /-- `stp Qt1, Qt2, [Xn|SP, #off]` -/
  | stpq (t₁ t₂ n off : Nat)
  /-- `mrs Xt, SYSREG` -/
  | mrs (t : Nat) (r : Sys)
  /-- `msr SYSREG, Xt|XZR` -/
  | msr (r : Sys) (t : Nat)
  /-- `and Xd|SP, Xn|XZR, #imm` -/
  | andi (d n : Nat) (imm : Word)
  /-- `add Xd|SP, Xn|SP, #imm` (`mov` to or from the stack pointer) -/
  | addi (d n imm : Nat)
  /-- `movz Xd|XZR, #imm` (`mov Xd, #imm`) -/
  | movz (d imm : Nat)
  /-- `cmp Xn|SP, #imm` (`subs xzr, Xn|SP, #imm`) -/
  | cmpi (n imm : Nat)
  /-- `cmp Xn|XZR, Xm|XZR` (`subs xzr, Xn, Xm`) -/
  | cmp (n m : Nat)
  /-- `adrp Xd, sym@PAGE` -/
  | adrp (d sym : Nat)
  /-- `ldr Xt, [Xn|SP, sym@PAGEOFF]` -/
  | ldrlo (t n sym : Nat)
  /-- `b to` -/
  | b (to : Nat)
  /-- `b.cond to` -/
  | bcc (c : Cond) (to : Nat)
  /-- `cbnz Xt|XZR, to` -/
  | cbnz (t to : Nat)
  /-- `b sym`: on in another routine -/
  | bsym (sym : Nat)
  /-- `bl sym` -/
  | bl (sym : Nat)
  /-- `blr Xn` -/
  | blr (n : Nat)
  /-- `ret` (to `x30`) -/
  | ret
  /-- `brk #imm` -/
  | brk (imm : Nat)
  deriving DecidableEq, Repr

/-- What the machine is as the routine runs. -/
structure State where
  x : Nat → Word
  sp : Word
  /-- Each SIMD&FP register's 128 bits: its low 64, its high 64. -/
  q : Nat → Word × Word
  n : Bool
  z : Bool
  c : Bool
  v : Bool
  fpsr : Word
  fpcr : Word
  tpidrro : Word
  /-- The 8 bytes at each address that is a multiple of 8. -/
  mem : Word → Word
  /-- The instruction to run next: its place in the routine. -/
  pc : Nat

/-- What the program is linked and run with. -/
structure Ctx where
  sym : Nat → Word
  fpcrMask : Word
  fpsrMask : Word

/-- Why a routine's run here ended. -/
inductive Stop where
  /-- `bl sym`: called, to come back to the next instruction. -/
  | call (sym : Nat)
  /-- `blr Xn`: called the address in it. -/
  | callReg (n : Nat)
  /-- `ret`. -/
  | ret
  /-- `b sym`. -/
  | tail (sym : Nat)
  /-- `brk #imm`. -/
  | trap (imm : Nat)
  /-- An access the model does not take, or no instruction there. -/
  | fault
  deriving DecidableEq, Repr

/-- An instruction's effect: on at `State.pc`, or the run ends. -/
inductive Next where
  | go (s : State)
  | stop (r : Stop) (s : State)

namespace State

/-- Register `t` read as a value: the zero register for 31. -/
def rd (s : State) (t : Nat) : Word := if t = 31 then 0 else s.x t

/-- Register `n` read as a base or an immediate's operand: the stack
pointer for 31. -/
def base (s : State) (n : Nat) : Word := if n = 31 then s.sp else s.x n

/-- Register `d` written: nothing for the zero register (31). -/
def wr (s : State) (d : Nat) (w : Word) : State :=
  if d = 31 then s else { s with x := fun i => if i = d then w else s.x i }

/-- Register `d` written where 31 is the stack pointer. -/
def wrsp (s : State) (d : Nat) (w : Word) : State :=
  if d = 31 then { s with sp := w } else { s with x := fun i => if i = d then w else s.x i }

/-- SIMD&FP register `t` written. -/
def wrq (s : State) (t : Nat) (w : Word × Word) : State :=
  { s with q := fun i => if i = t then w else s.q i }

/-- The cell at `a` written. -/
def put (s : State) (a w : Word) : State :=
  { s with mem := fun b => if b = a then w else s.mem b }

/-- The flags as `NZCV` reads them: bits 31 to 28. -/
def nzcvWord (s : State) : Word :=
  (if s.n then 1 <<< 31 else 0) ||| (if s.z then 1 <<< 30 else 0) |||
    (if s.c then 1 <<< 29 else 0) ||| (if s.v then 1 <<< 28 else 0)

/-- The flags set from `w`'s bits 31 to 28, as `msr nzcv` sets them. -/
def setNzcv (s : State) (w : Word) : State :=
  { s with n := w.getLsbD 31, z := w.getLsbD 30, c := w.getLsbD 29, v := w.getLsbD 28 }

/-- The flags `cmp a, b` (`subs`) sets. -/
def compare (s : State) (a b : Word) : State :=
  let r := a - b
  { s with
    n := r.getLsbD 63
    z := r = 0
    c := b.toNat ≤ a.toNat
    v := (a.getLsbD 63 != b.getLsbD 63) && (r.getLsbD 63 != a.getLsbD 63) }

/-- On to the next instruction. -/
def next (s : State) : Next := .go { s with pc := s.pc + 1 }

/-- On to instruction `to`. -/
def goto (s : State) (to : Nat) : Next := .go { s with pc := to }

end State

/-- A word's low 32 bits. -/
def lo32 (w : Word) : Nat := w.toNat % 2 ^ 32

/-- A word's high 32 bits. -/
def hi32 (w : Word) : Nat := w.toNat / 2 ^ 32

/-- The word of high half `h` and low half `l` (each taken to 32 bits). -/
def halves (h l : Nat) : Word := BitVec.ofNat 64 (h % 2 ^ 32 * 2 ^ 32 + l % 2 ^ 32)

/-- Whether address `a` is a multiple of `k`. -/
def Word.aligned (a : Word) (k : Nat) : Bool := a.toNat % k == 0

/-- The page of `a`, as `adrp` gives it. -/
def page (a : Word) : Word := a &&& ~~~0xfff

/-- `a`'s offset in its page, as `sym@PAGEOFF` encodes it. -/
def pageoff (a : Word) : Word := a &&& 0xfff

open State in
/-- One instruction run on `s` (at `s.pc`). -/
def exec (ctx : Ctx) (i : Insn) (s : State) : Next :=
  let addr (n off : Nat) : Word := s.base n + BitVec.ofNat 64 off
  match i with
  | .ldr t n off =>
    let a := addr n off
    if Word.aligned a 8 then (s.wr t (s.mem a)).next else .stop .fault s
  | .str t n off =>
    let a := addr n off
    if Word.aligned a 8 then (s.put a (s.rd t)).next else .stop .fault s
  | .ldrr t n m =>
    let a := s.base n + s.rd m
    if Word.aligned a 8 then (s.wr t (s.mem a)).next else .stop .fault s
  | .ldrw t n off =>
    let a := addr n off
    if Word.aligned a 8 then (s.wr t (BitVec.ofNat 64 (lo32 (s.mem a)))).next
    else if Word.aligned a 4 then (s.wr t (BitVec.ofNat 64 (hi32 (s.mem (a - 4))))).next
    else .stop .fault s
  | .strw t n off =>
    let a := addr n off
    let w := (s.rd t).toNat
    if Word.aligned a 8 then (s.put a (halves (hi32 (s.mem a)) w)).next
    else if Word.aligned a 4 then (s.put (a - 4) (halves w (lo32 (s.mem (a - 4))))).next
    else .stop .fault s
  | .ldp t₁ t₂ n off =>
    let a := addr n off
    if Word.aligned a 8 then ((s.wr t₁ (s.mem a)).wr t₂ (s.mem (a + 8))).next
    else .stop .fault s
  | .stp t₁ t₂ n off =>
    let a := addr n off
    if Word.aligned a 8 then ((s.put a (s.rd t₁)).put (a + 8) (s.rd t₂)).next
    else .stop .fault s
  | .ldpq t₁ t₂ n off =>
    let a := addr n off
    let qw (b : Word) : Word × Word := (s.mem b, s.mem (b + 8))
    if Word.aligned a 8 then ((s.wrq t₁ (qw a)).wrq t₂ (qw (a + 16))).next
    else .stop .fault s
  | .stpq t₁ t₂ n off =>
    let a := addr n off
    if Word.aligned a 8 then
      ((((s.put a (s.q t₁).1).put (a + 8) (s.q t₁).2).put (a + 16) (s.q t₂).1).put
        (a + 24) (s.q t₂).2).next
    else .stop .fault s
  | .mrs t r =>
    let w := match r with
      | .tpidrro => s.tpidrro
      | .nzcv => s.nzcvWord
      | .fpsr => s.fpsr
      | .fpcr => s.fpcr
    (s.wr t w).next
  | .msr r t =>
    let w := s.rd t
    match r with
    | .tpidrro => .stop .fault s
    | .nzcv => (s.setNzcv w).next
    | .fpsr => ({ s with fpsr := w &&& ctx.fpsrMask } : State).next
    | .fpcr => ({ s with fpcr := w &&& ctx.fpcrMask } : State).next
  | .andi d n imm => (s.wrsp d (s.rd n &&& imm)).next
  | .addi d n imm => (s.wrsp d (s.base n + BitVec.ofNat 64 imm)).next
  | .movz d imm => (s.wr d (BitVec.ofNat 64 imm)).next
  | .cmpi n imm => (s.compare (s.base n) (BitVec.ofNat 64 imm)).next
  | .cmp n m => (s.compare (s.rd n) (s.rd m)).next
  | .adrp d sym => (s.wr d (page (ctx.sym sym))).next
  | .ldrlo t n sym =>
    let a := s.base n + pageoff (ctx.sym sym)
    if Word.aligned a 8 then (s.wr t (s.mem a)).next else .stop .fault s
  | .b to => s.goto to
  | .bcc c to =>
    let taken := match c with
      | .eq => s.z
      | .ne => !s.z
    if taken then s.goto to else s.next
  | .cbnz t to => if s.rd t != 0 then s.goto to else s.next
  | .bsym sym => .stop (.tail sym) s
  | .bl sym => .stop (.call sym) s
  | .blr n => .stop (.callReg n) s
  | .ret => .stop .ret s
  | .brk imm => .stop (.trap imm) s

/-- A routine (its instruction at each place) run from `s` for at most
`fuel` instructions: how its run ends, or `none` if it has not by then. -/
def run (ctx : Ctx) (p : Nat → Option Insn) : Nat → State → Option (Stop × State)
  | 0, _ => none
  | fuel + 1, s =>
    match p s.pc with
    | none => some (.fault, s)
    | some i =>
      match exec ctx i s with
      | .go s' => run ctx p fuel s'
      | .stop r s' => some (r, s')

end Arm

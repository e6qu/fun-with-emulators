import Arm

/-!
# The model against the hardware

`lake exe cosim FILE` runs the model (`Arm.exec`) on each case
tools/arm-cosim.py ran on the hardware (FILE, its `cases.data`), from the registers and
memory the case began with, and prints each case that ends other than the
hardware ended it: a general register (but x16, the cases' context, and
x18, the platform's), the stack pointer, the flags, FPSR, FPCR, a SIMD&FP
register, a cell of the case's memory, or the way a branch went. It fails
if any does, or if there are no cases.

Which bits of FPCR and FPSR a write sets is the machine's: taken as every
bit the cases' FPCR and FPSR were seen to hold (each case begins with them
as random values written), which every write is then checked against.
-/

open Arm

/-- A case: its instructions, its memory's address, the context's words
as it began and as it ended, and its text. -/
structure Case where
  text : String
  insns : List Insn
  mem : Word
  before : Array Word
  after : Array Word

/-- A number in hexadecimal. -/
def hex (s : String) : Option Nat :=
  s.foldl (fun acc ch => acc.bind fun n =>
    if '0' ≤ ch ∧ ch ≤ '9' then some (16 * n + (ch.toNat - '0'.toNat))
    else if 'a' ≤ ch ∧ ch ≤ 'f' then some (16 * n + (ch.toNat - 'a'.toNat + 10))
    else none) (if s.isEmpty then none else some 0)

def sysOf : String → Option Sys
  | "tpidrro" => some .tpidrro
  | "nzcv" => some .nzcv
  | "fpsr" => some .fpsr
  | "fpcr" => some .fpcr
  | _ => none

/-- An instruction as tools/arm-cosim.py writes it: its constructor's name
and its fields. -/
def insnOf (s : String) : Option Insn := do
  let w := (s.splitOn " ").filter (· ≠ "")
  let n (i : Nat) : Option Nat := (w.getD i "").toNat?
  match w.headD "" with
  | "ldr" => return .ldr (← n 1) (← n 2) (← n 3)
  | "str" => return .str (← n 1) (← n 2) (← n 3)
  | "ldrr" => return .ldrr (← n 1) (← n 2) (← n 3)
  | "ldrw" => return .ldrw (← n 1) (← n 2) (← n 3)
  | "strw" => return .strw (← n 1) (← n 2) (← n 3)
  | "ldp" => return .ldp (← n 1) (← n 2) (← n 3) (← n 4)
  | "stp" => return .stp (← n 1) (← n 2) (← n 3) (← n 4)
  | "ldpq" => return .ldpq (← n 1) (← n 2) (← n 3) (← n 4)
  | "stpq" => return .stpq (← n 1) (← n 2) (← n 3) (← n 4)
  | "mrs" => return .mrs (← n 1) (← sysOf (w.getD 2 ""))
  | "msr" => return .msr (← sysOf (w.getD 1 "")) (← n 2)
  | "andi" => return .andi (← n 1) (← n 2) (BitVec.ofNat 64 (← n 3))
  | "addi" => return .addi (← n 1) (← n 2) (← n 3)
  | "movz" => return .movz (← n 1) (← n 2)
  | "cmpi" => return .cmpi (← n 1) (← n 2)
  | "cmp" => return .cmp (← n 1) (← n 2)
  | "adrp" => return .adrp (← n 1) (← n 2)
  | "ldrlo" => return .ldrlo (← n 1) (← n 2) (← n 3)
  | "bcc" =>
    let c ← match w.getD 1 "" with
      | "eq" => some Cond.eq
      | "ne" => some Cond.ne
      | _ => none
    return .bcc c (← n 2)
  | "cbnz" => return .cbnz (← n 1) (← n 2)
  | _ => none

def words (s : String) : Option (Array Word) :=
  ((s.splitOn " ").filter (· ≠ "")).toArray.mapM fun w => (hex w).map (BitVec.ofNat 64)

/-- A case's line. -/
def caseOf (line : String) : Option Case := do
  match line.splitOn "\t" with
  | [ins, mem, b, a, text] =>
    let insns ← (ins.splitOn ";").mapM insnOf
    let addr ← hex mem
    let before ← words b
    let after ← words a
    return { text, insns, mem := BitVec.ofNat 64 addr, before, after }
  | _ => none

/-- The context's words: where each field is (tools/arm-cosim.py). -/
def wSp := 31
def wNzcv := 32
def wFpsr := 33
def wFpcr := 34
def wTpidrro := 35
def wTaken := 36
def wQ := 42
def wMem := 106

def word (a : Array Word) (i : Nat) : Word := a.getD i 0

/-- The state a case's words describe, its memory at `mem`. -/
def stateOf (static : Word) (c : Case) (a : Array Word) : State :=
  let nzcv := word a wNzcv
  { x := fun i => if i < 31 then word a i else 0
    sp := word a wSp
    q := fun i => (word a (wQ + 2 * i), word a (wQ + 2 * i + 1))
    n := nzcv.getLsbD 31, z := nzcv.getLsbD 30, c := nzcv.getLsbD 29, v := nzcv.getLsbD 28
    fpsr := word a wFpsr
    fpcr := word a wFpcr
    tpidrro := word a wTpidrro
    mem := fun b =>
      if b = static then 0x0123456789abcdef#64
      else if b = static + 8 then 0xfedcba9876543210#64
      else
        let off := b.toNat - c.mem.toNat
        if c.mem.toNat ≤ b.toNat ∧ off < 512 ∧ off % 8 = 0 then word a (wMem + off / 8) else 0
    pc := 0 }

/-- The machine's masks: every bit the cases' FPCR (FPSR) held. -/
def masks (all : Array Case) : Word × Word :=
  all.foldl (fun (m, n) c => (m ||| word c.before wFpcr, n ||| word c.before wFpsr)) (0, 0)

/-- The model's run of a case's instructions: the state it ends in, or
how it stopped. -/
def runCase (ctx : Ctx) (static : Word) (c : Case) : Except String State :=
  c.insns.foldlM (init := stateOf static c c.before) fun s i =>
    match exec ctx i { s with pc := 0 } with
    | .go s' => .ok s'
    | .stop r _ => .error s!"stopped: {repr r}"

/-- What differs between the model's end of case `c` and the hardware's. -/
def differences (ctx : Ctx) (static : Word) (c : Case) : List String :=
  match runCase ctx static c with
  | .error e => [e]
  | .ok s =>
    let hw := stateOf static c c.after
    let regs := (List.range 31).filter (fun i => i != 16 && i != 18)
    let xs := regs.filterMap fun i =>
      if s.x i = hw.x i then none else some s!"x{i}: model {(s.x i).toHex} hardware {(hw.x i).toHex}"
    let qs := (List.range 32).filterMap fun i =>
      if s.q i = hw.q i then none else some s!"q{i}"
    let cells := (List.range 64).filterMap fun j =>
      let a := c.mem + BitVec.ofNat 64 (8 * j)
      if s.mem a = hw.mem a then none
      else some s!"memory cell {j}: model {(s.mem a).toHex} hardware {(hw.mem a).toHex}"
    let flags := if (s.n, s.z, s.c, s.v) = (hw.n, hw.z, hw.c, hw.v) then [] else ["flags"]
    let sp := if s.sp = hw.sp then [] else [s!"sp: model {s.sp.toHex} hardware {hw.sp.toHex}"]
    let fp := (if s.fpsr = hw.fpsr then [] else ["fpsr"]) ++ (if s.fpcr = hw.fpcr then [] else ["fpcr"])
    let branch := c.insns.any (fun i => match i with
      | .bcc .. | .cbnz .. => true
      | _ => false)
    let went := if branch && (s.pc == 1000) != (word c.after wTaken != 0) then ["the branch"] else []
    xs ++ qs ++ cells ++ flags ++ sp ++ fp ++ went

def main (args : List String) : IO UInt32 := do
  let some path := args.head?
    | (IO.println "cosim FILE" *> pure 2)
  let lines := ((← IO.FS.readFile path).splitOn "\n").filter (· ≠ "")
  let some static := hex (((lines.headD "").splitOn " ").getD 1 "")
    | (IO.println s!"{path}: no static's address" *> pure 1)
  let static := BitVec.ofNat 64 static
  let mut all : Array Case := #[]
  for l in lines.drop 1 do
    match caseOf l with
    | some c => all := all.push c
    | none =>
      IO.println s!"{path}: a line not read: {l.take 80}"
      return 1
  if all.isEmpty then
    IO.println "no cases"
    return 1
  let (fpcrMask, fpsrMask) := masks all
  let ctx : Ctx := { sym := fun _ => static, fpcrMask, fpsrMask }
  let mut bad := 0
  for c in all do
    let d := differences ctx static c
    unless d.isEmpty do
      bad := bad + 1
      IO.println s!"{c.text}: {d}"
  IO.println s!"{all.size} cases, {bad} where the model is not the hardware; FPCR's mask {fpcrMask.toHex}, FPSR's {fpsrMask.toHex}"
  return if bad = 0 then 0 else 1

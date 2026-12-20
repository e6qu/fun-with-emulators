import Arm
import Cases

/-!
# The model against the hardware

`lake exe cosim` runs the model (`Arm.exec`) on each case tools/arm-cosim.py
ran on the hardware (Cases.lean, made there), from the registers and
memory the case began with, and prints each case that ends other than the
hardware ended it: a general register (but x16, the cases' context, and
x18, the platform's), the stack pointer, the flags, FPSR, FPCR, a SIMD&FP
register, a cell of the case's memory, or the way a branch went. It fails
if any does, or if there are no cases.

Which bits of FPCR and FPSR a write sets is the machine's: taken as every
bit the cases' FPCR and FPSR were seen to hold (each case begins with them
as random values written), which every write is then checked against.
-/

open Arm Cosim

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
def stateOf (c : Case) (a : Array Word) : State :=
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
def masks : Word × Word :=
  all.foldl (fun (m, n) c => (m ||| word c.before wFpcr, n ||| word c.before wFpsr)) (0, 0)

def ctx : Ctx := { sym := fun _ => static, fpcrMask := masks.1, fpsrMask := masks.2 }

/-- The model's run of a case's instructions: the state it ends in, or
how it stopped. -/
def runCase (c : Case) : Except String State :=
  c.insns.foldlM (init := stateOf c c.before) fun s i =>
    match exec ctx i { s with pc := 0 } with
    | .go s' => .ok s'
    | .stop r _ => .error s!"stopped: {repr r}"

/-- What differs between the model's end of case `c` and the hardware's. -/
def differences (c : Case) : List String :=
  match runCase c with
  | .error e => [e]
  | .ok s =>
    let hw := stateOf c c.after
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

def main : IO UInt32 := do
  if all.isEmpty then
    IO.println "no cases"
    return 1
  let mut bad := 0
  for c in all do
    let d := differences c
    unless d.isEmpty do
      bad := bad + 1
      IO.println s!"{c.text}: {d}"
  IO.println s!"{all.size} cases, {bad} where the model is not the hardware; FPCR's mask {masks.1.toHex}, FPSR's {masks.2.toHex}"
  return if bad = 0 then 0 else 1

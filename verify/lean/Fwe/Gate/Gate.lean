import Fwe.Gate.Code
import Fwe.Gate.Bits

/-!
# The system-call gate keeps the guest's registers

fwe's system-call gate (`_fwe_gate`, crates/native/src/gate.rs; its
instructions in Code.lean, as tools/gen-gate.py reads them there) saves
the guest's registers into the thread's block, calls the call's Rust half
on the gate's stack, and, when the call changed nothing but `x0` and no
signal came, puts them back and returns to the stub. Proved here, on the
model of the instructions of verify/arm (which tools/arm-cosim.py tests
against the hardware):

- `gate_saves`: from the gate's first instruction to the call of the Rust
  half, the block holds every register the guest had (`x0` and `x30` from
  the scratch slots the stub put them in), and nothing but the block's
  cells is written: no memory below the guest's stack pointer, nor
  anywhere else.
- `gate_restores`: from the Rust half's return with `x0` 0 to the gate's
  `ret`, every register is what the block holds, and nothing is written
  but the block's `active` word.

What each takes of the machine and of fwe's other code is a hypothesis:
`Layout` (where the statics, the TSD slots and the block are, aligned and
apart) and `Comes` (what the Rust half returns with).
-/

open Arm

namespace Fwe.Gate

set_option maxHeartbeats 20000000
set_option maxRecDepth 100000

/-- The thread's TSD base, as the gate takes it: `TPIDRRO_EL0` with its
low three bits clear. -/
def tsd (s : State) : Word := s.tpidrro &&& 0xfffffffffffffff8#64

/-- Static `i`'s address as the gate forms it: `adrp`'s page, then its
offset there. -/
def symAt (ctx : Ctx) (i : Nat) : Word := page (ctx.sym i) + pageoff (ctx.sym i)

/-- Where the gate finds what it keeps, in a state `s`: the statics that
hold the TSD slots' offsets (the block's, the scratch slots of `x0` and
`x30`), the slots, and the thread's block `B` the first slot holds, each
aligned, and none of them a cell of the block. -/
structure Layout (ctx : Ctx) (s : State) (B : Word) : Prop where
  block : s.mem (tsd s + s.mem (symAt ctx 0)) = B
  alB : B.toNat % 8 = 0
  al0 : Word.aligned (symAt ctx 0) 8 = true
  al1 : Word.aligned (symAt ctx 1) 8 = true
  al2 : Word.aligned (symAt ctx 2) 8 = true
  alG : Word.aligned (tsd s + s.mem (symAt ctx 0)) 8 = true
  alX0 : Word.aligned (tsd s + s.mem (symAt ctx 1)) 8 = true
  alX30 : Word.aligned (tsd s + s.mem (symAt ctx 2)) 8 = true
  apart0 : ∀ k, k < 840 → symAt ctx 0 ≠ B + BitVec.ofNat 64 k
  apart1 : ∀ k, k < 840 → symAt ctx 1 ≠ B + BitVec.ofNat 64 k
  apart2 : ∀ k, k < 840 → symAt ctx 2 ≠ B + BitVec.ofNat 64 k
  apartG : ∀ k, k < 840 → tsd s + s.mem (symAt ctx 0) ≠ B + BitVec.ofNat 64 k
  apartX0 : ∀ k, k < 840 → tsd s + s.mem (symAt ctx 1) ≠ B + BitVec.ofNat 64 k
  apartX30 : ∀ k, k < 840 → tsd s + s.mem (symAt ctx 2) ≠ B + BitVec.ofNat 64 k

/-- What the block holds once the gate has saved the registers of `s`,
`x0` and `x30` being the guest's (from their scratch slots), in `s'`, at
the call of the Rust half. -/
structure Saved (s s' : State) (B x0 x30 : Word) : Prop where
  pc : s'.pc = at_call
  r0 : s'.mem B = x0
  r1 : s'.mem (B + 8#64) = s.x 1
  regs : ∀ i ∈ [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29], s'.mem (B + BitVec.ofNat 64 (8 * i)) = s.x i
  r18 : s'.mem (B + 144#64) = tsd s
  r30 : s'.mem (B + 240#64) = x30
  sp : s'.mem (B + 248#64) = s.sp
  nzcv : s'.mem (B + 264#64) = s.nzcvWord
  q : ∀ i ∈ [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31], s'.mem (B + BitVec.ofNat 64 (272 + 16 * i)) = (s.q i).extractLsb' 0 64 ∧
    s'.mem (B + BitVec.ofNat 64 (280 + 16 * i)) = (s.q i).extractLsb' 64 64
  fp : s'.mem (B + 784#64) = s.fpcr.extractLsb' 0 32 ++ s.fpsr.extractLsb' 0 32
  ret : s'.mem (B + 800#64) = s.x 30
  active : s'.mem (B + 808#64) = 1#64
  kept : ∀ k ∈ [816, 824, 832], s'.mem (B + BitVec.ofNat 64 k) = s.mem (B + BitVec.ofNat 64 k)
  stack : s'.sp = s.mem (B + 832#64)
  tpidrro : s'.tpidrro = s.tpidrro
  /-- Nothing but the block's cells is written. -/
  frame : ∀ a, a ≠ B → (∀ k, k < 840 → a ≠ B + BitVec.ofNat 64 k) → s'.mem a = s.mem a

/-- The memory facts `simp` takes of a layout: each static and slot is
none of the block's cells, the first of them included. -/
theorem Layout.ne_base {ctx : Ctx} {s : State} {B : Word} (L : Layout ctx s B) :
    symAt ctx 0 ≠ B ∧ symAt ctx 1 ≠ B ∧ symAt ctx 2 ≠ B ∧
    tsd s + s.mem (symAt ctx 0) ≠ B ∧ tsd s + s.mem (symAt ctx 1) ≠ B ∧
    tsd s + s.mem (symAt ctx 2) ≠ B := by
  have h := fun (f : ∀ k, k < 840 → _ ≠ B + BitVec.ofNat 64 k) => f 0 (by decide)
  simp only [BitVec.ofNat_eq_ofNat, BitVec.add_zero] at h
  exact ⟨h L.apart0, h L.apart1, h L.apart2, h L.apartG, h L.apartX0, h L.apartX30⟩

theorem gate_saves (ctx : Ctx) (s : State) (B : Word) (hpc : s.pc = 0) (L : Layout ctx s B) :
    (run ctx gate (at_call + 1) s).elim False (fun r =>
      r.1 = .call sym_fwe_gate_call ∧
        Saved s r.2 B (s.mem (tsd s + s.mem (symAt ctx 1))) (s.mem (tsd s + s.mem (symAt ctx 2)))) := by
  obtain ⟨n0, n1, n2, nG, nX0, nX30⟩ := L.ne_base
  obtain ⟨hblk, hB, a0, a1, a2, aG, aX0, aX30, p0, p1, p2, pG, pX0, pX30⟩ := L
  simp only [symAt, tsd] at *
  simp [run, gate, at_call, exec, State.wr, State.wrsp, State.wrq, State.put, State.rd,
    State.base, State.next, State.goto, hpc, hblk, a0, a1, a2, aG, aX0, aX30,
    aligned_add hB, aligned_base hB, p0, p1, p2, pG, pX0, pX30, n0, n1, n2, nG, nX0, nX30,
    add_assoc, add_sub_assoc, lo_append, hi_append, sym_fwe_gate_call]
  constructor <;> simp [add_assoc, lo_append, hi_append]
  intro a ha hk
  simp [ha, hk _ (by decide)]

/-- The state `s` the Rust half returns in, for the gate's plain way out:
at the instruction after its call, with `x0` 0, the layout still as the
gate found it, and no signal since the call last looked (the block's
count of signals as it saw it). -/
structure Comes (ctx : Ctx) (s : State) (B : Word) : Prop where
  pc : s.pc = at_call + 1
  plain : s.x 0 = 0
  layout : Layout ctx s B
  quiet : s.mem (B + 816#64) = s.mem (B + 824#64)

/-- The registers of `s'`, at the gate's `ret`, as the block in `s`
holds them; and nothing written but the block's `active` word. -/
structure Restored (ctx : Ctx) (s s' : State) (B : Word) : Prop where
  r0 : s'.x 0 = s.mem B
  r1 : s'.x 1 = s.mem (B + 8#64)
  regs : ∀ i ∈ [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29], s'.x i = s.mem (B + BitVec.ofNat 64 (8 * i))
  r30 : s'.x 30 = s.mem (B + 800#64)
  sp : s'.sp = s.mem (B + 248#64)
  flags : (s'.n, s'.z, s'.c, s'.v) = ((s.setNzcv (s.mem (B + 264#64))).n,
    (s.setNzcv (s.mem (B + 264#64))).z, (s.setNzcv (s.mem (B + 264#64))).c,
    (s.setNzcv (s.mem (B + 264#64))).v)
  q : ∀ i ∈ [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31], s'.q i =
    s.mem (B + BitVec.ofNat 64 (280 + 16 * i)) ++ s.mem (B + BitVec.ofNat 64 (272 + 16 * i))
  fpsr : s'.fpsr =
    let w := ((s.mem (B + 784#64)).extractLsb' 0 32).zeroExtend 64
    if w = s.fpsr then s.fpsr else w &&& ctx.fpsrMask
  fpcr : s'.fpcr =
    let w := ((s.mem (B + 784#64)).extractLsb' 32 32).zeroExtend 64
    if w = s.fpcr then s.fpcr else w &&& ctx.fpcrMask
  mem : ∀ a, s'.mem a = if a = B + 808#64 then 0#64 else s.mem a

theorem gate_restores (ctx : Ctx) (s : State) (B : Word) (C : Comes ctx s B) :
    (run ctx gate 70 s).elim False (fun r => r.1 = .ret ∧ Restored ctx s r.2 B) := by
  obtain ⟨hpc, h0, L, hq⟩ := C
  obtain ⟨n0, n1, n2, nG, nX0, nX30⟩ := L.ne_base
  obtain ⟨hblk, hB, a0, a1, a2, aG, aX0, aX30, p0, p1, p2, pG, pX0, pX30⟩ := L
  simp only [symAt, tsd, at_call] at *
  by_cases hs : ((s.mem (B + 784#64)).extractLsb' 0 32).zeroExtend 64 = s.fpsr <;>
  by_cases hc : ((s.mem (B + 784#64)).extractLsb' 32 32).zeroExtend 64 = s.fpcr <;>
  simp [run, gate, exec, State.wr, State.wrsp, State.wrq, State.put, State.rd, State.base,
    State.next, State.goto, State.compare, State.setNzcv, hpc, h0, hq, hblk, a0, aG,
    aligned_add hB, aligned_base hB, p0, pG, n0, nG, add_assoc, add_sub_assoc, hs, hc,
    sub_eq_zero] <;>
  constructor <;> simp [hs, hc, add_assoc]

end Fwe.Gate

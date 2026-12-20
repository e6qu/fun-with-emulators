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
- `gate_keeps_registers`: the two together, for any Rust half that
  returns 0 and leaves alone what the way out reads but the guest's `x0`
  (`Returns`): the gate returns with every register as the guest had it
  but `x0` (the call's result), `x18` (the TSD base, which the stub holds
  there) and `x30` (the stub's return, which it takes back).

What each takes of the machine and of fwe's other code is a hypothesis:
`Layout` (where the statics, the TSD slots and the block are, aligned and
apart), `Comes` and `Returns` (what the Rust half returns with), and of
FPSR and FPCR that they hold only what a write keeps, in their low 32
bits; each of them is shown to hold of some state (`layout_holds`,
`comes_holds`, `returns_holds`).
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
  q : ∀ i ∈ [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31], s'.mem (B + BitVec.ofNat 64 (272 + 16 * i)) = (s.q i).1 ∧
    s'.mem (B + BitVec.ofNat 64 (280 + 16 * i)) = (s.q i).2
  fp : s'.mem (B + 784#64) = halves s.fpcr.toNat s.fpsr.toNat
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
    aligned_add8 hB, aligned_add4 hB, aligned_base8 hB, aligned_base4 hB, p0, p1, p2, pG, pX0,
    pX30, n0, n1, n2, nG, nX0, nX30, add_assoc, add_sub_assoc, lo32_halves, hi32_halves,
    halves_mod, sym_fwe_gate_call]
  constructor <;> simp [add_assoc, lo32_halves, hi32_halves, halves_mod]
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
    (s.mem (B + BitVec.ofNat 64 (272 + 16 * i)), s.mem (B + BitVec.ofNat 64 (280 + 16 * i)))
  fpsr : s'.fpsr =
    let w := BitVec.ofNat 64 (lo32 (s.mem (B + 784#64)))
    if w = s.fpsr then s.fpsr else w &&& ctx.fpsrMask
  fpcr : s'.fpcr =
    let w := BitVec.ofNat 64 (hi32 (s.mem (B + 784#64)))
    if w = s.fpcr then s.fpcr else w &&& ctx.fpcrMask
  mem : ∀ a, s'.mem a = if a = B + 808#64 then 0#64 else s.mem a

theorem gate_restores (ctx : Ctx) (s : State) (B : Word) (C : Comes ctx s B) :
    (run ctx gate 70 s).elim False (fun r => r.1 = .ret ∧ Restored ctx s r.2 B) := by
  obtain ⟨hpc, h0, L, hq⟩ := C
  obtain ⟨n0, n1, n2, nG, nX0, nX30⟩ := L.ne_base
  obtain ⟨hblk, hB, a0, a1, a2, aG, aX0, aX30, p0, p1, p2, pG, pX0, pX30⟩ := L
  simp only [symAt, tsd, at_call] at *
  by_cases hs : BitVec.ofNat 64 (lo32 (s.mem (B + 784#64))) = s.fpsr <;>
  by_cases hc : BitVec.ofNat 64 (hi32 (s.mem (B + 784#64))) = s.fpcr <;>
  simp [run, gate, exec, State.wr, State.wrsp, State.wrq, State.put, State.rd, State.base,
    State.next, State.goto, State.compare, State.setNzcv, hpc, h0, hq, hblk, a0, aG,
    aligned_add8 hB, aligned_add4 hB, aligned_base8 hB, aligned_base4 hB, p0, pG, n0, nG,
    add_assoc, add_sub_assoc, hs, hc,
    sub_eq_zero] <;>
  constructor <;> simp [hs, hc, add_assoc]

/-! ## The two together -/

/-- What a Rust half that returns 0 to the plain way out does, from the
state `s₁` the gate called it in to the one `s₂` it returns in: back at
the instruction after the call, `x0` 0, `TPIDRRO_EL0`, the statics and the
TSD slots as they were, every cell of the block below `active` as it was
but the guest's `x0` (its result) and `pc`, and no signal since it last
looked. -/
structure Returns (ctx : Ctx) (s₁ s₂ : State) (B : Word) : Prop where
  pc : s₂.pc = at_call + 1
  plain : s₂.x 0 = 0
  tpidrro : s₂.tpidrro = s₁.tpidrro
  statics : ∀ i ∈ [0, 1, 2], s₂.mem (symAt ctx i) = s₁.mem (symAt ctx i)
  slots : ∀ i ∈ [0, 1, 2],
    s₂.mem (tsd s₂ + s₂.mem (symAt ctx i)) = s₁.mem (tsd s₁ + s₁.mem (symAt ctx i))
  block : ∀ k, k < 808 → k ≠ 0 → k ≠ 256 →
    s₂.mem (B + BitVec.ofNat 64 k) = s₁.mem (B + BitVec.ofNat 64 k)
  quiet : s₂.mem (B + 816#64) = s₂.mem (B + 824#64)

/-- From the gate's first instruction, through a Rust half that returns
0 (`Returns`), to its `ret`: every register is the guest's but `x0` (the
call's result), `x18` (the TSD base) and `x30` (the stub's return, which
the stub takes back), where FPSR and FPCR hold only what a write keeps,
in their low 32 bits. -/
theorem gate_keeps_registers (ctx : Ctx) (s₀ : State) (B : Word) (hpc : s₀.pc = 0)
    (L : Layout ctx s₀ B)
    (hsr : s₀.fpsr.toNat < 2 ^ 32) (hcr : s₀.fpcr.toNat < 2 ^ 32)
    (msr : s₀.fpsr &&& ctx.fpsrMask = s₀.fpsr) (mcr : s₀.fpcr &&& ctx.fpcrMask = s₀.fpcr)
    (s₁ s₂ : State) (h₁ : run ctx gate (at_call + 1) s₀ = some (.call sym_fwe_gate_call, s₁))
    (R : Returns ctx s₁ s₂ B) :
    ∃ s₃, run ctx gate 70 s₂ = some (.ret, s₃) ∧
      s₃.x 0 = s₂.mem B ∧ s₃.x 1 = s₀.x 1 ∧
      (∀ i ∈ [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29], s₃.x i = s₀.x i) ∧
      s₃.x 18 = tsd s₀ ∧ s₃.x 30 = s₀.x 30 ∧ s₃.sp = s₀.sp ∧
      (s₃.n, s₃.z, s₃.c, s₃.v) = (s₀.n, s₀.z, s₀.c, s₀.v) ∧
      (∀ i ∈ [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31], s₃.q i = s₀.q i) ∧ s₃.fpsr = s₀.fpsr ∧ s₃.fpcr = s₀.fpcr := by
  have hS := gate_saves ctx s₀ B hpc L
  rw [h₁] at hS
  simp only [Option.elim] at hS
  obtain ⟨-, S⟩ := hS
  obtain ⟨n0, n1, n2, nG, nX0, nX30⟩ := L.ne_base
  have t₁ : tsd s₁ = tsd s₀ := by simp [tsd, S.tpidrro]
  have t₂ : tsd s₂ = tsd s₀ := by simp [tsd, R.tpidrro, S.tpidrro]
  have e0 : s₂.mem (symAt ctx 0) = s₀.mem (symAt ctx 0) := by
    rw [R.statics 0 (by simp)]; exact S.frame _ n0 L.apart0
  have e1 : s₂.mem (symAt ctx 1) = s₀.mem (symAt ctx 1) := by
    rw [R.statics 1 (by simp)]; exact S.frame _ n1 L.apart1
  have e2 : s₂.mem (symAt ctx 2) = s₀.mem (symAt ctx 2) := by
    rw [R.statics 2 (by simp)]; exact S.frame _ n2 L.apart2
  have L₂ : Layout ctx s₂ B :=
    { block := by
        rw [R.slots 0 (by simp), t₁, S.frame _ n0 L.apart0, S.frame _ nG L.apartG, L.block]
      alB := L.alB, al0 := L.al0, al1 := L.al1, al2 := L.al2
      alG := by rw [t₂, e0]; exact L.alG
      alX0 := by rw [t₂, e1]; exact L.alX0
      alX30 := by rw [t₂, e2]; exact L.alX30
      apart0 := L.apart0, apart1 := L.apart1, apart2 := L.apart2
      apartG := by rw [t₂, e0]; exact L.apartG
      apartX0 := by rw [t₂, e1]; exact L.apartX0
      apartX30 := by rw [t₂, e2]; exact L.apartX30 }
  have hR := gate_restores ctx s₂ B ⟨R.pc, R.plain, L₂, R.quiet⟩
  cases hrun : run ctx gate 70 s₂ with
  | none => rw [hrun] at hR; exact hR.elim
  | some r =>
    obtain ⟨r1, s₃⟩ := r
    rw [hrun] at hR
    simp only [Option.elim] at hR
    obtain ⟨hret, Rs⟩ := hR
    -- A cell the way out reads, through the Rust half, to what the gate saved.
    have blk : ∀ k, k < 808 → k ≠ 0 → k ≠ 256 →
        s₂.mem (B + BitVec.ofNat 64 k) = s₁.mem (B + BitVec.ofNat 64 k) := R.block
    refine ⟨s₃, by rw [hret], Rs.r0, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · have b := blk 8 (by decide) (by decide) (by decide)
      simp only [BitVec.ofNat_eq_ofNat] at b
      rw [Rs.r1, b, S.r1]
    · intro i hi
      have hi' : i ∈ [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29] := by simp at hi ⊢; omega
      have hk : 8 * i < 808 ∧ 8 * i ≠ 0 ∧ 8 * i ≠ 256 := by simp at hi; omega
      rw [Rs.regs i hi', blk (8 * i) hk.1 hk.2.1 hk.2.2, S.regs i hi]
    · have h := Rs.regs 18 (by simp)
      have b := blk 144 (by decide) (by decide) (by decide)
      simp only [BitVec.ofNat_eq_ofNat] at h b
      rw [h, b, S.r18]
    · have b := blk 800 (by decide) (by decide) (by decide)
      simp only [BitVec.ofNat_eq_ofNat] at b
      rw [Rs.r30, b, S.ret]
    · have b := blk 248 (by decide) (by decide) (by decide)
      simp only [BitVec.ofNat_eq_ofNat] at b
      rw [Rs.sp, b, S.sp]
    · have b := blk 264 (by decide) (by decide) (by decide)
      simp only [BitVec.ofNat_eq_ofNat] at b
      rw [Rs.flags, b, S.nzcv]
      have h := nzcv_back s₀
      simp only [State.setNzcv] at h ⊢
      exact h
    · intro i hi
      have hk : 280 + 16 * i < 808 ∧ 272 + 16 * i < 808 := by simp at hi; omega
      have hlo := blk (272 + 16 * i) hk.2 (by omega) (by simp at hi; omega)
      have hhi := blk (280 + 16 * i) hk.1 (by omega) (by simp at hi; omega)
      rw [Rs.q i hi, hlo, hhi, (S.q i hi).1, (S.q i hi).2]
    · have b := blk 784 (by decide) (by decide) (by decide)
      simp only [BitVec.ofNat_eq_ofNat] at b
      have w : BitVec.ofNat 64 (lo32 (s₂.mem (B + 784#64))) = s₀.fpsr := by
        rw [b, S.fp, lo32_halves, widen_nat _ hsr]
      rw [Rs.fpsr]
      simp only [w]
      split
      · next h => exact h.symm
      · exact msr
    · have b := blk 784 (by decide) (by decide) (by decide)
      simp only [BitVec.ofNat_eq_ofNat] at b
      have w : BitVec.ofNat 64 (hi32 (s₂.mem (B + 784#64))) = s₀.fpcr := by
        rw [b, S.fp, hi32_halves, widen_nat _ hcr]
      rw [Rs.fpcr]
      simp only [w]
      split
      · next h => exact h.symm
      · exact mcr

/-! ## The hypotheses hold together

A machine laid out as `Layout` asks, and the Rust half's return as `Comes`
and `Returns` ask: so no theorem above is of states none can be in. -/

/-- A context: statics at `0x1000`, `0x1008`, `0x1010`. -/
def ctx₀ : Ctx := { sym := fun i => 0x1000#64 + BitVec.ofNat 64 (8 * i), fpcrMask := 0, fpsrMask := 0 }

/-- A state: the TSD base `0x2000`, the statics holding offsets `0x10`,
`0x18`, `0x20`, and the block, at `0x10000`, named by the first slot. -/
def state₀ (pc : Nat) : State where
  x _ := 0
  sp := 0
  q _ := 0
  n := false
  z := false
  c := false
  v := false
  fpsr := 0
  fpcr := 0
  tpidrro := 0x2000#64
  mem a :=
    if a = 0x1000#64 then 0x10#64
    else if a = 0x1008#64 then 0x18#64
    else if a = 0x1010#64 then 0x20#64
    else if a = 0x2010#64 then 0x10000#64
    else 0
  pc := pc

theorem layout_holds : ∃ ctx s B, Layout ctx s B :=
  ⟨ctx₀, state₀ 0, 0x10000#64, by
    constructor <;> decide⟩

theorem comes_holds : ∃ ctx s B, Comes ctx s B :=
  ⟨ctx₀, state₀ (at_call + 1), 0x10000#64, by
    constructor
    · rfl
    · rfl
    · constructor <;> decide
    · decide⟩

theorem returns_holds : ∃ ctx s₁ s₂ B, Returns ctx s₁ s₂ B :=
  ⟨ctx₀, state₀ (at_call + 1), state₀ (at_call + 1), 0x10000#64,
    ⟨rfl, rfl, rfl, fun _ _ => rfl, fun _ _ => rfl, fun _ _ _ _ => rfl, by decide⟩⟩

end Fwe.Gate

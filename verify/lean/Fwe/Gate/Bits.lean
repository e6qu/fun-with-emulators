import Arm
import Mathlib.Data.BitVec

/-!
# What the gate's proofs take of words and their halves

Alignment of an address a whole number of bytes past an aligned one, a
word's halves put together and taken apart again, and the flags as `mrs`
reads them and `msr` sets them: each proved from Lean's own definitions of
bit vectors and numbers.
-/

open Arm

namespace Fwe.Gate

/-- An address `k` bytes past `B` (a multiple of 8) is a multiple of 8 as
`k` is. -/
theorem aligned_add8 {B : Word} (hB : B.toNat % 8 = 0) (k : Nat) :
    Word.aligned (B + BitVec.ofNat 64 k) 8 = (k % 8 == 0) := by
  simp only [Word.aligned, BitVec.toNat_add, BitVec.toNat_ofNat, Nat.reducePow]
  congr 1
  omega

/-- An address `k` bytes past `B` (a multiple of 8) is a multiple of 4 as
`k` is. -/
theorem aligned_add4 {B : Word} (hB : B.toNat % 8 = 0) (k : Nat) :
    Word.aligned (B + BitVec.ofNat 64 k) 4 = (k % 4 == 0) := by
  simp only [Word.aligned, BitVec.toNat_add, BitVec.toNat_ofNat, Nat.reducePow]
  congr 1
  omega

theorem aligned_base8 {B : Word} (hB : B.toNat % 8 = 0) : Word.aligned B 8 = true := by
  simp [Word.aligned, hB]

theorem aligned_base4 {B : Word} (hB : B.toNat % 8 = 0) : Word.aligned B 4 = true := by
  have h : B.toNat % 4 = 0 := by omega
  simp [Word.aligned, h]

theorem lo32_halves (h l : Nat) : lo32 (halves h l) = l % 2 ^ 32 := by
  simp only [lo32, halves, BitVec.toNat_ofNat, Nat.reducePow]
  omega

theorem hi32_halves (h l : Nat) : hi32 (halves h l) = h % 2 ^ 32 := by
  simp only [hi32, halves, BitVec.toNat_ofNat, Nat.reducePow]
  omega

theorem halves_mod (h l : Nat) : halves h (l % 4294967296) = halves h l := by
  simp only [halves, Nat.reducePow, Nat.mod_mod]

/-- A `cmp`'s zero flag: the difference is zero just when the two are one. -/
theorem sub_eq_zero_word (a b : Word) : (a - b = 0#64) = (a = b) := by
  rw [show (0#64 : Word) = 0 from rfl]
  exact propext sub_eq_zero

/-- A word whose high half is zero, its low half widened again. -/
theorem widen_lo32 (w : Word) (h : w.toNat < 2 ^ 32) : BitVec.ofNat 64 (lo32 w) = w := by
  apply BitVec.eq_of_toNat_eq
  simp only [lo32, BitVec.toNat_ofNat, Nat.reducePow] at h ⊢
  omega

/-- `n` (below `2 ^ 32`) widened is the word of it. -/
theorem widen_nat (w : Word) (h : w.toNat < 2 ^ 32) :
    BitVec.ofNat 64 (w.toNat % 2 ^ 32) = w := by
  apply BitVec.eq_of_toNat_eq
  simp only [BitVec.toNat_ofNat, Nat.reducePow] at h ⊢
  omega

/-- The flags, as `mrs nzcv` reads them and `msr nzcv` sets them again. -/
theorem nzcv_back (s : State) :
    ((s.setNzcv s.nzcvWord).n, (s.setNzcv s.nzcvWord).z, (s.setNzcv s.nzcvWord).c,
      (s.setNzcv s.nzcvWord).v) = (s.n, s.z, s.c, s.v) := by
  cases hn : s.n <;> cases hz : s.z <;> cases hc : s.c <;> cases hv : s.v <;>
    simp [State.setNzcv, State.nzcvWord, hn, hz, hc, hv] <;> decide

end Fwe.Gate

import Arm
import Mathlib.Data.BitVec

/-!
# What the gate's proofs take of words and their halves

Alignment of an address a whole number of bytes past an aligned one, and
the halves of a word put together again: each proved from Lean's own
definitions of bit vectors.
-/

open Arm

namespace Fwe.Gate

/-- An address `k` bytes past `B` (a multiple of 8) is aligned to `n`
(which divides 8) as `k` is. -/
theorem aligned_add {B : Word} (hB : B.toNat % 8 = 0) (k n : Nat) (hn : n ∣ 8) :
    Word.aligned (B + BitVec.ofNat 64 k) n = (k % n == 0) := by
  unfold Word.aligned
  have h64 : n ∣ 2 ^ 64 := Nat.dvd_trans hn (by norm_num)
  have hBn : B.toNat % n = 0 :=
    Nat.mod_eq_zero_of_dvd (Nat.dvd_trans hn (Nat.dvd_of_mod_eq_zero hB))
  rw [BitVec.toNat_add, BitVec.toNat_ofNat, Nat.mod_mod_of_dvd _ h64, Nat.add_mod, hBn,
    Nat.mod_mod_of_dvd _ h64, Nat.zero_add, Nat.mod_mod]

/-- `B` itself (a multiple of 8) is aligned to any `n` dividing 8. -/
theorem aligned_base {B : Word} (hB : B.toNat % 8 = 0) (n : Nat) (hn : n ∣ 8) :
    Word.aligned B n = true := by
  unfold Word.aligned
  have hBn : B.toNat % n = 0 :=
    Nat.mod_eq_zero_of_dvd (Nat.dvd_trans hn (Nat.dvd_of_mod_eq_zero hB))
  simp [hBn]

theorem lo_append (x y : BitVec 32) : (x ++ y).extractLsb' 0 32 = y := by
  ext i hi
  simp [BitVec.getElem_extractLsb', BitVec.getLsbD_append, hi, BitVec.getLsbD_eq_getElem]

theorem hi_append (x y : BitVec 32) : (x ++ y).extractLsb' 32 32 = x := by
  ext i hi
  have h : ¬ 32 + i < 32 := by omega
  simp [BitVec.getElem_extractLsb', BitVec.getLsbD_append, h, hi, BitVec.getLsbD_eq_getElem]

/-- A SIMD&FP register stored as two cells and loaded again. -/
theorem hi_lo (v : BitVec 128) : v.extractLsb' 64 64 ++ v.extractLsb' 0 64 = v := by
  ext i hi
  by_cases h : i < 64
  · simp [BitVec.getElem_append, BitVec.getElem_extractLsb', h, BitVec.getLsbD_eq_getElem, hi]
  · have e : 64 + (i - 64) = i := by omega
    have h' : i - 64 < 64 := by omega
    simp [BitVec.getElem_append, BitVec.getElem_extractLsb', h, h', e,
      BitVec.getLsbD_eq_getElem, hi]

/-- A word whose high half is zero, its low half taken and widened again. -/
theorem lo_widen (w : Word) (h : w.toNat < 2 ^ 32) :
    (w.extractLsb' 0 32).zeroExtend 64 = w := by
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_extractLsb', Nat.mod_eq_of_lt h]

/-- The flags, as `mrs nzcv` reads them and `msr nzcv` sets them again. -/
theorem nzcv_back (s : State) :
    ((s.setNzcv s.nzcvWord).n, (s.setNzcv s.nzcvWord).z, (s.setNzcv s.nzcvWord).c,
      (s.setNzcv s.nzcvWord).v) = (s.n, s.z, s.c, s.v) := by
  cases hn : s.n <;> cases hz : s.z <;> cases hc : s.c <;> cases hv : s.v <;>
    simp [State.setNzcv, State.nzcvWord, hn, hz, hc, hv] <;> decide

end Fwe.Gate

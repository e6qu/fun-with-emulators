import Fwe.Addrspace.Index
/-!
# The VM's page tables: walks stay in the pool, and fwe's pages stay fwe's

Of `crates/addrspace/src/pagetables.rs`, translated by Aeneas
(`Funs.lean`). The tables reach their memory only through the trait
`Pool`; the proofs hold for any pool that does what its methods say
(`LawfulPool`): its tables' descriptors, as Lean sees them, are `mem`, the
tables it has handed out and not taken back are `used`, a read or write
answers only for a table it handed out and an index below 512 (so a proof
that a call succeeds shows every access it makes is one the pool's raw
memory allows), and a table it hands out is none it had out already.

This file: the pool's laws and the descriptors' arithmetic.
-/
open Aeneas Aeneas.Std Result
namespace fwe_addrspace

variable {P : Type}

/-- A pool that does what `Pool` says. -/
structure LawfulPool (PoolInst : pagetables.Pool P) where
  mem : P → Nat → Nat → Std.U64
  used : P → Nat → Prop
  rd_eq : ∀ p (t : pagetables.Ipa) (i : Std.U64), used p t.val → i.val < 512 →
    PoolInst.read p t i = ok (mem p t.val i.val)
  wr : P → pagetables.Ipa → Std.U64 → Std.U64 → P
  wr_eq : ∀ p t i d, used p t.val → i.val < 512 → PoolInst.write p t i d = ok (wr p t i d)
  wr_mem : ∀ p t i d,
    mem (wr p t i d) = fun t' i' => if t' = t.val ∧ i' = i.val then d else mem p t' i'
  wr_used : ∀ p t i d, used (wr p t i d) = used p
  clr : P → pagetables.Ipa → P
  clr_eq : ∀ p t, used p t.val → PoolInst.clear p t = ok (clr p t)
  clr_mem : ∀ p t, mem (clr p t) = fun t' i' => if t' = t.val then 0#u64 else mem p t' i'
  clr_used : ∀ p t, used (clr p t) = used p
  bar : P → P
  bar_eq : ∀ p, PoolInst.barrier p = ok (bar p)
  bar_mem : ∀ p, mem (bar p) = mem p
  bar_used : ∀ p, used (bar p) = used p
  alc : P → Option pagetables.Ipa × P
  alc_eq : ∀ p, PoolInst.alloc p = ok (alc p)
  alc_mem : ∀ p, mem (alc p).2 = mem p
  alc_some : ∀ p t, (alc p).1 = some t →
    ¬ used p t.val ∧ used (alc p).2 = fun x => used p x ∨ x = t.val
  alc_none : ∀ p, (alc p).1 = none → used (alc p).2 = used p
  fre : P → pagetables.Ipa → P
  fre_eq : ∀ p t, PoolInst.free p t = ok (fre p t)
  fre_mem : ∀ p t, mem (fre p t) = mem p
  fre_used : ∀ p t, used (fre p t) = fun x => used p x ∧ x ≠ t.val

/-! ## Descriptors -/

theorem shift_mod (x s : Nat) : (x >>> s) &&& 511 = x / 2 ^ s % 512 := by
  rw [Nat.shiftRight_eq_div_pow]
  exact Nat.and_two_pow_sub_one_eq_mod (x / 2 ^ s) 9

/-- The index of `va`'s descriptor at `level`: nine bits of it. -/
def ix (va : Nat) (level : Nat) : Nat := va / 2 ^ (12 + 9 * (3 - level)) % 512

theorem ix_lt (va level : Nat) : ix va level < 512 := Nat.mod_lt _ (by decide)

theorem index_spec (va : Std.U64) (l : Std.U32) (hl : l.val ≤ 3) :
    ∃ i : Std.U64, pagetables.index va l = ok i ∧ i.val = ix va.val l.val := by
  obtain ⟨a, ha, hav⟩ := exists_ok_of_spec (UScalar.sub_spec (x := 3#u32) (y := l) (by simp; omega))
  obtain ⟨b, hb, hbv⟩ := exists_ok_of_spec (UScalar.mul_spec (x := 9#u32) (y := a)
    (by simp at hav ⊢; scalar_tac))
  obtain ⟨c, hc, hcv⟩ := exists_ok_of_spec (UScalar.add_spec (x := 12#u32) (y := b)
    (by simp at hav hbv ⊢; scalar_tac))
  obtain ⟨d, hd, hdv⟩ := exists_ok_of_spec (UScalar.ShiftRight_spec va c
    (by simp at hav hbv hcv ⊢; omega))
  refine ⟨d &&& 511#u64, ?_, ?_⟩
  · unfold pagetables.index
    simp [ha, hb, hc, hd, pagetables.TABLE_ENTRIES]
  · simp only [UScalar.val_and, hdv.1]
    simp at hav hbv hcv
    rw [show (511#u64 : Std.U64).val = 511 by rfl, shift_mod]
    unfold ix
    congr 3
    omega

/-- Whether a descriptor at levels 0 to 2 links a table: bits 0 and 1. -/
theorem is_table_eq (d : Std.U64) :
    pagetables.is_table d = ok (decide (d.val % 4 = 3)) := by
  unfold pagetables.is_table
  have h3 : pagetables.VALID ||| pagetables.TABLE = 3#u64 := by
    unfold pagetables.VALID pagetables.TABLE; decide
  simp only [lift, bind_ok, h3]
  congr 1
  rw [decide_eq_decide, UScalar.eq_equiv, UScalar.val_and]
  rw [show (3#u64 : Std.U64).val = 3 by rfl]
  exact ⟨fun h => by rw [← h, Nat.and_two_pow_sub_one_eq_mod _ 2]; rfl,
    fun h => by rw [show (3 : Nat) = 2 ^ 2 - 1 by rfl, Nat.and_two_pow_sub_one_eq_mod, h]⟩

/-- The table a table descriptor links. -/
theorem next_table_eq (d : Std.U64) :
    pagetables.next_table d = ok (d &&& pagetables.ADDR_MASK) := by
  unfold pagetables.next_table
  simp [lift]

/-- A table on a page boundary below 2⁴⁸, linked: the descriptor links it. -/
theorem link_bits (n : Std.U64) (h₁ : n.val % 4096 = 0) (h₂ : n.val < 2 ^ 48) :
    ((n ||| pagetables.VALID ||| pagetables.TABLE).val % 4 = 3) ∧
      (n ||| pagetables.VALID ||| pagetables.TABLE) &&& pagetables.ADDR_MASK = n := by
  have hm : n &&& 4095#u64 = 0#u64 := by
    apply (UScalar.eq_equiv _ _).mpr
    rw [UScalar.val_and, show (4095#u64 : Std.U64).val = 2 ^ 12 - 1 by rfl,
      Nat.and_two_pow_sub_one_eq_mod, h₁]
    rfl
  have hl : n < 281474976710656#u64 := (UScalar.lt_equiv _ _).mpr (by simpa using h₂)
  unfold pagetables.VALID pagetables.TABLE pagetables.ADDR_MASK
  constructor
  · have : (n ||| 1#u64 ||| 2#u64) &&& 3#u64 = 3#u64 := by bv_tac 64
    have hv := congrArg UScalar.val this
    rw [UScalar.val_and, show (3#u64 : Std.U64).val = 2 ^ 2 - 1 by rfl,
      Nat.and_two_pow_sub_one_eq_mod] at hv
    simpa using hv
  · bv_tac 64

end fwe_addrspace

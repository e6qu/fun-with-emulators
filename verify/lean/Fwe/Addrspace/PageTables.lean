import Fwe.Addrspace.Index
/-!
# The VM's page tables: walks stay in the pool, and fwe's pages stay fwe's

Of `crates/addrspace/src/pagetables.rs`, translated by Aeneas
(`Funs.lean`). The tables reach their memory only through the trait
`Pool`; the proofs hold for any pool that does what its methods say
(`LawfulPool`): its tables' descriptors, as Lean sees them, are `mem`, the
tables it has handed out and not taken back are `used`, a read, write,
clear or free answers only for a table it has out and an index below 512
(so a proof that a call succeeds shows every access it makes is one the
pool's raw memory allows), and a table it hands out is none it has out.
`PoolModel.lean` builds a pool that keeps these, and the VM's pool is
tested against them (`crates/native/src/hv/vm.rs`).

What the code checks is proved from the check, not assumed: where a table
the pool hands out lies is no law. `alloc_table` checks it is in the
pool's range, and the theorems of the calls that make tables say they
either panic by that check, exactly when the pool breaks its range
(`Refused`, `PoolInRange`), or succeed and keep the invariant.
-/
open Aeneas Aeneas.Std Result
namespace fwe_addrspace

variable {P : Type} {PoolInst : pagetables.Pool P}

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
  /-- Freeing a table the pool has out (only such frees are lawful: a pool
  that keeps a free list hands a table freed twice out twice). -/
  fre_eq : ∀ p t, used p t.val → PoolInst.free p t = ok (fre p t)
  fre_mem : ∀ p t, mem (fre p t) = mem p
  fre_used : ∀ p t, used (fre p t) = fun x => used p x ∧ x ≠ t.val

/-! ## Descriptors -/

theorem shift_mod (x s : Nat) : (x >>> s) &&& 511 = x / 2 ^ s % 512 := by
  rw [Nat.shiftRight_eq_div_pow]
  exact Nat.and_two_pow_sub_one_eq_mod (x / 2 ^ s) 9

/-- The index of `va`'s descriptor at `level`: nine bits of it. -/
def ix (va : Nat) (level : Nat) : Nat := va / 2 ^ (12 + 9 * (3 - level)) % 512

theorem ix_lt (va level : Nat) : ix va level < 512 := Nat.mod_lt _ (by decide)

theorem u32_3 : (3#u32 : Std.U32).val = 3 := by scalar_tac

theorem index_spec (va : Std.U64) (l : Std.U32) (hl : l.val ≤ 3) :
    ∃ i : Std.U64, pagetables.index va l = ok i ∧ i.val = ix va.val l.val := by
  obtain ⟨a, ha, hav⟩ := exists_ok_of_spec (UScalar.sub_spec (x := 3#u32) (y := l) (by simp <;> omega))
  obtain ⟨b, hb, hbv⟩ := exists_ok_of_spec (UScalar.mul_spec (x := 9#u32) (y := a)
    (by simp at hav ⊢; scalar_tac))
  obtain ⟨c, hc, hcv⟩ := exists_ok_of_spec (UScalar.add_spec (x := 12#u32) (y := b)
    (by simp at hav hbv ⊢; scalar_tac))
  obtain ⟨d, hd, hdv⟩ := exists_ok_of_spec (UScalar.ShiftRight_spec va c
    (by simp at hav hbv hcv ⊢; omega))
  have hTE : pagetables.TABLE_ENTRIES.val = 512 := by unfold pagetables.TABLE_ENTRIES; decide
  obtain ⟨z, hz, hzv⟩ := sub_ok pagetables.TABLE_ENTRIES 1#u64 (by rw [hTE]; decide)
  have hz' : z.val = 511 := by rw [hzv, hTE]; decide
  refine ⟨d &&& z, ?_, ?_⟩
  · unfold pagetables.index
    simp [ha, hb, hc, hd, hz]
  · simp only [UScalar.val_and, hdv.1, hz']
    simp at hav hbv hcv
    rw [shift_mod]
    unfold ix
    congr 3
    omega

/-- Whether a descriptor at levels 0 to 2 links a table: bits 0 and 1. -/
theorem is_table_eq (d : Std.U64) :
    pagetables.is_table d = ok (decide (d.val % 4 = 3)) := by
  have h3 : pagetables.VALID ||| pagetables.TABLE = 3#u64 := by
    unfold pagetables.VALID pagetables.TABLE; decide
  have hm : d.val &&& 3 = d.val % 4 := Nat.and_two_pow_sub_one_eq_mod d.val 2
  unfold pagetables.is_table
  simp only [lift, bind_ok, h3]
  have h3v : (3#u64 : Std.U64).val = 3 := by decide
  congr 1
  apply decide_eq_decide.mpr
  rw [UScalar.eq_equiv, UScalar.val_and, h3v, hm]

/-- The table a table descriptor links. -/
theorem next_table_eq (d : Std.U64) :
    pagetables.next_table d = ok (d &&& pagetables.ADDR_MASK) := by
  unfold pagetables.next_table
  simp [lift]

/-! ### Descriptor bits, checked by the kernel

The facts about descriptors' bits are proved in `Nat`, by the kernel's own
arithmetic on numerals, not by `bv_decide` (whose SAT step trusts Lean's
compiler and so rests on an axiom of its own). -/

theorem VALID_val : pagetables.VALID.val = 1 := by unfold pagetables.VALID; rfl
theorem TABLE_val : pagetables.TABLE.val = 2 := by unfold pagetables.TABLE; rfl
theorem ATTR_NORMAL_val : pagetables.ATTR_NORMAL.val = 0 := by unfold pagetables.ATTR_NORMAL; rfl
theorem AP_EL0_val : pagetables.AP_EL0.val = 64 := by unfold pagetables.AP_EL0; rfl
theorem AP_RO_val : pagetables.AP_RO.val = 128 := by unfold pagetables.AP_RO; rfl
theorem SH_INNER_val : pagetables.SH_INNER.val = 768 := by unfold pagetables.SH_INNER; rfl
theorem AF_val : pagetables.AF.val = 1024 := by unfold pagetables.AF; rfl
theorem NG_val : pagetables.NG.val = 2048 := by unfold pagetables.NG; rfl
theorem GP_val : pagetables.GP.val = 1125899906842624 := by unfold pagetables.GP; rfl
theorem PXN_val : pagetables.PXN.val = 9007199254740992 := by unfold pagetables.PXN; rfl
theorem UXN_val : pagetables.UXN.val = 18014398509481984 := by unfold pagetables.UXN; rfl
theorem ADDR_MASK_val : pagetables.ADDR_MASK.val = 281474976706560 := by
  unfold pagetables.ADDR_MASK; rfl

/-- The address mask's bits: 12 to 47. -/
theorem addr_mask_bits : ∀ i, i < 48 → 12 ≤ i → Nat.testBit 281474976706560 i = true := by
  decide

/-- A number on a page boundary below 2⁴⁸ is all address bits. -/
theorem mask_nat (n : Nat) (h₁ : n % 4096 = 0) (h₂ : n < 2 ^ 48) :
    n &&& 281474976706560 = n := by
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_and]
  by_cases hlo : i < 12
  · have h := Nat.testBit_mod_two_pow n 12 i
    rw [show (2 : Nat) ^ 12 = 4096 by rfl, h₁, Nat.zero_testBit] at h
    have hn : n.testBit i = false := by simpa [hlo] using h.symm
    rw [hn, Bool.false_and]
  · by_cases hhi : i < 48
    · rw [addr_mask_bits i hhi (by omega), Bool.and_true]
    · have hn : n.testBit i = false :=
        Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le h₂ (Nat.pow_le_pow_right (by decide) (by omega)))
      rw [hn, Bool.false_and]

/-- A table on a page boundary below 2⁴⁸, linked: the descriptor links it. -/
theorem link_bits (n : Std.U64) (h₁ : n.val % 4096 = 0) (h₂ : n.val < 2 ^ 48) :
    ((n ||| pagetables.VALID ||| pagetables.TABLE).val % 4 = 3) ∧
      (n ||| pagetables.VALID ||| pagetables.TABLE) &&& pagetables.ADDR_MASK = n := by
  have hm := mask_nat n.val h₁ h₂
  have h3 : n.val &&& 3 = 0 := by
    rw [show (3 : Nat) = 2 ^ 2 - 1 by rfl, Nat.and_two_pow_sub_one_eq_mod]
    omega
  constructor
  · show (n ||| pagetables.VALID ||| pagetables.TABLE).val % 2 ^ 2 = 3
    rw [← Nat.and_two_pow_sub_one_eq_mod]
    simp [UScalar.val_or, VALID_val, TABLE_val, Nat.and_or_distrib_right, h3]
  · apply (UScalar.eq_equiv _ _).mpr
    simp [UScalar.val_or, UScalar.val_and, VALID_val, TABLE_val, ADDR_MASK_val,
      Nat.and_or_distrib_right, hm]

/-! ## The walk -/

/-- The table descriptor `j` of table `T` links, if it links one. -/
def child (M : Nat → Nat → Std.U64) (T j : Nat) : Option Nat :=
  if (M T j).val % 4 = 3 then some ((M T j) &&& pagetables.ADDR_MASK).val else none

/-- The table a walk of `va` from root `r` reaches at `level`. -/
def tbl (M : Nat → Nat → Std.U64) (r va : Nat) : Nat → Option Nat
  | 0 => some r
  | k + 1 => match tbl M r va k with
    | none => none
    | some X => child M X (ix va k)

/-- The bits of `va` above those the tables down to `level` index: what a
walk to `level` depends on. -/
def pre (level va : Nat) : Nat := va / 2 ^ (12 + 9 * (4 - level))

theorem div_pow_mono {va va' a b : Nat} (hab : b ≤ a) (h : va / 2 ^ b = va' / 2 ^ b) :
    va / 2 ^ a = va' / 2 ^ a := by
  have : 2 ^ a = 2 ^ b * 2 ^ (a - b) := by rw [← Nat.pow_add]; congr 1; omega
  rw [this, ← Nat.div_div_eq_div_mul, ← Nat.div_div_eq_div_mul, h]

/-- A walk to `level` depends on the bits of `va` above it only. -/
theorem tbl_pre (M : Nat → Nat → Std.U64) (r : Nat) {va va' : Nat} :
    ∀ level, level ≤ 3 → (1 ≤ level → pre level va = pre level va') →
      tbl M r va level = tbl M r va' level := by
  intro level
  induction level with
  | zero => intro _ _; rfl
  | succ k ih =>
    intro hk hpre
    have hp := hpre (by omega)
    have hix : ix va k = ix va' k := by
      unfold ix
      unfold pre at hp
      rw [div_pow_mono (by omega) hp]
    have hrest : tbl M r va k = tbl M r va' k := by
      by_cases h : 1 ≤ k
      · apply ih (by omega)
        intro _
        unfold pre at hp ⊢
        exact div_pow_mono (by omega) hp
      · have : k = 0 := by omega
        subst this
        rfl
    simp only [tbl, hrest, hix]

/-- Two addresses whose walks end at the same slot of a level-3 table are
on the same page. -/
theorem same_page {va va' : Nat} (h₃ : pre 3 va = pre 3 va') (hix : ix va 3 = ix va' 3) :
    va / 4096 = va' / 4096 := by
  unfold pre at h₃
  unfold ix at hix
  simp only [show 12 + 9 * (4 - 3) = 21 by rfl, show 12 + 9 * (3 - 3) = 12 by rfl] at h₃ hix
  have e₁ : va / 2 ^ 12 = va / 2 ^ 12 / 512 * 512 + va / 2 ^ 12 % 512 := (Nat.div_add_mod' _ _).symm
  have e₂ : va' / 2 ^ 12 = va' / 2 ^ 12 / 512 * 512 + va' / 2 ^ 12 % 512 :=
    (Nat.div_add_mod' _ _).symm
  have d₁ : va / 2 ^ 12 / 512 = va / 2 ^ 21 := by rw [Nat.div_div_eq_div_mul]; rfl
  have d₂ : va' / 2 ^ 12 / 512 = va' / 2 ^ 21 := by rw [Nat.div_div_eq_div_mul]; rfl
  rw [d₁] at e₁
  rw [d₂] at e₂
  show va / 2 ^ 12 = va' / 2 ^ 12
  rw [e₁, e₂, h₃, hix]

/-- The walk is the same where the memory agrees on the slots it reads. -/
theorem tbl_congr (M M' : Nat → Nat → Std.U64) (r va : Nat) :
    ∀ level, (∀ k X, k < level → tbl M r va k = some X → M' X (ix va k) = M X (ix va k)) →
      tbl M' r va level = tbl M r va level := by
  intro level
  induction level with
  | zero => intro _; rfl
  | succ k ih =>
    intro h
    have hk := ih (fun k' X hk' hX => h k' X (by omega) hX)
    simp only [tbl, hk]
    split
    · rfl
    · rename_i X hX
      unfold child
      rw [h k X (by omega) hX]

/-- The page `va` is mapped to, if any: a valid level-3 descriptor. -/
def pg (M : Nat → Nat → Std.U64) (r va : Nat) : Option Std.U64 :=
  match tbl M r va 3 with
  | none => none
  | some T => if (M T (ix va 3)).val % 4 = 3 then some (M T (ix va 3)) else none

/-- A table of the pool's: on a page boundary inside the pool's range. -/
def InPool (b : pagetables.Bounds) (T : Nat) : Prop :=
  b.pool_start.val ≤ T ∧ T < b.pool_end.val ∧ T % 4096 = 0

/-- The pool hands out only tables on page boundaries inside the bounds'
pool range, each a whole page below its end: what `alloc_table` checks of
each table. Not a law of the pool: the proofs hold of any pool, and say
that a call panics, by that check, exactly where a pool breaks this. -/
def PoolInRange (LP : LawfulPool PoolInst) (b : pagetables.Bounds) : Prop :=
  ∀ p N, (LP.alc p).1 = some N → N.val % 4096 = 0 ∧ b.pool_start.val ≤ N.val ∧
    N.val < b.pool_end.val ∧ 4096 ≤ b.pool_end.val - N.val

/-- A call that makes tables, refused: the pool broke `PoolInRange`, and
`alloc_table`'s check panicked (no table outside the pool is linked). -/
def Refused (LP : LawfulPool PoolInst) (b : pagetables.Bounds) {α : Type} (r : Result α) : Prop :=
  ¬ PoolInRange LP b ∧ r = fail .assertionFailure

/-- The level-3 descriptor of fwe's EL1 code page at `ipa`. -/
def el1D (ipa : Std.U64) : Std.U64 :=
  (ipa &&& pagetables.ADDR_MASK) ||| pagetables.VALID ||| pagetables.TABLE |||
    pagetables.ATTR_NORMAL ||| pagetables.AP_RO ||| pagetables.SH_INNER ||| pagetables.AF |||
    pagetables.UXN

theorem el1_code_descriptor_eq (ipa : Std.U64) :
    pagetables.el1_code_descriptor ipa = ok (el1D ipa) := by
  unfold pagetables.el1_code_descriptor el1D
  simp [lift]

/-- The tables' invariant: every table a walk reaches is one the pool
handed out, inside its range; they form a tree (a table is reached at one
level only, by the addresses that share the bits above it); fwe's code
page is mapped as fwe's code; every guest page maps an IPA below the
guest's end; and the tables retired are out of the tree, held, and each
listed once. -/
structure Inv (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) : Prop where
  apart : t.bounds.code_va.val % 4096 = 0 ∧ t.bounds.code_va.val < 2 ^ 40 ∧
    t.bounds.guest_ipa_end.val ≤ t.bounds.pool_start.val ∧
    t.bounds.pool_end.val ≤ 2 ^ 48 ∧ t.bounds.guest_ipa_end.val % 4096 = 0 ∧
    t.bounds.pool_start.val ≤ t.bounds.pool_end.val ∧
    t.bounds.pool_end.val - t.bounds.pool_start.val ≤ 2 ^ 32
  root : LP.used t.pool t.root.val ∧ InPool t.bounds t.root.val
  tables : ∀ va level X, va < 2 ^ 40 → 1 ≤ level → level ≤ 3 →
    tbl (LP.mem t.pool) t.root.val va level = some X →
    LP.used t.pool X ∧ InPool t.bounds X ∧ X ≠ t.root.val
  tree : ∀ va va' level level' X, va < 2 ^ 40 → va' < 2 ^ 40 → 1 ≤ level → level ≤ 3 →
    1 ≤ level' → level' ≤ 3 →
    tbl (LP.mem t.pool) t.root.val va level = some X →
    tbl (LP.mem t.pool) t.root.val va' level' = some X →
    level = level' ∧ pre level va = pre level va'
  code : pg (LP.mem t.pool) t.root.val t.bounds.code_va.val = some (el1D t.bounds.code_ipa)
  guest : ∀ va d, va < t.bounds.code_va.val → pg (LP.mem t.pool) t.root.val va = some d →
    (d &&& pagetables.ADDR_MASK).val < t.bounds.guest_ipa_end.val
  retired : (∀ x ∈ t.retired.val, LP.used t.pool x.1.val ∧ InPool t.bounds x.1.val ∧
      ∀ va level, va < 2 ^ 40 → level ≤ 3 →
        tbl (LP.mem t.pool) t.root.val va level ≠ some x.1.val) ∧
    (t.retired.val.map (fun x => x.1.val)).Nodup

/-- The tables' invariant but for fwe's code page (which `new` maps last):
every table a walk reaches is one the pool
handed out, inside its range; they form a tree (a table is reached at one
level only, by the addresses that share the bits above it); fwe's code
page is mapped as fwe's code; every guest page maps an IPA below the
guest's end; and the tables retired are out of the tree, held, and each
listed once. -/
structure InvT (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) : Prop where
  apart : t.bounds.code_va.val % 4096 = 0 ∧ t.bounds.code_va.val < 2 ^ 40 ∧
    t.bounds.guest_ipa_end.val ≤ t.bounds.pool_start.val ∧
    t.bounds.pool_end.val ≤ 2 ^ 48 ∧ t.bounds.guest_ipa_end.val % 4096 = 0 ∧
    t.bounds.pool_start.val ≤ t.bounds.pool_end.val ∧
    t.bounds.pool_end.val - t.bounds.pool_start.val ≤ 2 ^ 32
  root : LP.used t.pool t.root.val ∧ InPool t.bounds t.root.val
  tables : ∀ va level X, va < 2 ^ 40 → 1 ≤ level → level ≤ 3 →
    tbl (LP.mem t.pool) t.root.val va level = some X →
    LP.used t.pool X ∧ InPool t.bounds X ∧ X ≠ t.root.val
  tree : ∀ va va' level level' X, va < 2 ^ 40 → va' < 2 ^ 40 → 1 ≤ level → level ≤ 3 →
    1 ≤ level' → level' ≤ 3 →
    tbl (LP.mem t.pool) t.root.val va level = some X →
    tbl (LP.mem t.pool) t.root.val va' level' = some X →
    level = level' ∧ pre level va = pre level va'
  guest : ∀ va d, va < t.bounds.code_va.val → pg (LP.mem t.pool) t.root.val va = some d →
    (d &&& pagetables.ADDR_MASK).val < t.bounds.guest_ipa_end.val
  retired : (∀ x ∈ t.retired.val, LP.used t.pool x.1.val ∧ InPool t.bounds x.1.val ∧
      ∀ va level, va < 2 ^ 40 → level ≤ 3 →
        tbl (LP.mem t.pool) t.root.val va level ≠ some x.1.val) ∧
    (t.retired.val.map (fun x => x.1.val)).Nodup

theorem Inv.toT {LP : LawfulPool PoolInst} {t : pagetables.PageTables P} (h : Inv LP t) :
    InvT LP t :=
  ⟨h.apart, h.root, h.tables, h.tree, h.guest, h.retired⟩

theorem InvT.withCode {LP : LawfulPool PoolInst} {t : pagetables.PageTables P} (h : InvT LP t)
    (hc : pg (LP.mem t.pool) t.root.val t.bounds.code_va.val = some (el1D t.bounds.code_ipa)) :
    Inv LP t :=
  ⟨h.apart, h.root, h.tables, h.tree, hc, h.guest, h.retired⟩

/-! ## Walking -/

/-- A walk that reaches nothing at a level reaches nothing past it. -/
theorem tbl_mono_none (M : Nat → Nat → Std.U64) (r v k : Nat) (h : tbl M r v k = none) :
    ∀ k', k ≤ k' → tbl M r v k' = none := by
  intro k' hk
  induction k' with
  | zero =>
    have : k = 0 := by omega
    subst this; exact h
  | succ k' ih =>
    by_cases hkk : k = k' + 1
    · subst hkk; exact h
    · show (match tbl M r v k' with | none => none | some X => child M X (ix v k')) = none
      rw [ih (by omega)]

/-- One step of a walk reads table `T`'s descriptor for `va` at `level` and
answers the table it links. -/
theorem step_spec (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) (T : pagetables.Ipa)
    (va : Std.U64) (l : Std.U32) (hl : l.val ≤ 3) (hU : LP.used t.pool T.val) :
    ∃ r, pagetables.PageTables.step PoolInst t T va l = ok r ∧
      r.map (fun x : Std.U64 => x.val) = child (LP.mem t.pool) T.val (ix va.val l.val) := by
  obtain ⟨i, hi, hiv⟩ := index_spec va l hl
  have hrd := LP.rd_eq t.pool T i hU (by rw [hiv]; exact ix_lt _ _)
  unfold child
  rw [← hiv]
  by_cases hv : (LP.mem t.pool T.val i.val).val % 4 = 3
  · refine ⟨some (LP.mem t.pool T.val i.val &&& pagetables.ADDR_MASK), ?_, by simp [hv]⟩
    unfold pagetables.PageTables.step
    simp [hi, hrd, is_table_eq, hv, next_table_eq]
  · refine ⟨none, ?_, by simp [hv]⟩
    unfold pagetables.PageTables.step
    simp [hi, hrd, is_table_eq, hv]

/-- The tables `leaf` answers for `va` are its walk's at levels 2 and 3. -/
theorem leaf_spec (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) (hinv : InvT LP t)
    (va : Std.U64) (hva : va.val < 2 ^ 40) :
    ∃ r, pagetables.PageTables.leaf PoolInst t va = ok r ∧
      (r = none ↔ tbl (LP.mem t.pool) t.root.val va.val 3 = none) ∧
      ∀ a b : pagetables.Ipa, r = some (a, b) →
        tbl (LP.mem t.pool) t.root.val va.val 2 = some a.val ∧
        tbl (LP.mem t.pool) t.root.val va.val 3 = some b.val := by
  set M := LP.mem t.pool
  set r := t.root.val
  have hroot := hinv.root.1
  -- A step's answer is the walk one level on.
  have next : ∀ (k : Nat) (X : Nat) (o : Option Std.U64), tbl M r va.val k = some X →
      o.map (fun x : Std.U64 => x.val) = child M X (ix va.val k) →
      tbl M r va.val (k + 1) = o.map (fun x : Std.U64 => x.val) := by
    intro k X o hX ho
    show (match tbl M r va.val k with | none => none | some Y => child M Y (ix va.val k)) = _
    rw [hX, ho]
  obtain ⟨r₁, hr₁, hr₁v⟩ := step_spec LP t t.root va 0#u32 (by decide) hroot
  have h₁ := next 0 r r₁ rfl hr₁v
  rcases r₁ with _ | l₁
  · refine ⟨none, by unfold pagetables.PageTables.leaf; simp [hr₁],
      ⟨fun _ => tbl_mono_none M r va.val 1 (by simpa using h₁) 3 (by decide), fun _ => rfl⟩,
      by simp⟩
  · have h₁' : tbl M r va.val 1 = some l₁.val := by simpa using h₁
    have hU₁ := (hinv.tables va.val 1 l₁.val hva (le_refl _) (by decide) h₁').1
    obtain ⟨r₂, hr₂, hr₂v⟩ := step_spec LP t l₁ va 1#u32 (by decide) hU₁
    have h₂ := next 1 l₁.val r₂ h₁' hr₂v
    rcases r₂ with _ | l₂
    · refine ⟨none, by unfold pagetables.PageTables.leaf; simp [hr₁, hr₂],
        ⟨fun _ => tbl_mono_none M r va.val 2 (by simpa using h₂) 3 (by decide), fun _ => rfl⟩,
        by simp⟩
    · have h₂' : tbl M r va.val 2 = some l₂.val := by simpa using h₂
      have hU₂ := (hinv.tables va.val 2 l₂.val hva (by decide) (by decide) h₂').1
      obtain ⟨r₃, hr₃, hr₃v⟩ := step_spec LP t l₂ va 2#u32 (by decide) hU₂
      have h₃ := next 2 l₂.val r₃ h₂' hr₃v
      rcases r₃ with _ | l₃
      · refine ⟨none, by unfold pagetables.PageTables.leaf; simp [hr₁, hr₂, hr₃],
          ⟨fun _ => (by simpa using h₃), fun _ => rfl⟩, by simp⟩
      · refine ⟨some (l₂, l₃), by unfold pagetables.PageTables.leaf; simp [hr₁, hr₂, hr₃],
          ⟨fun h => (by cases h), fun h => (by simp at h₃; rw [h₃] at h; cases h)⟩, ?_⟩
        intro a b h
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        exact ⟨h₂', by simpa using h₃⟩

/-! ## The walk after an edit -/

/-- The bits above level `l + 1`: those above `l`, then the index at `l`. -/
theorem pre_split (va l : Nat) (hl1 : 1 ≤ l) (hl : l ≤ 2) :
    pre (l + 1) va = 512 * pre l va + ix va l := by
  have e₁ : 12 + 9 * (4 - (l + 1)) = 12 + 9 * (3 - l) := by omega
  have e₂ : 12 + 9 * (4 - l) = 12 + 9 * (3 - l) + 9 := by omega
  have a₁ : pre l va = pre (l + 1) va / 512 := by
    unfold pre
    rw [e₁, e₂, Nat.pow_add, ← Nat.div_div_eq_div_mul]
  have a₂ : ix va l = pre (l + 1) va % 512 := by
    unfold pre ix
    rw [e₁]
  rw [a₁, a₂]
  exact (Nat.div_add_mod _ _).symm

/-- Two addresses that reach the same slot at `l` share the bits above
level `l + 1`. -/
theorem pre_of_slot {va va' l : Nat} (hl : l ≤ 2) (hva : va < 2 ^ 40) (hva' : va' < 2 ^ 40)
    (hp : 1 ≤ l → pre l va = pre l va') (hix : ix va l = ix va' l) :
    pre (l + 1) va = pre (l + 1) va' := by
  by_cases h : l = 0
  · subst h
    unfold pre ix at *
    simp only [show 12 + 9 * (4 - (0 + 1)) = 39 by rfl, show 12 + 9 * (3 - 0) = 39 by rfl] at *
    have h₁ : va / 2 ^ 39 < 512 := by
      apply Nat.div_lt_of_lt_mul; simp only [show (2 : Nat) ^ 39 * 512 = 2 ^ 48 by rfl]; omega
    have h₂ : va' / 2 ^ 39 < 512 := by
      apply Nat.div_lt_of_lt_mul; simp only [show (2 : Nat) ^ 39 * 512 = 2 ^ 48 by rfl]; omega
    rw [Nat.mod_eq_of_lt h₁, Nat.mod_eq_of_lt h₂] at hix
    exact hix
  · rw [pre_split va l (by omega) hl, pre_split va' l (by omega) hl, hp (by omega), hix]

/-- A fresh table `N` linked at slot `j` of `T`, the table walks reach at
`l` only: the walks through the slot reach `N` there, and nothing past it
(it is clear); every other walk is as it was. -/
theorem tbl_link (M M' : Nat → Nat → Std.U64) (r T j N l : Nat) (link : Std.U64) (hl : l ≤ 2)
    (hM' : ∀ X i, M' X i = if X = T ∧ i = j then link else if X = N then 0#u64 else M X i)
    (hlink : link.val % 4 = 3 ∧ (link &&& pagetables.ADDR_MASK).val = N)
    (hNT : N ≠ T)
    (hfresh : ∀ v k X, v < 2 ^ 40 → k ≤ 3 → tbl M r v k = some X → X ≠ N)
    (hlevel : ∀ v k, v < 2 ^ 40 → k ≤ 3 → k ≠ l → tbl M r v k ≠ some T) :
    ∀ v k, v < 2 ^ 40 → k ≤ 3 → tbl M' r v k =
      if tbl M r v l = some T ∧ ix v l = j ∧ l < k then
        (if k = l + 1 then some N else none)
      else tbl M r v k := by
  intro v k
  induction k with
  | zero => intro _ _; simp [tbl]
  | succ k ih =>
    intro hv hk
    have ih' := ih hv (by omega)
    have hz : ∀ i, child M' N i = none := by
      intro i
      unfold child
      rw [hM']
      have h0 : (0#u64 : Std.U64).val = 0 := by scalar_tac
      simp [hNT, h0]
    by_cases hthr : tbl M r v l = some T ∧ ix v l = j
    · rcases Nat.lt_trichotomy l k with hlt | heq | hgt
      · -- Past the new table.
        rw [if_pos ⟨hthr.1, hthr.2, hlt⟩] at ih'
        have hne : k + 1 ≠ l + 1 := by omega
        rw [if_pos ⟨hthr.1, hthr.2, by omega⟩, if_neg hne]
        show (match tbl M' r v k with | none => none | some X => child M' X (ix v k)) = none
        rw [ih']
        by_cases hk1 : k = l + 1
        · rw [if_pos hk1]
          exact hz (ix v k)
        · rw [if_neg hk1]
      · -- At the slot: the new table.
        subst heq
        rw [if_neg (by omega)] at ih'
        rw [if_pos ⟨hthr.1, hthr.2, by omega⟩, if_pos rfl]
        show (match tbl M' r v l with | none => none | some X => child M' X (ix v l)) = some N
        rw [ih', hthr.1]
        show child M' T (ix v l) = some N
        unfold child
        simp only [hM', show T = T ∧ ix v l = j from ⟨rfl, hthr.2⟩, and_self, ↓reduceIte,
          hlink.1, hlink.2]
      · -- Before the slot: as it was.
        rw [if_neg (by omega)] at ih'
        rw [if_neg (by omega)]
        show (match tbl M' r v k with | none => none | some X => child M' X (ix v k)) =
          (match tbl M r v k with | none => none | some X => child M X (ix v k))
        rw [ih']
        split
        · rfl
        · rename_i X hX
          have hXT : X ≠ T := fun h => hlevel v k hv (by omega) (by omega) (h ▸ hX)
          have hXN := hfresh v k X hv (by omega) hX
          unfold child
          simp only [hM', hXT, hXN, false_and, ↓reduceIte]
    · rw [if_neg (by rintro ⟨h₁, h₂, -⟩; exact hthr ⟨h₁, h₂⟩)] at ih'
      rw [if_neg (by rintro ⟨h₁, h₂, -⟩; exact hthr ⟨h₁, h₂⟩)]
      show (match tbl M' r v k with | none => none | some X => child M' X (ix v k)) =
        (match tbl M r v k with | none => none | some X => child M X (ix v k))
      rw [ih']
      split
      · rfl
      · rename_i X hX
        have hXN := hfresh v k X hv (by omega) hX
        have hslot : ¬ (X = T ∧ ix v k = j) := by
          rintro ⟨hXT, hj⟩
          by_cases hkl : k = l
          · subst hkl
            exact hthr ⟨hXT ▸ hX, hj⟩
          · exact hlevel v k hv (by omega) hkl (hXT ▸ hX)
        unfold child
        rw [hM', if_neg hslot, if_neg hXN]

/-- A link cut at slot `j` of `T`, the table walks reach at `l` only: the
walks through the slot reach nothing past it; every other walk is as it
was. -/
theorem tbl_cut (M M' : Nat → Nat → Std.U64) (r T j l : Nat) (hl : l ≤ 2)
    (hM' : ∀ X i, M' X i = if X = T ∧ i = j then 0#u64 else M X i)
    (hlevel : ∀ v k, v < 2 ^ 40 → k ≤ 3 → k ≠ l → tbl M r v k ≠ some T) :
    ∀ v k, v < 2 ^ 40 → k ≤ 3 → tbl M' r v k =
      if tbl M r v l = some T ∧ ix v l = j ∧ l < k then none else tbl M r v k := by
  intro v k
  induction k with
  | zero => intro _ _; simp [tbl]
  | succ k ih =>
    intro hv hk
    have ih' := ih hv (by omega)
    by_cases hthr : tbl M r v l = some T ∧ ix v l = j
    · rcases Nat.lt_trichotomy l k with hlt | heq | hgt
      · rw [if_pos ⟨hthr.1, hthr.2, hlt⟩] at ih'
        rw [if_pos ⟨hthr.1, hthr.2, by omega⟩]
        show (match tbl M' r v k with | none => none | some X => child M' X (ix v k)) = none
        rw [ih']
      · subst heq
        rw [if_neg (by omega)] at ih'
        rw [if_pos ⟨hthr.1, hthr.2, by omega⟩]
        show (match tbl M' r v l with | none => none | some X => child M' X (ix v l)) = none
        rw [ih', hthr.1]
        show child M' T (ix v l) = none
        unfold child
        have h0 : (0#u64 : Std.U64).val = 0 := by scalar_tac
        simp [hM', hthr.2, h0]
      · rw [if_neg (by omega)] at ih'
        rw [if_neg (by omega)]
        show (match tbl M' r v k with | none => none | some X => child M' X (ix v k)) =
          (match tbl M r v k with | none => none | some X => child M X (ix v k))
        rw [ih']
        split
        · rfl
        · rename_i X hX
          have hXT : X ≠ T := fun h => hlevel v k hv (by omega) (by omega) (h ▸ hX)
          unfold child
          simp only [hM', hXT, false_and, ↓reduceIte]
    · rw [if_neg (by rintro ⟨h₁, h₂, -⟩; exact hthr ⟨h₁, h₂⟩)] at ih'
      rw [if_neg (by rintro ⟨h₁, h₂, -⟩; exact hthr ⟨h₁, h₂⟩)]
      show (match tbl M' r v k with | none => none | some X => child M' X (ix v k)) =
        (match tbl M r v k with | none => none | some X => child M X (ix v k))
      rw [ih']
      split
      · rfl
      · rename_i X hX
        have hslot : ¬ (X = T ∧ ix v k = j) := by
          rintro ⟨hXT, hj⟩
          by_cases hkl : k = l
          · subst hkl
            exact hthr ⟨hXT ▸ hX, hj⟩
          · exact hlevel v k hv (by omega) hkl (hXT ▸ hX)
        unfold child
        rw [hM', if_neg hslot]

/-- A write to a level-3 table changes no walk: walks read levels 0 to 2. -/
theorem tbl_leaf_write (M M' : Nat → Nat → Std.U64) (r T : Nat)
    (hM' : ∀ X i, X ≠ T → M' X i = M X i)
    (hlevel : ∀ v k, v < 2 ^ 40 → k < 3 → tbl M r v k ≠ some T) :
    ∀ v k, v < 2 ^ 40 → k ≤ 3 → tbl M' r v k = tbl M r v k := by
  intro v k hv hk
  apply tbl_congr
  intro k' X hk' hX
  exact hM' X _ (fun h => hlevel v k' hv (by omega) (h ▸ hX))

/-! ## Making tables -/

theorem PAGE_val : pagetables.PAGE.val = 4096 := by unfold pagetables.PAGE; rfl

theorem aligned_eq (a : Std.U64) : pagetables.aligned a = ok (decide (a.val % 4096 = 0)) := by
  obtain ⟨z, hz, hzv⟩ := sub_ok pagetables.PAGE 1#u64 (by rw [PAGE_val]; scalar_tac)
  have hz' : z.val = 4095 := by rw [hzv, PAGE_val]; scalar_tac
  have h0 : (0#u64 : Std.U64).val = 0 := by scalar_tac
  have hm : a.val &&& 4095 = a.val % 4096 := Nat.and_two_pow_sub_one_eq_mod a.val 12
  unfold pagetables.aligned
  simp only [hz, lift, bind_ok]
  congr 1
  apply decide_eq_decide.mpr
  rw [UScalar.eq_equiv, UScalar.val_and, hz', hm, h0]

/-- A table from the pool, cleared; or none, and nothing changed. -/
theorem alloc_table_spec (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) :
    Refused LP t.bounds (pagetables.PageTables.alloc_table PoolInst t) ∨
    ∃ r t', pagetables.PageTables.alloc_table PoolInst t = ok (r, t') ∧
      t'.bounds = t.bounds ∧ t'.root = t.root ∧ t'.retired = t.retired ∧
      t'.generation = t.generation ∧
      match r with
      | none => LP.mem t'.pool = LP.mem t.pool ∧ LP.used t'.pool = LP.used t.pool
      | some N => ¬ LP.used t.pool N.val ∧
          LP.used t'.pool = (fun x => LP.used t.pool x ∨ x = N.val) ∧ InPool t.bounds N.val ∧
          LP.mem t'.pool = fun X i => if X = N.val then 0#u64 else LP.mem t.pool X i := by
  rcases ha : LP.alc t.pool with ⟨o, p'⟩
  have hmem := LP.alc_mem t.pool
  rw [ha] at hmem
  rcases o with _ | N
  · have hu := LP.alc_none t.pool (by rw [ha])
    rw [ha] at hu
    refine Or.inr ⟨none, { t with pool := p' }, ?_, rfl, rfl, rfl, rfl, hmem, hu⟩
    unfold pagetables.PageTables.alloc_table
    simp [LP.alc_eq, ha]
  · obtain ⟨hnot, hu⟩ := LP.alc_some t.pool N (by rw [ha])
    rw [ha] at hu
    have hUN : LP.used p' N.val := by rw [hu]; exact Or.inr rfl
    -- What `alloc_table` checks of the table it was handed: the table is
    -- in the pool because the code checks it, not because a law says so.
    by_cases hc : N.val % 4096 = 0 ∧ t.bounds.pool_start.val ≤ N.val ∧
        N.val < t.bounds.pool_end.val ∧ 4096 ≤ t.bounds.pool_end.val - N.val
    · obtain ⟨hal, n₁, n₂, n₄⟩ := hc
      obtain ⟨d, hd, hdv⟩ := sub_ok t.bounds.pool_end N (by omega)
      refine Or.inr ⟨some N, { t with pool := LP.clr p' N }, ?_, rfl, rfl, rfl, rfl, hnot,
        by rw [LP.clr_used, hu], ⟨n₁, n₂, hal⟩, ?_⟩
      · unfold pagetables.PageTables.alloc_table
        have h₁ : N ≥ t.bounds.pool_start := (UScalar.le_equiv _ _).mpr n₁
        have h₂ : N < t.bounds.pool_end := (UScalar.lt_equiv _ _).mpr n₂
        have n₃ : pagetables.PAGE.val ≤ d.val := by rw [PAGE_val]; omega
        have h₃ : pagetables.PAGE ≤ d := (UScalar.le_equiv _ _).mpr n₃
        simp [LP.alc_eq, ha, aligned_eq, hal, massert, h₁, h₂, hd, h₃, n₁, n₂, n₃,
          LP.clr_eq p' N hUN]
      · rw [LP.clr_mem, hmem]
    · -- The pool broke its range: the check panics.
      refine Or.inl ⟨fun hr => hc (hr t.pool N (by rw [ha])), ?_⟩
      unfold pagetables.PageTables.alloc_table
      by_cases c₁ : N.val % 4096 = 0
      · by_cases c₂ : t.bounds.pool_start.val ≤ N.val
        · have h₁ : N ≥ t.bounds.pool_start := (UScalar.le_equiv _ _).mpr c₂
          by_cases c₃ : N.val < t.bounds.pool_end.val
          · have c₄ : ¬ 4096 ≤ t.bounds.pool_end.val - N.val := fun h => hc ⟨c₁, c₂, c₃, h⟩
            obtain ⟨d, hd, hdv⟩ := sub_ok t.bounds.pool_end N (by omega)
            have h₂ : N < t.bounds.pool_end := (UScalar.lt_equiv _ _).mpr c₃
            have n₃ : ¬ pagetables.PAGE.val ≤ d.val := by rw [PAGE_val]; omega
            have h₃ : ¬ pagetables.PAGE ≤ d := fun h => n₃ ((UScalar.le_equiv _ _).mp h)
            simp [LP.alc_eq, ha, aligned_eq, c₁, massert, h₁, h₂, hd, h₃, c₂, c₃, n₃]
          · have h₂ : ¬ N < t.bounds.pool_end := fun h => c₃ ((UScalar.lt_equiv _ _).mp h)
            simp [LP.alc_eq, ha, aligned_eq, c₁, massert, h₁, h₂, c₂, c₃]
        · have h₁ : ¬ N ≥ t.bounds.pool_start := fun h => c₂ ((UScalar.le_equiv _ _).mp h)
          simp [LP.alc_eq, ha, aligned_eq, c₁, massert, h₁, c₂]
      · simp [LP.alc_eq, ha, aligned_eq, c₁, massert]

/-- The invariant holds of tables whose pool has the same memory and tables
out, and the same bounds, root and retired list. -/
theorem inv_same (LP : LawfulPool PoolInst) {t t' : pagetables.PageTables P} (hinv : Inv LP t)
    (hb : t'.bounds = t.bounds) (hr : t'.root = t.root) (hret : t'.retired = t.retired)
    (hm : LP.mem t'.pool = LP.mem t.pool) (hu : LP.used t'.pool = LP.used t.pool) :
    Inv LP t' := by
  obtain ⟨h₂, h₃, h₄, h₅, h₆, h₇, h₈⟩ := hinv
  exact ⟨by rw [hb]; exact h₂, by rw [hu, hr, hb]; exact h₃,
    by rw [hu, hm, hr, hb]; exact h₄,
    by rw [hm, hr]; exact h₅, by rw [hm, hr, hb]; exact h₆, by rw [hm, hr, hb]; exact h₇,
    by rw [hu, hm, hr, hret, hb]; exact h₈⟩

/-- The invariant holds of tables whose pool has the same memory and tables
out, and the same bounds, root and retired list. -/
theorem inv_sameT (LP : LawfulPool PoolInst) {t t' : pagetables.PageTables P} (hinv : InvT LP t)
    (hb : t'.bounds = t.bounds) (hr : t'.root = t.root) (hret : t'.retired = t.retired)
    (hm : LP.mem t'.pool = LP.mem t.pool) (hu : LP.used t'.pool = LP.used t.pool) :
    InvT LP t' := by
  obtain ⟨h₂, h₃, h₄, h₅, h₇, h₈⟩ := hinv
  exact ⟨by rw [hb]; exact h₂, by rw [hu, hr, hb]; exact h₃,
    by rw [hu, hm, hr, hb]; exact h₄,
    by rw [hm, hr]; exact h₅, by rw [hm, hr, hb]; exact h₇,
    by rw [hu, hm, hr, hret, hb]; exact h₈⟩

/-- A walk through an invalid slot reaches nothing past it. -/
theorem tbl_none_past (M : Nat → Nat → Std.U64) (r v l T : Nat) (hT : tbl M r v l = some T)
    (hc : child M T (ix v l) = none) : ∀ k, l < k → tbl M r v k = none := by
  intro k hk
  induction k with
  | zero => omega
  | succ k ih =>
    show (match tbl M r v k with | none => none | some X => child M X (ix v k)) = none
    by_cases hkl : k = l
    · subst hkl
      rw [hT]
      exact hc
    · rw [ih (by omega)]

/-- Where a table a walk reaches at `l` is: the root at level 0, a table of
the pool's not the root past it; reached at no other level. -/
theorem level_only (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) (hinv : InvT LP t)
    {va : Nat} (hva : va < 2 ^ 40) {l : Nat} (hl : l ≤ 3) {T : Nat}
    (hT : tbl (LP.mem t.pool) t.root.val va l = some T) :
    LP.used t.pool T ∧ ∀ v k, v < 2 ^ 40 → k ≤ 3 → k ≠ l →
      tbl (LP.mem t.pool) t.root.val v k ≠ some T := by
  by_cases hl0 : l = 0
  · subst hl0
    simp only [tbl, Option.some.injEq] at hT
    subst hT
    refine ⟨hinv.root.1, ?_⟩
    intro v k hv hk hk0 h
    exact (hinv.tables v k _ hv (by omega) hk h).2.2 rfl
  · refine ⟨(hinv.tables va l T hva (by omega) hl hT).1, ?_⟩
    intro v k hv hk hkl h
    by_cases hk0 : k = 0
    · subst hk0
      simp only [tbl, Option.some.injEq] at h
      exact (hinv.tables va l T hva (by omega) hl hT).2.2 h.symm
    · exact hkl (hinv.tree v va k l T hv hva (by omega) hk (by omega) hl h hT).1

/-- One step of a walk that makes what it does not find: the table linked
at `va`'s slot of `T` (a fresh, clear one if there was none). The pages are
as they were, the walks that reached a table still do, and the invariant
holds. -/
theorem step_made_spec (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) (hinv : InvT LP t)
    (T : pagetables.Ipa) (va : Std.U64) (hva : va.val < 2 ^ 40) (l : Std.U32) (hl : l.val ≤ 2)
    (hT : tbl (LP.mem t.pool) t.root.val va.val l.val = some T.val) :
    Refused LP t.bounds (pagetables.PageTables.step_made PoolInst t T va l) ∨
    ∃ res t', pagetables.PageTables.step_made PoolInst t T va l = ok (res, t') ∧ InvT LP t' ∧
      t'.bounds = t.bounds ∧ t'.root = t.root ∧ t'.retired = t.retired ∧
      t'.generation = t.generation ∧
      (∀ v, v < 2 ^ 40 → pg (LP.mem t'.pool) t.root.val v = pg (LP.mem t.pool) t.root.val v) ∧
      (∀ v k X, v < 2 ^ 40 → k ≤ 3 → tbl (LP.mem t.pool) t.root.val v k = some X →
        tbl (LP.mem t'.pool) t.root.val v k = some X) ∧
      (∀ X : pagetables.Ipa, res = some X →
        tbl (LP.mem t'.pool) t.root.val va.val (l.val + 1) = some X.val) := by
  obtain ⟨hUT, hlev⟩ := level_only LP t hinv hva (by omega) hT
  obtain ⟨i, hi, hiv⟩ := index_spec va l (by omega)
  have hrd := LP.rd_eq t.pool T i hUT (by rw [hiv]; exact ix_lt _ _)
  set M := LP.mem t.pool with hM
  set r := t.root.val with hr
  have hnext : tbl M r va.val (l.val + 1) = child M T.val (ix va.val l.val) := by
    show (match tbl M r va.val l.val with | none => none | some X => child M X (ix va.val l.val)) = _
    rw [hT]
  by_cases hv : (M T.val i.val).val % 4 = 3
  · -- Linked already.
    refine Or.inr ⟨some (M T.val i.val &&& pagetables.ADDR_MASK), t, ?_, hinv, rfl, rfl, rfl, rfl,
      fun _ _ => rfl, fun _ _ _ _ _ h => h, ?_⟩
    · unfold pagetables.PageTables.step_made
      simp [hi, hrd, is_table_eq, hv, next_table_eq]
    · intro X hX
      simp at hX
      rw [hnext, ← hiv]
      unfold child
      rw [if_pos hv, ← hX]
  · rcases alloc_table_spec LP t with ⟨hbad, ha⟩ | ⟨r₁, t₁, ha, hb₁, hr₁, hret₁, hg₁, hres⟩
    · exact Or.inl ⟨hbad, by unfold pagetables.PageTables.step_made; simp [hi, hrd, is_table_eq, hv, ha]⟩
    rcases r₁ with _ | N
    · obtain ⟨hm₁, hu₁⟩ := hres
      refine Or.inr ⟨none, t₁, ?_, inv_sameT LP hinv hb₁ hr₁ hret₁ hm₁ hu₁, hb₁, hr₁, hret₁, hg₁,
        fun v _ => by rw [hm₁], fun v k X _ _ h => by rw [hm₁]; exact h, by simp⟩
      unfold pagetables.PageTables.step_made
      simp [hi, hrd, is_table_eq, hv, ha]
    · obtain ⟨hnot, hu₁, hinN, hm₁⟩ := hres
      have hNT : N.val ≠ T.val := fun h => hnot (h ▸ hUT)
      have hUT₁ : LP.used (LP.bar t₁.pool) T.val := by
        rw [LP.bar_used, hu₁]; exact Or.inl hUT
      have hwr := LP.wr_eq (LP.bar t₁.pool) T i (N ||| pagetables.VALID ||| pagetables.TABLE) hUT₁ (by rw [hiv]; exact ix_lt _ _)
      set t' : pagetables.PageTables P := { t₁ with pool := LP.wr (LP.bar t₁.pool) T i (N ||| pagetables.VALID ||| pagetables.TABLE) }
        with ht'
      have hM' : ∀ X j, LP.mem t'.pool X j =
          if X = T.val ∧ j = i.val then (N ||| pagetables.VALID ||| pagetables.TABLE) else if X = N.val then 0#u64 else M X j := by
        intro X j
        simp only [ht', LP.wr_mem, LP.bar_mem, hm₁, hM]
      have hU' : LP.used t'.pool = fun x => LP.used t.pool x ∨ x = N.val := by
        simp only [ht', LP.wr_used, LP.bar_used, hu₁]
      have hlinkb := link_bits N hinN.2.2 (by have := hinv.apart.2.2.2.1; have := hinN.2.1; omega)
      have hfresh : ∀ v k X, v < 2 ^ 40 → k ≤ 3 → tbl M r v k = some X → X ≠ N.val := by
        intro v k X hv' hk hX hXN
        exact hnot (hXN ▸ (level_only LP t hinv hv' hk hX).1)
      have hlink' := tbl_link M (LP.mem t'.pool) r T.val i.val N.val l.val (N ||| pagetables.VALID ||| pagetables.TABLE) hl hM'
        ⟨hlinkb.1, by rw [hlinkb.2]⟩ hNT hfresh (fun v k hv' hk hkl => hlev v k hv' hk hkl)
      -- The slot was invalid: no walk went past it.
      have hpast : ∀ v, v < 2 ^ 40 → tbl M r v l.val = some T.val → ix v l.val = i.val →
          ∀ k, l.val < k → tbl M r v k = none := by
        intro v _ hvT hvi k hk
        refine tbl_none_past M r v l.val T.val hvT ?_ k hk
        unfold child
        rw [hvi, if_neg hv]
      have hroot : r ≠ N.val := fun h => hnot (h ▸ hinv.root.1)
      have hz : (0#u64 : Std.U64).val = 0 := rfl
      -- The pages are as they were: a slot past the new table is clear.
      have hpg : ∀ v, v < 2 ^ 40 → pg (LP.mem t'.pool) r v = pg M r v := by
        intro v hv'
        unfold pg
        rw [hlink' v 3 hv' (le_refl _)]
        by_cases hc : tbl M r v l.val = some T.val ∧ ix v l.val = i.val
        · rw [if_pos ⟨hc.1, hc.2, by omega⟩, hpast v hv' hc.1 hc.2 3 (by omega)]
          by_cases h3 : 3 = l.val + 1
          · rw [if_pos h3]
            simp [hM', hNT, hz]
          · rw [if_neg h3]
        · rw [if_neg (by rintro ⟨h₁, h₂, -⟩; exact hc ⟨h₁, h₂⟩)]
          split
          · rfl
          · rename_i X hX
            have hXN := hfresh v 3 X hv' (le_refl _) hX
            have hXT : X ≠ T.val := fun h => hlev v 3 hv' (le_refl _) (by omega) (h ▸ hX)
            simp only [hM', hXT, hXN, false_and, ↓reduceIte]
      -- A walk of the new tables reaches an old table, or the new one.
      have hold : ∀ v k X, v < 2 ^ 40 → k ≤ 3 → tbl (LP.mem t'.pool) r v k = some X →
          tbl M r v k = some X ∨ (X = N.val ∧ k = l.val + 1 ∧ tbl M r v l.val = some T.val ∧
            ix v l.val = i.val) := by
        intro v k X hv' hk hX
        rw [hlink' v k hv' hk] at hX
        split at hX
        · rename_i hc
          split at hX
          · rename_i hk1
            simp at hX
            exact Or.inr ⟨hX.symm, hk1, hc.1, hc.2.1⟩
          · cases hX
        · exact Or.inl hX
      refine Or.inr ⟨some N, t', ?_, ?_, hb₁, hr₁, hret₁, hg₁, fun v hv' => hpg v hv',
        ?_, ?_⟩
      · unfold pagetables.PageTables.step_made
        simp [hi, hrd, is_table_eq, hv, ha, LP.bar_eq, lift, hwr, ht']
      · refine ⟨by rw [hb₁]; exact hinv.apart,
          ⟨by rw [hU', hr₁]; exact Or.inl hinv.root.1, by rw [hb₁, hr₁]; exact hinv.root.2⟩,
          ?_, ?_, ?_, ?_⟩
        · intro v k X hv' hk1 hk hX
          rw [hr₁] at hX
          rcases hold v k X hv' hk hX with h | ⟨rfl, -, -, -⟩
          · obtain ⟨hU, hP, hne⟩ := hinv.tables v k X hv' hk1 hk h
            exact ⟨by rw [hU']; exact Or.inl hU, by rw [hb₁]; exact hP, by rw [hr₁]; exact hne⟩
          · exact ⟨by rw [hU']; exact Or.inr rfl, by rw [hb₁]; exact hinN,
              by rw [hr₁]; exact Ne.symm hroot⟩
        · intro v v' k k' X hv' hv'' hk1 hk hk1' hk' hX hX'
          rw [hr₁] at hX hX'
          rcases hold v k X hv' hk hX with h | ⟨hXN, hkl, hvT, hvi⟩ <;>
            rcases hold v' k' X hv'' hk' hX' with h' | ⟨hXN', hkl', hvT', hvi'⟩
          · exact hinv.tree v v' k k' X hv' hv'' hk1 hk hk1' hk' h h'
          · exact absurd hXN' (hfresh v k X hv' hk h)
          · exact absurd hXN (hfresh v' k' X hv'' hk' h')
          · refine ⟨by omega, ?_⟩
            subst hkl
            apply pre_of_slot hl hv' hv''
            · intro hl1
              exact (hinv.tree v v' l.val l.val T.val hv' hv'' hl1 (by omega) hl1 (by omega)
                hvT hvT').2
            · rw [hvi, hvi']
        · intro v d hv' hd
          rw [hr₁, hb₁] at *
          rw [hpg v (by have := hinv.apart.2.1; omega)] at hd
          exact hinv.guest v d hv' hd
        · rw [hret₁, hr₁]
          refine ⟨?_, hinv.retired.2⟩
          intro x hx
          obtain ⟨hU, hP, hun⟩ := hinv.retired.1 x hx
          refine ⟨by rw [hU']; exact Or.inl hU, by rw [hb₁]; exact hP, ?_⟩
          intro v k hv' hk hX
          rcases hold v k x.1.val hv' hk hX with h | ⟨hXN, -⟩
          · exact hun v k hv' hk h
          · exact hnot (hXN ▸ hU)
      · intro v k X hv' hk hX
        rw [hlink' v k hv' hk]
        by_cases hc : tbl M r v l.val = some T.val ∧ ix v l.val = i.val ∧ l.val < k
        · rw [hpast v hv' hc.1 hc.2.1 k hc.2.2] at hX
          cases hX
        · rw [if_neg hc]
          exact hX
      · intro X hX
        simp at hX
        subst hX
        rw [hlink' va.val (l.val + 1) hva (by omega),
          if_pos ⟨hT, hiv.symm, by omega⟩, if_pos rfl]
/-- A walk that makes what it does not find, to `va`'s level-3 table: the
invariant holds, the pages are as they were, and the walks that reached a
table still do. -/
theorem leaf_made_spec (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) (hinv : InvT LP t)
    (va : Std.U64) (hva : va.val < 2 ^ 40) :
    Refused LP t.bounds (pagetables.PageTables.leaf_made PoolInst t va) ∨
    ∃ res t', pagetables.PageTables.leaf_made PoolInst t va = ok (res, t') ∧ InvT LP t' ∧
      t'.bounds = t.bounds ∧ t'.root = t.root ∧ t'.retired = t.retired ∧
      t'.generation = t.generation ∧
      (∀ v, v < 2 ^ 40 → pg (LP.mem t'.pool) t.root.val v = pg (LP.mem t.pool) t.root.val v) ∧
      (∀ v k X, v < 2 ^ 40 → k ≤ 3 → tbl (LP.mem t.pool) t.root.val v k = some X →
        tbl (LP.mem t'.pool) t.root.val v k = some X) ∧
      (∀ X : pagetables.Ipa, res = some X →
        tbl (LP.mem t'.pool) t.root.val va.val 3 = some X.val) := by
  rcases step_made_spec LP t hinv t.root va hva 0#u32 (by decide) rfl with
    ⟨hbad, h₁⟩ | ⟨r₁, t₁, h₁, hi₁, hb₁, hr₁, hret₁, hg₁, hpg₁, hk₁, hres₁⟩
  · exact Or.inl ⟨hbad, by unfold pagetables.PageTables.leaf_made; simp [h₁]⟩
  rcases r₁ with _ | l₁
  · refine Or.inr ⟨none, t₁, by unfold pagetables.PageTables.leaf_made; simp [h₁], hi₁, hb₁, hr₁,
      hret₁, hg₁, hpg₁, hk₁, by simp⟩
  · have hl₁ := hres₁ l₁ rfl
    rcases step_made_spec LP t₁ hi₁ l₁ va hva 1#u32 (by decide) (by rw [hr₁]; exact hl₁) with
      ⟨hbad, h₂⟩ | ⟨r₂, t₂, h₂, hi₂, hb₂, hr₂, hret₂, hg₂, hpg₂, hk₂, hres₂⟩
    · exact Or.inl ⟨by rw [← hb₁]; exact hbad,
        by unfold pagetables.PageTables.leaf_made; simp [h₁, h₂]⟩
    rw [hr₁] at hpg₂ hk₂ hres₂
    rcases r₂ with _ | l₂
    · refine Or.inr ⟨none, t₂, by unfold pagetables.PageTables.leaf_made; simp [h₁, h₂], hi₂,
        hb₂.trans hb₁, hr₂.trans hr₁, hret₂.trans hret₁, hg₂.trans hg₁,
        fun v hv => (hpg₂ v hv).trans (hpg₁ v hv),
        fun v k X hv hk hX => hk₂ v k X hv hk (hk₁ v k X hv hk hX), by simp⟩
    · have hl₂ := hres₂ l₂ rfl
      rcases step_made_spec LP t₂ hi₂ l₂ va hva 2#u32 (by decide) (by rw [hr₂, hr₁]; exact hl₂) with
        ⟨hbad, h₃⟩ | ⟨r₃, t₃, h₃, hi₃, hb₃, hr₃, hret₃, hg₃, hpg₃, hk₃, hres₃⟩
      · exact Or.inl ⟨by rw [← hb₁, ← hb₂]; exact hbad,
          by unfold pagetables.PageTables.leaf_made; simp [h₁, h₂, h₃]⟩
      rw [hr₂, hr₁] at hpg₃ hk₃ hres₃
      refine Or.inr ⟨r₃, t₃, by unfold pagetables.PageTables.leaf_made; simp [h₁, h₂, h₃], hi₃,
        hb₃.trans (hb₂.trans hb₁), hr₃.trans (hr₂.trans hr₁),
        hret₃.trans (hret₂.trans hret₁), hg₃.trans (hg₂.trans hg₁),
        fun v hv => (hpg₃ v hv).trans ((hpg₂ v hv).trans (hpg₁ v hv)),
        fun v k X hv hk hX => hk₃ v k X hv hk (hk₂ v k X hv hk (hk₁ v k X hv hk hX)), ?_⟩
      intro X hX
      exact hres₃ X hX

/-! ## Mapping a page -/

/-- The level-3 descriptor of a page at `to` with `p`. -/
def pdv (dst : pagetables.Ipa) (p : pagetables.Perms) : Std.U64 :=
  let d := (dst &&& pagetables.ADDR_MASK) ||| pagetables.VALID ||| pagetables.TABLE |||
    pagetables.ATTR_NORMAL ||| pagetables.AP_EL0 ||| pagetables.SH_INNER ||| pagetables.AF |||
    pagetables.NG ||| pagetables.PXN
  let d₁ := if p.write then d else d ||| pagetables.AP_RO
  let d₂ := if p.exec then d₁ else d₁ ||| pagetables.UXN
  if p.guarded then d₂ ||| pagetables.GP else d₂

theorem page_descriptor_eq (dst : pagetables.Ipa) (p : pagetables.Perms) :
    pagetables.page_descriptor dst p = ok (pdv dst p) := by
  rcases p with ⟨r, w, e, g⟩
  unfold pagetables.page_descriptor pdv
  cases w <;> cases e <;> cases g <;> simp [lift]

/-- A page descriptor is valid, and holds its page's address. -/
theorem pdv_bits (dst : pagetables.Ipa) (p : pagetables.Perms) :
    (pdv dst p).val % 4 = 3 ∧ pdv dst p &&& pagetables.ADDR_MASK = dst &&& pagetables.ADDR_MASK := by
  rcases p with ⟨r, w, e, g⟩
  constructor
  · show (pdv dst ⟨r, w, e, g⟩).val % 2 ^ 2 = 3
    rw [← Nat.and_two_pow_sub_one_eq_mod]
    unfold pdv
    cases w <;> cases e <;> cases g <;> simp [UScalar.val_or, UScalar.val_and, VALID_val, TABLE_val, ATTR_NORMAL_val,
        AP_EL0_val, AP_RO_val, SH_INNER_val, AF_val, NG_val, PXN_val, UXN_val, GP_val,
        ADDR_MASK_val, Nat.and_or_distrib_right, Nat.and_assoc]
  · apply (UScalar.eq_equiv _ _).mpr
    unfold pdv
    cases w <;> cases e <;> cases g <;> simp [UScalar.val_or, UScalar.val_and, VALID_val, TABLE_val, ATTR_NORMAL_val,
        AP_EL0_val, AP_RO_val, SH_INNER_val, AF_val, NG_val, PXN_val, UXN_val, GP_val,
        ADDR_MASK_val, Nat.and_or_distrib_right, Nat.and_assoc]

/-- An IPA on a page boundary below 2⁴⁸ is all address bits. -/
theorem addr_bits (dst : pagetables.Ipa) (h₁ : dst.val % 4096 = 0) (h₂ : dst.val < 2 ^ 48) :
    dst &&& pagetables.ADDR_MASK = dst := by
  apply (UScalar.eq_equiv _ _).mpr
  simp [UScalar.val_and, ADDR_MASK_val, mask_nat _ h₁ h₂]

theorem decode_ok (d : Std.U64) : ∃ r, pagetables.decode d = ok r := by
  unfold pagetables.decode
  simp only [lift, bind_ok]
  split_ifs <;> (try simp only [bind_ok]) <;> exact ⟨_, rfl⟩

theorem takes_away_ok (old : Std.U64) (dst : pagetables.Ipa) (p : pagetables.Perms) :
    ∃ b, pagetables.takes_away old dst p = ok b := by
  obtain ⟨r, hr⟩ := decode_ok old
  unfold pagetables.takes_away
  rw [hr]
  simp only [bind_ok]
  rcases r with _ | ⟨ip, pp⟩
  · exact ⟨_, rfl⟩
  · -- Every branch is `ok`: with the pair and the permission bits made
    -- concrete, `simp` reduces the translation's tuple `let` and its tests.
    rcases p with ⟨pr, pw, px, pg⟩
    rcases pp with ⟨r, w, x, g⟩
    by_cases h : ip.val = dst.val <;>
      cases pw <;> cases px <;> cases pg <;> cases w <;> cases x <;> cases g <;> simp [h]

/-- `map_page` of a guest page `at` (below fwe's code page) to `to` (below
the guest's IPA end): the invariant holds, `at` maps `to` with `p` (or the
pool was full, and no page changed), and every other page is as it was. -/
theorem map_page_spec (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) (hinv : Inv LP t)
    (at' : Std.U64) (hat : at'.val % 4096 = 0) (hatc : at'.val < t.bounds.code_va.val)
    (dst : pagetables.Ipa) (hto : dst.val % 4096 = 0) (htoe : dst.val < t.bounds.guest_ipa_end.val)
    (p : pagetables.Perms) :
    Refused LP t.bounds (pagetables.PageTables.map_page PoolInst t at' dst p) ∨
    ∃ res t', pagetables.PageTables.map_page PoolInst t at' dst p = ok (res, t') ∧ Inv LP t' ∧
      t'.bounds = t.bounds ∧ t'.root = t.root ∧ t'.retired = t.retired ∧
      t'.generation = t.generation ∧
      (∀ v, v < 2 ^ 40 → v / 4096 ≠ at'.val / 4096 →
        pg (LP.mem t'.pool) t.root.val v = pg (LP.mem t.pool) t.root.val v) ∧
      (res = none → ∀ v, v < 2 ^ 40 →
        pg (LP.mem t'.pool) t.root.val v = pg (LP.mem t.pool) t.root.val v) ∧
      (∀ b, res = some b → pg (LP.mem t'.pool) t.root.val at'.val = some (pdv dst p)) := by
  have hcode := hinv.apart.2.1
  have hat40 : at'.val < 2 ^ 40 := by omega
  have hto48 : dst.val < 2 ^ 48 := by
    have := hinv.apart.2.2.1; have := hinv.apart.2.2.2.1; have := hinv.apart.2.2.2.2.2.1
    omega
  rcases leaf_made_spec LP t hinv.toT at' hat40 with
    ⟨hbad, h₁⟩ | ⟨r₁, t₁, h₁, hi₁, hb₁, hr₁, hret₁, hg₁, hpg₁, hk₁, hres₁⟩
  · exact Or.inl ⟨hbad, by unfold pagetables.PageTables.map_page; simp [h₁]⟩
  rcases r₁ with _ | T
  · refine Or.inr ⟨none, t₁, by unfold pagetables.PageTables.map_page; simp [h₁],
      hi₁.withCode (by rw [hr₁, hb₁, hpg₁ _ hcode]; exact hinv.code), hb₁, hr₁, hret₁,
      hg₁, fun v hv _ => hpg₁ v hv, fun _ v hv => hpg₁ v hv, by simp⟩
  · have hT := hres₁ T rfl
    rw [← hr₁] at hT
    obtain ⟨hUT, hlev⟩ := level_only LP t₁ hi₁ hat40 (le_refl _) hT
    obtain ⟨i, hi, hiv⟩ := index_spec at' 3#u32 (by decide)
    have hix : i.val < 512 := by rw [hiv]; exact ix_lt _ _
    have hrd := LP.rd_eq t₁.pool T i hUT hix
    obtain ⟨fl, hfl⟩ := takes_away_ok (LP.mem t₁.pool T.val i.val) dst p
    have hwr := LP.wr_eq t₁.pool T i (pdv dst p) hUT hix
    set t' : pagetables.PageTables P := { t₁ with pool := LP.wr t₁.pool T i (pdv dst p) } with ht'
    have hM' : ∀ X j, LP.mem t'.pool X j =
        if X = T.val ∧ j = i.val then pdv dst p else LP.mem t₁.pool X j := by
      intro X j; simp only [ht', LP.wr_mem]
    have hU' : LP.used t'.pool = LP.used t₁.pool := by simp only [ht', LP.wr_used]
    -- The walks are as they were: the write is to a level-3 table.
    have htbl : ∀ v k, v < 2 ^ 40 → k ≤ 3 →
        tbl (LP.mem t'.pool) t₁.root.val v k = tbl (LP.mem t₁.pool) t₁.root.val v k :=
      tbl_leaf_write _ _ _ T.val (fun X j hX => by simp only [hM', hX, false_and, ↓reduceIte])
        (fun v k hv hk => hlev v k hv (by omega) (by omega))
    -- A page other than `at`'s is as it was.
    have hother : ∀ v, v < 2 ^ 40 → v / 4096 ≠ at'.val / 4096 →
        pg (LP.mem t'.pool) t₁.root.val v = pg (LP.mem t₁.pool) t₁.root.val v := by
      intro v hv hne
      unfold pg
      rw [htbl v 3 hv (le_refl _)]
      split
      · rfl
      · rename_i X hX
        have hslot : ¬ (X = T.val ∧ ix v 3 = i.val) := by
          rintro ⟨hXT, hj⟩
          rw [hXT] at hX
          have hpre := (hi₁.tree v at'.val 3 3 T.val hv hat40 (by decide) (le_refl _) (by decide)
            (le_refl _) hX hT).2
          exact hne (same_page hpre (by rw [hj, hiv]; simp only [u32_3]))
        rw [hM', if_neg hslot]
    have hpage : pg (LP.mem t'.pool) t₁.root.val at'.val = some (pdv dst p) := by
      unfold pg
      rw [htbl _ 3 hat40 (le_refl _), hT]
      simp only
      simp only [hM', show T.val = T.val ∧ ix at'.val 3 = i.val from ⟨rfl, hiv.symm⟩, and_self,
        ↓reduceIte, (pdv_bits dst p).1]
    rw [hr₁] at htbl hother hpage
    refine Or.inr ⟨some fl, t', ?_, ?_, hb₁, hr₁, hret₁, hg₁,
      fun v hv hne => (hother v hv hne).trans (hpg₁ v hv), by simp,
      fun _ _ => hpage⟩
    · unfold pagetables.PageTables.map_page
      simp [h₁, hi, hrd, hfl, page_descriptor_eq, hwr, ht']
    · -- The invariant: walks as they were, pages but `at`'s too.
      have hr' : t'.root = t₁.root := rfl
      have hb' : t'.bounds = t₁.bounds := rfl
      refine ⟨by rw [hb']; exact hi₁.apart,
        by rw [hU', hr', hb']; exact hi₁.root, ?_, ?_, ?_, ?_, ?_⟩
      · intro v k X hv hk1 hk hX
        rw [hr', hr₁, htbl v k hv hk, ← hr₁] at hX
        rw [hU', hb', hr']
        exact hi₁.tables v k X hv hk1 hk hX
      · intro v v' k k' X hv hv' hk1 hk hk1' hk' hX hX'
        rw [hr', hr₁, htbl v k hv hk, ← hr₁] at hX
        rw [hr', hr₁, htbl v' k' hv' hk', ← hr₁] at hX'
        exact hi₁.tree v v' k k' X hv hv' hk1 hk hk1' hk' hX hX'
      · rw [hr', hr₁, hb', hb₁]
        have hcne : t.bounds.code_va.val / 4096 ≠ at'.val / 4096 := by
          have := hinv.apart.1; omega
        rw [hother _ (by omega) hcne, hpg₁ _ (by omega)]
        exact hinv.code
      · intro v d hv hd
        rw [hb', hb₁] at hv ⊢
        rw [hr', hr₁] at hd
        by_cases hva : v / 4096 = at'.val / 4096
        · -- The page mapped now: `dst`, below the guest's end.
          have hvp : pg (LP.mem t'.pool) t.root.val v = pg (LP.mem t'.pool) t.root.val at'.val := by
            unfold pg
            rw [htbl v 3 (by omega) (le_refl _), htbl _ 3 hat40 (le_refl _)]
            have e : ∀ k, k ≤ 3 → (1 ≤ k → pre k v = pre k at'.val) := by
              intro k _ _
              unfold pre
              exact div_pow_mono (by omega) (show v / 2 ^ 12 = at'.val / 2 ^ 12 from hva)
            rw [tbl_pre _ _ 3 (le_refl _) (e 3 (le_refl _))]
            have hi3 : ix v 3 = ix at'.val 3 := by
              unfold ix
              rw [show v / 2 ^ (12 + 9 * (3 - 3)) = at'.val / 2 ^ (12 + 9 * (3 - 3)) from hva]
            rw [hi3]
          rw [hvp, hpage] at hd
          simp at hd
          subst hd
          rw [(pdv_bits dst p).2, addr_bits dst hto hto48]
          exact htoe
        · rw [hother v (by omega) hva, hpg₁ v (by omega)] at hd
          exact hinv.guest v d hv hd
      · rw [show t'.retired = t₁.retired from rfl, hr', hU']
        refine ⟨?_, hi₁.retired.2⟩
        intro x hx
        obtain ⟨hU, hP, hun⟩ := hi₁.retired.1 x hx
        refine ⟨hU, hP, fun v k hv hk h => hun v k hv hk ?_⟩
        rw [hr₁, ← htbl v k hv hk, ← hr₁]
        exact h

/-- A page's mapping depends on its page number only. -/
theorem pg_page (M : Nat → Nat → Std.U64) (r : Nat) {v v' : Nat} (h : v / 4096 = v' / 4096) :
    pg M r v = pg M r v' := by
  have e : 1 ≤ 3 → pre 3 v = pre 3 v' := by
    intro _
    unfold pre
    exact div_pow_mono (by omega) (show v / 2 ^ 12 = v' / 2 ^ 12 from h)
  have hi3 : ix v 3 = ix v' 3 := by
    unfold ix
    rw [show v / 2 ^ (12 + 9 * (3 - 3)) = v' / 2 ^ (12 + 9 * (3 - 3)) from h]
  unfold pg
  rw [tbl_pre M r 3 (le_refl _) e, hi3]

/-! ## Mapping a range -/

theorem map_loop_spec (LP : LawfulPool PoolInst) (va len : Std.U64) (ipa : pagetables.Ipa)
    (p : pagetables.Perms) (hva : va.val % 4096 = 0) (hlen : len.val % 4096 = 0)
    (hipa : ipa.val % 4096 = 0) :
    ∀ (n : Nat) (t : pagetables.PageTables P) (b : Bool) (at' : Std.U64) (ok₁ : Bool),
    va.val + len.val - at'.val + (if ok₁ then 1 else 0) < n → Inv LP t →
    va.val + len.val ≤ t.bounds.code_va.val → ipa.val + len.val ≤ t.bounds.guest_ipa_end.val →
    at'.val % 4096 = 0 → va.val ≤ at'.val → at'.val ≤ va.val + len.val →
    Refused LP t.bounds (pagetables.PageTables.map_loop PoolInst t va len ipa p b at' ok₁) ∨
    ∃ t' b' ok', pagetables.PageTables.map_loop PoolInst t va len ipa p b at' ok₁ =
        ok (t', b', ok') ∧ Inv LP t' ∧ t'.bounds = t.bounds ∧ t'.root = t.root ∧
      (∀ v, v < 2 ^ 40 → (v < at'.val ∨ va.val + len.val ≤ v) →
        pg (LP.mem t'.pool) t.root.val v = pg (LP.mem t.pool) t.root.val v) ∧
      (ok' = true → ∀ v, v < 2 ^ 40 → at'.val ≤ v → v < va.val + len.val →
        ∃ d : pagetables.Ipa, d.val = ipa.val + (v - v % 4096 - va.val) ∧
          pg (LP.mem t'.pool) t.root.val v = some (pdv d p)) := by
  intro n
  induction n with
  | zero => intro t b at' ok₁ h; exact absurd h (Nat.not_lt_zero _)
  | succ n ih =>
    intro t b at' ok₁ hn hinv hcode hend hat hlo hhi
    have hc40 := hinv.apart.2.1
    obtain ⟨e, he, hev⟩ := add_ok va len (by omega)
    cases ok₁
    · exact Or.inr ⟨t, b, false, by unfold pagetables.PageTables.map_loop; simp, hinv, rfl, rfl,
        fun _ _ _ => rfl, fun h => by cases h⟩
    · rw [if_pos rfl] at hn
      have := u64_lt t.bounds.guest_ipa_end
      by_cases hlt : at'.val < va.val + len.val
      · obtain ⟨o, ho, hov⟩ := sub_ok at' va hlo
        obtain ⟨dst, hto, htov⟩ := add_ok ipa o (by omega)
        have hlt' : at' < e := (UScalar.lt_equiv _ _).mpr (by omega)
        have hlt'' : at'.val < e.val := by omega
        rcases map_page_spec LP t hinv at' hat (by omega) dst (by omega) (by omega) p with
          ⟨hbad, hm⟩ | ⟨res, t₁, hm, hi₁, hb₁, hr₁, -, -, hpg₁, hnone₁, hsome₁⟩
        · exact Or.inl ⟨hbad, by
            unfold pagetables.PageTables.map_loop; simp [he, hlt', hlt'', ho, hto, hm]⟩
        rcases res with _ | fl
        · rcases ih t₁ b at' false
            (by simp <;> omega) hi₁ (by rw [hb₁]; exact hcode) (by rw [hb₁]; exact hend) hat hlo hhi
            with ⟨hbad, hl⟩ | ⟨t', b', ok', hl, hi', hb', hr', hout', hin'⟩
          · refine Or.inl ⟨by rw [← hb₁]; exact hbad, ?_⟩
            rw [← hl]
            conv_lhs => unfold pagetables.PageTables.map_loop
            simp [he, hlt', hlt'', ho, hto, hm]
          rw [hr₁] at hout' hin'
          refine Or.inr ⟨t', b', ok', ?_, hi', hb'.trans hb₁, hr'.trans hr₁,
            fun v hv ho => (hout' v hv ho).trans (hnone₁ rfl v hv), hin'⟩
          rw [← hl]
          conv_lhs => unfold pagetables.PageTables.map_loop
          simp [he, hlt', hlt'', ho, hto, hm]
        · obtain ⟨a₁, ha₁, ha₁v⟩ := add_ok at' pagetables.PAGE (by rw [PAGE_val]; omega)
          rw [PAGE_val] at ha₁v
          rcases ih t₁ (if fl then true else b) a₁
            true (by simp <;> omega) hi₁ (by rw [hb₁]; exact hcode) (by rw [hb₁]; exact hend)
            (by omega) (by omega) (by omega) with
            ⟨hbad, hl⟩ | ⟨t', b', ok', hl, hi', hb', hr', hout', hin'⟩
          · refine Or.inl ⟨by rw [← hb₁]; exact hbad, ?_⟩
            rw [← hl]
            conv_lhs => unfold pagetables.PageTables.map_loop
            cases fl <;> simp [he, hlt', hlt'', ho, hto, hm, ha₁]
          rw [hr₁] at hout' hin'
          refine Or.inr ⟨t', b', ok', ?_, hi', hb'.trans hb₁, hr'.trans hr₁, ?_, ?_⟩
          rotate_left
          · intro v hv ho
            rw [hout' v hv (by omega)]
            exact hpg₁ v hv (by omega)
          · intro hok v hv h₁ h₂
            by_cases hva : a₁.val ≤ v
            · exact hin' hok v hv hva h₂
            · have hpage : v / 4096 = at'.val / 4096 := by omega
              refine ⟨dst, by omega, ?_⟩
              rw [hout' v hv (by omega), pg_page _ _ hpage]
              exact hsome₁ fl rfl
          rw [← hl]
          conv_lhs => unfold pagetables.PageTables.map_loop
          cases fl <;> simp [he, hlt', hlt'', ho, hto, hm, ha₁]
      · have hge : ¬ at' < e := fun h => hlt (by have := (UScalar.lt_equiv _ _).mp h; omega)
        have hge' : ¬ at'.val < e.val := by omega
        exact Or.inr ⟨t, b, true, by unfold pagetables.PageTables.map_loop; simp [he, hge, hge'], hinv,
          rfl, rfl, fun _ _ _ => rfl, fun _ v _ h₁ h₂ => by exfalso; omega⟩

/-! ## Unmapping -/

/-- A page's mapping is a valid descriptor of its level-3 table. -/
theorem pg_some {M : Nat → Nat → Std.U64} {r v : Nat} {d : Std.U64} (h : pg M r v = some d) :
    ∃ X, tbl M r v 3 = some X ∧ M X (ix v 3) = d ∧ d.val % 4 = 3 := by
  unfold pg at h
  split at h
  · cases h
  · rename_i X hX
    split at h
    · rename_i hc
      simp at h
      exact ⟨X, hX, h, h ▸ hc⟩
    · cases h

theorem pg_of {M : Nat → Nat → Std.U64} {r v X : Nat} {d : Std.U64} (hX : tbl M r v 3 = some X)
    (hd : M X (ix v 3) = d) (hv : d.val % 4 = 3) : pg M r v = some d := by
  unfold pg
  rw [hX]
  simp only
  rw [hd, if_pos hv]

/-- A write of `d` to the slot of page `at` of its level-3 table `T`: the
invariant (but for fwe's code page) holds if `d`, at a guest page, is not
a page or maps below the guest's end; `at`'s page is `d` (if a page) and
every other page is as it was. -/
theorem inv_leaf_writeT (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) (hinv : InvT LP t)
    (at' : Nat) (hat : at' < 2 ^ 40)
    (T : pagetables.Ipa) (hT : tbl (LP.mem t.pool) t.root.val at' 3 = some T.val)
    (i : Std.U64) (hi : i.val = ix at' 3) (d : Std.U64)
    (hd : at' < t.bounds.code_va.val → d.val % 4 = 3 →
      (d &&& pagetables.ADDR_MASK).val < t.bounds.guest_ipa_end.val) :
    InvT LP { t with pool := LP.wr t.pool T i d } ∧
      (∀ v, v < 2 ^ 40 → v / 4096 ≠ at' / 4096 →
        pg (LP.mem (LP.wr t.pool T i d)) t.root.val v = pg (LP.mem t.pool) t.root.val v) ∧
      (∀ v d', v < 2 ^ 40 → pg (LP.mem (LP.wr t.pool T i d)) t.root.val v = some d' →
        pg (LP.mem t.pool) t.root.val v = some d' ∨ (v / 4096 = at' / 4096 ∧ d' = d)) ∧
      (∀ v k, v < 2 ^ 40 → k ≤ 3 →
        tbl (LP.mem (LP.wr t.pool T i d)) t.root.val v k = tbl (LP.mem t.pool) t.root.val v k) := by
  obtain ⟨hUT, hlev⟩ := level_only LP t hinv hat (le_refl _) hT
  set M := LP.mem t.pool with hMdef
  set M' := LP.mem (LP.wr t.pool T i d) with hM'def
  have hM' : ∀ X j, M' X j = if X = T.val ∧ j = i.val then d else M X j := by
    intro X j; simp only [hM'def, LP.wr_mem, hMdef]
  have htbl : ∀ v k, v < 2 ^ 40 → k ≤ 3 → tbl M' t.root.val v k = tbl M t.root.val v k :=
    tbl_leaf_write _ _ _ T.val (fun X j hX => by simp only [hM', hX, false_and, ↓reduceIte])
      (fun v k hv hk => hlev v k hv (by omega) (by omega))
  have hother : ∀ v, v < 2 ^ 40 → v / 4096 ≠ at' / 4096 →
      pg M' t.root.val v = pg M t.root.val v := by
    intro v hv hne
    unfold pg
    rw [htbl v 3 hv (le_refl _)]
    split
    · rfl
    · rename_i X hX
      have hslot : ¬ (X = T.val ∧ ix v 3 = i.val) := by
        rintro ⟨hXT, hj⟩
        rw [hXT] at hX
        have hpre := (hinv.tree v at' 3 3 T.val hv hat (by decide) (le_refl _) (by decide)
          (le_refl _) hX hT).2
        exact hne (same_page hpre (by rw [hj, hi]))
      rw [hM', if_neg hslot]
  have hsame : ∀ v d', v < 2 ^ 40 → pg M' t.root.val v = some d' →
      pg M t.root.val v = some d' ∨ (v / 4096 = at' / 4096 ∧ d' = d) := by
    intro v d' hv h
    by_cases hp : v / 4096 = at' / 4096
    · right
      refine ⟨hp, ?_⟩
      rw [pg_page M' t.root.val hp] at h
      unfold pg at h
      rw [htbl _ 3 hat (le_refl _), hT] at h
      simp only at h
      simp only [hM', show T.val = T.val ∧ ix at' 3 = i.val from ⟨rfl, hi.symm⟩, and_self,
        ↓reduceIte] at h
      split at h
      · simp at h; exact h.symm
      · cases h
    · left
      rw [← hother v hv hp]; exact h
  refine ⟨⟨hinv.apart, by rw [LP.wr_used]; exact hinv.root, ?_, ?_, ?_, ?_⟩,
    hother, hsame, htbl⟩
  · intro v k X hv hk1 hk hX
    rw [LP.wr_used]
    rw [htbl v k hv hk] at hX
    exact hinv.tables v k X hv hk1 hk hX
  · intro v v' k k' X hv hv' hk1 hk hk1' hk' hX hX'
    rw [htbl v k hv hk] at hX
    rw [htbl v' k' hv' hk'] at hX'
    exact hinv.tree v v' k k' X hv hv' hk1 hk hk1' hk' hX hX'
  · intro v d' hv h
    have hv₁ : v < t.bounds.code_va.val := hv
    have hc40 := hinv.apart.2.1
    rcases hsame v d' (by omega) h with h' | ⟨hvp, hdd⟩
    · exact hinv.guest v d' hv h'
    · -- `d` is a page here: `pg` holds only pages.
      rw [hdd] at h ⊢
      have hval : d.val % 4 = 3 := by
        unfold pg at h
        split at h
        · cases h
        · split at h
          · rename_i hc; simp at h; rw [← h]; exact hc
          · cases h
      have hca := hinv.apart.1
      exact hd (by omega) hval
  · refine ⟨?_, hinv.retired.2⟩
    intro x hx
    obtain ⟨hU, hP, hun⟩ := hinv.retired.1 x hx
    refine ⟨by rw [LP.wr_used]; exact hU, hP, fun v k hv hk h => hun v k hv hk ?_⟩
    rw [← htbl v k hv hk]
    exact h

/-- A write of `d` to the slot of page `at` (not fwe's code page) of its
level-3 table `T`: the invariant holds if `d` is not a page or maps below
the guest's end; every other page is as it was. -/
theorem inv_leaf_write (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) (hinv : Inv LP t)
    (at' : Nat) (hat : at' < 2 ^ 40) (hpage : at' / 4096 ≠ t.bounds.code_va.val / 4096)
    (T : pagetables.Ipa) (hT : tbl (LP.mem t.pool) t.root.val at' 3 = some T.val)
    (i : Std.U64) (hi : i.val = ix at' 3) (d : Std.U64)
    (hd : d.val % 4 = 3 → (d &&& pagetables.ADDR_MASK).val < t.bounds.guest_ipa_end.val) :
    Inv LP { t with pool := LP.wr t.pool T i d } ∧
      (∀ v, v < 2 ^ 40 → v / 4096 ≠ at' / 4096 →
        pg (LP.mem (LP.wr t.pool T i d)) t.root.val v = pg (LP.mem t.pool) t.root.val v) ∧
      (∀ v d', v < 2 ^ 40 → pg (LP.mem (LP.wr t.pool T i d)) t.root.val v = some d' →
        pg (LP.mem t.pool) t.root.val v = some d' ∨ (v / 4096 = at' / 4096 ∧ d' = d)) ∧
      (∀ v k, v < 2 ^ 40 → k ≤ 3 →
        tbl (LP.mem (LP.wr t.pool T i d)) t.root.val v k = tbl (LP.mem t.pool) t.root.val v k) := by
  obtain ⟨hT', hother, hsame, htbl⟩ :=
    inv_leaf_writeT LP t hinv.toT at' hat T hT i hi d (fun _ h => hd h)
  refine ⟨hT'.withCode ?_, hother, hsame, htbl⟩
  show pg (LP.mem (LP.wr t.pool T i d)) t.root.val t.bounds.code_va.val = _
  rw [hother _ hinv.apart.2.1 (Ne.symm hpage)]
  exact hinv.code

/-- What `empty` finds: a table whose descriptors are all invalid. -/
theorem empty_loop_spec (LP : LawfulPool PoolInst) (t : pagetables.PageTables P)
    (T : pagetables.Ipa) (hU : LP.used t.pool T.val) :
    ∀ (n : Nat) (i : Std.U64) (e : Bool), 512 - i.val < n → i.val ≤ 512 →
    ∃ r, pagetables.PageTables.empty_loop PoolInst t T i e = ok r ∧
      (r = true → e = true ∧ ∀ j, i.val ≤ j → j < 512 → (LP.mem t.pool T.val j).val % 2 = 0) := by
  have hTE : pagetables.TABLE_ENTRIES.val = 512 := by unfold pagetables.TABLE_ENTRIES; decide
  have hV : pagetables.VALID.val = 1 := by unfold pagetables.VALID; decide
  intro n
  induction n with
  | zero => intro i e h; exact absurd h (Nat.not_lt_zero _)
  | succ n ih =>
    intro i e hn hi
    cases e
    · exact ⟨false, by unfold pagetables.PageTables.empty_loop; simp, by simp⟩
    · by_cases hlt : i.val < 512
      · have hrd := LP.rd_eq t.pool T i hU hlt
        set d := LP.mem t.pool T.val i.val
        have hb : (d &&& pagetables.VALID).val = d.val % 2 := by
          rw [UScalar.val_and, hV]; exact Nat.and_two_pow_sub_one_eq_mod d.val 1
        obtain ⟨i₁, hi₁, hi₁v⟩ := add_ok i 1#u64 (by have := u64_lt i; simp; omega)
        have hlt' : i < pagetables.TABLE_ENTRIES := (UScalar.lt_equiv _ _).mpr (by rw [hTE]; exact hlt)
        have h0 : (0#u64 : Std.U64).val = 0 := by scalar_tac
        by_cases hz : d.val % 2 = 0
        · have hz' : (d &&& pagetables.VALID) = 0#u64 :=
            (UScalar.eq_equiv _ _).mpr (by rw [hb, hz, h0])
          have hzn : d.val &&& pagetables.VALID.val = 0 := by rw [← UScalar.val_and, hb, hz]
          obtain ⟨r, hr, hrp⟩ := ih i₁ true (by simp at hi₁v; omega) (by simp at hi₁v; omega)
          refine ⟨r, ?_, ?_⟩
          · rw [← hr]
            conv_lhs => unfold pagetables.PageTables.empty_loop
            simp [hlt', hlt, hTE, hrd, lift, hz', hzn, hi₁]
          · intro h
            obtain ⟨-, hall⟩ := hrp h
            refine ⟨rfl, fun j hj₁ hj₂ => ?_⟩
            by_cases hji : j = i.val
            · rw [hji]; exact hz
            · exact hall j (by simp at hi₁v; omega) hj₂
        · have hz' : ¬ (d &&& pagetables.VALID) = 0#u64 := fun h => hz (by
            have := congrArg UScalar.val h; rw [hb, h0] at this; exact this)
          have hzn : ¬ d.val &&& pagetables.VALID.val = 0 := by rw [← UScalar.val_and, hb]; exact hz
          obtain ⟨r, hr, hrp⟩ := ih i₁ false (by simp at hi₁v; omega) (by simp at hi₁v; omega)
          refine ⟨r, ?_, fun h => absurd (hrp h).1 (by simp)⟩
          rw [← hr]
          conv_lhs => unfold pagetables.PageTables.empty_loop
          simp [hlt', hlt, hTE, hrd, lift, hz', hzn, hi₁]
      · have hge : ¬ i < pagetables.TABLE_ENTRIES := fun h => hlt (by
          have := (UScalar.lt_equiv _ _).mp h; rw [hTE] at this; exact this)
        exact ⟨true, by unfold pagetables.PageTables.empty_loop; simp [hge, hlt, hTE],
          fun _ => ⟨rfl, fun j hj₁ hj₂ => by omega⟩⟩

/-- A list of distinct tables inside a pool of at most 4 GiB is short. -/
theorem nodup_bound (l : List Nat) (ps pe : Nat) (hnd : l.Nodup)
    (hin : ∀ x ∈ l, ps ≤ x ∧ x < pe ∧ x % 4096 = 0) (hsz : pe - ps ≤ 2 ^ 32) :
    l.length ≤ 2 ^ 20 + 1 := by
  let f : Nat → Nat := fun x => x / 4096 - ps / 4096
  have hinj : ∀ x ∈ l, ∀ y ∈ l, f x = f y → x = y := by
    intro x hx y hy h
    have := hin x hx
    have := hin y hy
    simp only [f] at h
    omega
  have hmap : (l.map f).Nodup := List.Nodup.map_on hinj hnd
  have hsub : (l.map f).toFinset ⊆ Finset.range (2 ^ 20 + 1) := by
    intro y hy
    simp only [List.mem_toFinset, List.mem_map] at hy
    obtain ⟨x, hx, rfl⟩ := hy
    have := hin x hx
    simp only [Finset.mem_range, f]
    omega
  calc l.length = (l.map f).length := (List.length_map _).symm
    _ = (l.map f).toFinset.card := (List.toFinset_card_of_nodup hmap).symm
    _ ≤ (Finset.range (2 ^ 20 + 1)).card := Finset.card_le_card hsub
    _ = 2 ^ 20 + 1 := Finset.card_range _

theorem ix_two (v : Nat) : ix v 2 = pre 3 v % 512 := by
  unfold ix pre
  rfl

/-- The pages of `[a, span_end)` cleared, all in the 2 MiB of `at`'s
level-3 table `T`, below fwe's code page: the invariant holds, the walks are
as they were, and a page mapped after was mapped before. -/
theorem unmap_span_loop_spec (LP : LawfulPool PoolInst) (span_end : Std.U64) (T : pagetables.Ipa)
    (at₀ : Nat) (hat₀ : at₀ < 2 ^ 40) :
    ∀ (n : Nat) (t : pagetables.PageTables P) (cleared : Bool) (a : Std.U64),
    span_end.val - a.val < n → Inv LP t →
    tbl (LP.mem t.pool) t.root.val at₀ 3 = some T.val → at₀ ≤ a.val →
    span_end.val ≤ at₀ - at₀ % 2097152 + 2097152 → span_end.val ≤ t.bounds.code_va.val →
    ∃ t' c, pagetables.PageTables.unmap_span_loop PoolInst t span_end T cleared a = ok (t', c) ∧
      Inv LP t' ∧ t'.bounds = t.bounds ∧ t'.root = t.root ∧ t'.retired = t.retired ∧
      t'.generation = t.generation ∧
      (∀ v k, v < 2 ^ 40 → k ≤ 3 →
        tbl (LP.mem t'.pool) t.root.val v k = tbl (LP.mem t.pool) t.root.val v k) ∧
      (∀ v d, v < 2 ^ 40 → pg (LP.mem t'.pool) t.root.val v = some d →
        pg (LP.mem t.pool) t.root.val v = some d) := by
  intro n
  induction n with
  | zero => intro t c a h; exact absurd h (Nat.not_lt_zero _)
  | succ n ih =>
    intro t c a hn hinv hT hle hspan hcode
    have hc40 := hinv.apart.2.1
    have hcal := hinv.apart.1
    by_cases hlt : a.val < span_end.val
    · have ha40 : a.val < 2 ^ 40 := by omega
      -- `a` is in `at`'s 2 MiB: its level-3 table is `T`.
      have hpre : 1 ≤ 3 → pre 3 a.val = pre 3 at₀ := by
        intro _; unfold pre
        simp only [show 12 + 9 * (4 - 3) = 21 by rfl, show (2 : Nat) ^ 21 = 2097152 by rfl]
        omega
      have hTa : tbl (LP.mem t.pool) t.root.val a.val 3 = some T.val := by
        rw [tbl_pre _ _ 3 (le_refl _) hpre]; exact hT
      obtain ⟨hUT, -⟩ := level_only LP t hinv.toT ha40 (le_refl _) hTa
      obtain ⟨i, hi, hiv⟩ := index_spec a 3#u32 (by decide)
      have hix : i.val < 512 := by rw [hiv]; exact ix_lt _ _
      have hrd := LP.rd_eq t.pool T i hUT hix
      have hV : pagetables.VALID.val = 1 := by unfold pagetables.VALID; decide
      set d := LP.mem t.pool T.val i.val
      have hb : (d &&& pagetables.VALID).val = d.val % 2 := by
        rw [UScalar.val_and, hV]; exact Nat.and_two_pow_sub_one_eq_mod d.val 1
      obtain ⟨a₁, ha₁, ha₁v⟩ := add_ok a pagetables.PAGE (by rw [PAGE_val]; omega)
      rw [PAGE_val] at ha₁v
      have hlt' : a < span_end := (UScalar.lt_equiv _ _).mpr hlt
      have h0 : (0#u64 : Std.U64).val = 0 := by scalar_tac
      by_cases hz : d.val % 2 = 0
      · have hz' : (d &&& pagetables.VALID) = 0#u64 :=
          (UScalar.eq_equiv _ _).mpr (by rw [hb, hz, h0])
        have hzn : d.val &&& pagetables.VALID.val = 0 := by rw [← UScalar.val_and, hb, hz]
        have hinv₁ : Inv LP { t with pool := t.pool } := inv_same LP hinv rfl rfl rfl rfl rfl
        obtain ⟨t', c', hl, hi', hb', hr', hret', hg', htbl', hpg'⟩ :=
          ih { t with pool := t.pool } c a₁ (by omega) hinv₁ hT (by omega) hspan hcode
        refine ⟨t', c', ?_, hi', hb', hr', hret', hg', htbl', hpg'⟩
        rw [← hl]
        conv_lhs => unfold pagetables.PageTables.unmap_span_loop
        simp [hlt', hlt, hi, hrd, lift, hz', hzn, ha₁]
      · have hz' : ¬ (d &&& pagetables.VALID) = 0#u64 := fun h => hz (by
          have := congrArg UScalar.val h; rw [hb, h0] at this; exact this)
        have hzn : ¬ d.val &&& pagetables.VALID.val = 0 := by rw [← UScalar.val_and, hb]; exact hz
        have hwr := LP.wr_eq t.pool T i 0#u64 hUT hix
        have hpage : a.val / 4096 ≠ t.bounds.code_va.val / 4096 := by omega
        obtain ⟨hinv₁, -, hsame, htbl⟩ := inv_leaf_write LP t hinv a.val ha40 hpage T hTa i hiv 0#u64
          (fun h => by rw [h0] at h; omega)
        obtain ⟨t', c', hl, hi', hb', hr', hret', hg', htbl', hpg'⟩ :=
          ih { t with pool := LP.wr t.pool T i 0#u64 } true a₁ (by omega) hinv₁
            (by show tbl _ t.root.val at₀ 3 = _; rw [htbl _ 3 hat₀ (le_refl _)]; exact hT)
            (by omega) hspan hcode
        refine ⟨t', c', ?_, hi', hb', hr', hret', hg', ?_, ?_⟩
        · rw [← hl]
          conv_lhs => unfold pagetables.PageTables.unmap_span_loop
          simp [hlt', hlt, hi, hrd, lift, hz', hzn, hwr, ha₁]
        · intro v k hv hk
          rw [htbl' v k hv hk]
          exact htbl v k hv hk
        · intro v d' hv h
          rcases hsame v d' hv (hpg' v d' hv h) with h' | ⟨-, rfl⟩
          · exact h'
          · -- A page holds a page descriptor, and `0` is none.
            exfalso
            have h'' := hpg' v 0#u64 hv h
            unfold pg at h''
            split at h''
            · cases h''
            · split at h''
              · rename_i hv3; simp at h''; rw [h'', h0] at hv3; omega
              · cases h''
    · exact ⟨t, c, by unfold pagetables.PageTables.unmap_span_loop; simp [hlt], hinv, rfl, rfl, rfl, rfl,
        fun _ _ _ _ => rfl, fun _ _ _ h => h⟩

/-- fwe's code page's descriptor is a valid page descriptor. -/
theorem el1D_page (ipa : Std.U64) : (el1D ipa).val % 4 = 3 := by
  show (el1D ipa).val % 2 ^ 2 = 3
  rw [← Nat.and_two_pow_sub_one_eq_mod]
  unfold el1D
  simp [UScalar.val_or, UScalar.val_and, VALID_val, TABLE_val, ATTR_NORMAL_val,
        AP_EL0_val, AP_RO_val, SH_INNER_val, AF_val, NG_val, PXN_val, UXN_val, GP_val,
        ADDR_MASK_val, Nat.and_or_distrib_right, Nat.and_assoc]

/-- fwe's code page's descriptor has its valid bit. -/
theorem el1D_valid (ipa : Std.U64) : (el1D ipa).val % 2 = 1 := by
  have := el1D_page ipa
  omega

/-- The level-3 table `T` of `at`, all of whose descriptors are invalid, cut
out of the tree at its slot of `at`'s level-2 table `L2` and retired: the
invariant holds. -/
theorem inv_unlink (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) (hinv : Inv LP t)
    (at' : Nat) (hat : at' < 2 ^ 40) (L2 T : pagetables.Ipa)
    (hL2 : tbl (LP.mem t.pool) t.root.val at' 2 = some L2.val)
    (hT : tbl (LP.mem t.pool) t.root.val at' 3 = some T.val)
    (hempty : ∀ j, j < 512 → (LP.mem t.pool T.val j).val % 2 = 0)
    (j : Std.U64) (hj : j.val = ix at' 2) :
    ∃ v', alloc.vec.Vec.push t.retired (T, t.generation) = ok v' ∧
      Inv LP { t with pool := LP.wr t.pool L2 j 0#u64, retired := v' } := by
  obtain ⟨hUL, hlevL⟩ := level_only LP t hinv.toT hat (by decide) hL2
  obtain ⟨hUT, hlevT⟩ := level_only LP t hinv.toT hat (le_refl _) hT
  have hPT := (hinv.tables at' 3 T.val hat (by decide) (le_refl _) hT).2.1
  set M := LP.mem t.pool with hMdef
  set r := t.root.val
  set M' := LP.mem (LP.wr t.pool L2 j 0#u64) with hM'def
  have hM' : ∀ X i, M' X i = if X = L2.val ∧ i = j.val then 0#u64 else M X i := by
    intro X i; simp only [hM'def, LP.wr_mem, hMdef]
  have hcut := tbl_cut M M' r L2.val j.val 2 (by decide) hM' hlevL
  -- The walks through the slot reached `T`.
  have hthrT : ∀ v, v < 2 ^ 40 → tbl M r v 2 = some L2.val → ix v 2 = j.val →
      tbl M r v 3 = some T.val := by
    intro v hv h2 hjv
    show (match tbl M r v 2 with | none => none | some X => child M X (ix v 2)) = _
    rw [h2, hjv, hj]
    have : tbl M r at' 3 = (match tbl M r at' 2 with | none => none | some X => child M X (ix at' 2)) :=
      rfl
    rw [this, hL2] at hT
    exact hT
  -- A walk that reaches `T` goes through the slot.
  have hthr : ∀ v, v < 2 ^ 40 → tbl M r v 3 = some T.val →
      tbl M r v 2 = some L2.val ∧ ix v 2 = j.val := by
    intro v hv h3
    have hp := (hinv.tree v at' 3 3 T.val hv hat (by decide) (le_refl _) (by decide) (le_refl _)
      h3 hT).2
    refine ⟨?_, ?_⟩
    · rw [tbl_pre M r 2 (by decide) (fun _ => by
        unfold pre at hp ⊢; exact div_pow_mono (by decide) hp)]
      exact hL2
    · rw [hj, ix_two, ix_two, hp]
  -- Walks past the cut reach nothing; others are as they were.
  have hsub : ∀ v k X, v < 2 ^ 40 → k ≤ 3 → tbl M' r v k = some X → tbl M r v k = some X := by
    intro v k X hv hk h
    rw [hcut v k hv hk] at h
    split at h
    · cases h
    · exact h
  -- fwe's code page is not under the cut: its table is not empty.
  have hc40 := hinv.apart.2.1
  have hcode := hinv.code
  have hcode' : pg M' r t.bounds.code_va.val = pg M r t.bounds.code_va.val := by
    obtain ⟨C, hC, hCd, -⟩ := pg_some hcode
    have hnot : ¬ (tbl M r t.bounds.code_va.val 2 = some L2.val ∧
        ix t.bounds.code_va.val 2 = j.val ∧ 2 < 3) := by
      rintro ⟨h2, hjv, -⟩
      have h3 := hthrT _ hc40 h2 hjv
      rw [h3] at hC
      have hCT : T.val = C := Option.some.inj hC
      have he := hempty (ix t.bounds.code_va.val 3) (ix_lt _ 3)
      have hCd0 : M C (ix t.bounds.code_va.val 3) = el1D t.bounds.code_ipa := hCd
      rw [hCT, hCd0, el1D_valid] at he
      cases he
    have hC' : tbl M' r t.bounds.code_va.val 3 = some C := by
      rw [hcut _ 3 hc40 (le_refl _), if_neg hnot]; exact hC
    have hCL : C ≠ L2.val := fun h => hlevL _ 3 hc40 (le_refl _) (by decide) (by rw [← h]; exact hC)
    have hCd' : M' C (ix t.bounds.code_va.val 3) = el1D t.bounds.code_ipa := by
      simp only [hM', hCL, false_and, ↓reduceIte]; exact hCd
    rw [hcode, pg_of hC' hCd' (el1D_page _)]
  have hpg : ∀ v d, v < 2 ^ 40 → pg M' r v = some d → pg M r v = some d := by
    intro v d hv h
    obtain ⟨X, hX, hXd, hval⟩ := pg_some h
    have hX0 := hsub v 3 X hv (le_refl _) hX
    have hXL : X ≠ L2.val := fun he => hlevL v 3 hv (le_refl _) (by decide) (by rw [← he]; exact hX0)
    simp only [hM', hXL, false_and, ↓reduceIte] at hXd
    exact pg_of hX0 hXd hval
  -- The retired list grows by `T`, which no walk reaches now.
  have hlen : t.retired.val.length < Usize.max := by
    have hb := nodup_bound (t.retired.val.map (fun x => x.1.val)) t.bounds.pool_start.val
      t.bounds.pool_end.val hinv.retired.2
      (by
        intro x hx
        simp only [List.mem_map] at hx
        obtain ⟨y, hy, rfl⟩ := hx
        obtain ⟨-, hP, -⟩ := hinv.retired.1 y hy
        exact ⟨hP.1, hP.2.1, hP.2.2⟩)
      hinv.apart.2.2.2.2.2.2
    rw [List.length_map] at hb
    scalar_tac
  obtain ⟨v', hv', hv'v⟩ := exists_ok_of_spec (alloc.vec.Vec.push_spec t.retired (T, t.generation) hlen)
  refine ⟨v', hv', ⟨hinv.apart, by rw [LP.wr_used]; exact hinv.root, ?_, ?_, ?_, ?_, ?_⟩⟩
  · intro v k X hv hk1 hk hX
    rw [LP.wr_used]
    exact hinv.tables v k X hv hk1 hk (hsub v k X hv hk hX)
  · intro v v' k k' X hv hv' hk1 hk hk1' hk' hX hX'
    exact hinv.tree v v' k k' X hv hv' hk1 hk hk1' hk' (hsub v k X hv hk hX) (hsub v' k' X hv' hk' hX')
  · show pg M' r t.bounds.code_va.val = _
    rw [hcode']
    exact hcode
  · intro v d hv h
    have hv₁ : v < t.bounds.code_va.val := hv
    exact hinv.guest v d hv (hpg v d (by omega) h)
  · rw [hv'v]
    refine ⟨?_, ?_⟩
    · intro x hx
      rcases List.mem_append.mp hx with hx | hx
      · obtain ⟨hU, hP, hun⟩ := hinv.retired.1 x hx
        exact ⟨by rw [LP.wr_used]; exact hU, hP,
          fun v k hv hk h => hun v k hv hk (hsub v k _ hv hk h)⟩
      · simp only [List.mem_singleton] at hx
        subst hx
        refine ⟨by rw [LP.wr_used]; exact hUT, hPT, ?_⟩
        intro v k hv hk h
        have h' := hsub v k _ hv hk h
        by_cases hk3 : k = 3
        · subst hk3
          obtain ⟨h2, hjv⟩ := hthr v hv h'
          rw [hcut v 3 hv (le_refl _), if_pos ⟨h2, hjv, by decide⟩] at h
          cases h
        · exact hlevT v k hv hk hk3 h'
    · rw [List.map_append, List.nodup_append]
      refine ⟨hinv.retired.2, List.nodup_singleton _, ?_⟩
      intro a ha b hb hab
      simp only [List.map_cons, List.map_nil, List.mem_singleton] at hb
      subst hb
      simp only [List.mem_map] at ha
      obtain ⟨x, hx, hxa⟩ := ha
      obtain ⟨-, -, hun⟩ := hinv.retired.1 x hx
      exact hun at' 3 hat (le_refl _) (by rw [hT, hxa, hab])

/-- `unmap_span` of `[at, span_end)` inside `at`'s 2 MiB, below fwe's code
page: the invariant holds. -/
theorem unmap_span_spec (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) (hinv : Inv LP t)
    (at' span_end : Std.U64) (hlt : at'.val < span_end.val)
    (hspan : span_end.val ≤ at'.val - at'.val % 2097152 + 2097152)
    (hcode : span_end.val ≤ t.bounds.code_va.val) :
    ∃ c t', pagetables.PageTables.unmap_span PoolInst t at' span_end = ok (c, t') ∧ Inv LP t' ∧
      t'.bounds = t.bounds ∧ t'.root = t.root ∧ t'.generation = t.generation := by
  have hc40 := hinv.apart.2.1
  have hat : at'.val < 2 ^ 40 := by omega
  obtain ⟨r, hr, hnone, hsome⟩ := leaf_spec LP t hinv.toT at' hat
  rcases r with _ | ⟨L2, T⟩
  · exact ⟨false, t, by unfold pagetables.PageTables.unmap_span; simp [hr], hinv, rfl, rfl, rfl⟩
  · obtain ⟨hL2, hT⟩ := hsome L2 T rfl
    obtain ⟨t₁, c, hl, hi₁, hb₁, hr₁, hret₁, hg₁, htbl₁, -⟩ :=
      unmap_span_loop_spec LP span_end T at'.val hat (span_end.val - at'.val + 1) t false at'
        (by omega) hinv hT (le_refl _) hspan hcode
    rw [← hr₁] at htbl₁
    have hT₁ : tbl (LP.mem t₁.pool) t₁.root.val at'.val 3 = some T.val := by
      rw [htbl₁ _ 3 hat (le_refl _), hr₁]; exact hT
    have hL2₁ : tbl (LP.mem t₁.pool) t₁.root.val at'.val 2 = some L2.val := by
      rw [htbl₁ _ 2 hat (by decide), hr₁]; exact hL2
    cases c
    · exact ⟨false, t₁, by unfold pagetables.PageTables.unmap_span; simp [hr, hl], hi₁, hb₁, hr₁, hg₁⟩
    · obtain ⟨hUT, -⟩ := level_only LP t₁ hi₁.toT hat (le_refl _) hT₁
      obtain ⟨e, he, hep⟩ := empty_loop_spec LP t₁ T hUT 513 0#u64 true (by decide) (by decide)
      cases e
      · exact ⟨true, t₁, by unfold pagetables.PageTables.unmap_span; simp [hr, hl, he], hi₁, hb₁, hr₁,
          hg₁⟩
      · obtain ⟨-, hempty⟩ := hep rfl
        obtain ⟨j, hj, hjv⟩ := index_spec at' 2#u32 (by decide)
        obtain ⟨hUL, -⟩ := level_only LP t₁ hi₁.toT hat (by decide) hL2₁
        have hwr := LP.wr_eq t₁.pool L2 j 0#u64 hUL (by rw [hjv]; exact ix_lt _ _)
        obtain ⟨v', hv', hinv'⟩ := inv_unlink LP t₁ hi₁ at'.val hat L2 T hL2₁ hT₁
          (fun k hk => hempty k (by simp) hk) j hjv
        refine ⟨true, { t₁ with pool := LP.wr t₁.pool L2 j 0#u64, retired := v' }, ?_, hinv', hb₁,
          hr₁, hg₁⟩
        unfold pagetables.PageTables.unmap_span
        simp [hr, hl, he, hj, hwr, hv']

theorem pmin_eq (a b : Std.U64) : pagetables.min a b = ok (mn a b) := by
  unfold pagetables.min mn
  by_cases h : a < b <;> simp [h]

theorem unmap_loop_spec (LP : LawfulPool PoolInst) («end» : Std.U64) :
    ∀ (n : Nat) (t : pagetables.PageTables P) (b : Bool) (at' : Std.U64),
    «end».val - at'.val < n → Inv LP t → «end».val ≤ t.bounds.code_va.val →
    ∃ t' b', pagetables.PageTables.unmap_loop PoolInst t b «end» at' = ok (t', b') ∧ Inv LP t' ∧
      t'.bounds = t.bounds ∧ t'.root = t.root := by
  have hS : pagetables.SPAN.val = 2097152 := by unfold pagetables.SPAN; decide
  intro n
  induction n with
  | zero => intro t b at' h; exact absurd h (Nat.not_lt_zero _)
  | succ n ih =>
    intro t b at' hn hinv hend
    have hc40 := hinv.apart.2.1
    by_cases hlt : at'.val < «end».val
    · obtain ⟨i, hi, hiv⟩ := rem_ok at' pagetables.SPAN (by rw [hS]; decide)
      rw [hS] at hiv
      have hil : i.val ≤ at'.val := by rw [hiv]; exact Nat.mod_le _ _
      obtain ⟨i₁, hi₁, hi₁v⟩ := sub_ok at' i hil
      obtain ⟨i₂, hi₂, hi₂v⟩ := add_ok i₁ pagetables.SPAN (by rw [hS]; omega)
      rw [hS] at hi₂v
      have hmn := mn_facts i₂ «end»
      have hlt' : at' < «end» := (UScalar.lt_equiv _ _).mpr hlt
      have hmod := Nat.mod_lt at'.val (show 0 < 2097152 by decide)
      obtain ⟨c, t₁, hs, hi₁', hb₁, hr₁, -⟩ := unmap_span_spec LP t hinv at' (mn i₂ «end»)
        (by omega) (by omega) (by omega)
      obtain ⟨t', b', hl, hi', hb', hr'⟩ := ih t₁ (if c then true else b) (mn i₂ «end»)
        (by omega) hi₁' (by rw [hb₁]; exact hend)
      refine ⟨t', b', ?_, hi', hb'.trans hb₁, hr'.trans hr₁⟩
      rw [← hl]
      conv_lhs => unfold pagetables.PageTables.unmap_loop
      cases c <;> simp [hlt', hlt, hi, hi₁, hi₂, pmin_eq, hs]
    · exact ⟨t, b, by unfold pagetables.PageTables.unmap_loop; simp [hlt], hinv, rfl, rfl⟩

/-- `unmap` of any range: the invariant holds. It unmaps the guest's pages
of the range only (those below fwe's code page, which stays). -/
theorem unmap_spec (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) (hinv : Inv LP t)
    (va len : Std.U64) :
    ∃ c t', pagetables.PageTables.unmap PoolInst t va len = ok (c, t') ∧ Inv LP t' ∧
      t'.bounds = t.bounds ∧ t'.root = t.root := by
  have hc40 := hinv.apart.2.1
  -- From the range's end (at most fwe's code page), the loop, then a barrier.
  have tail : ∀ e : Std.U64, e.val ≤ t.bounds.code_va.val →
      ∃ t₁ b, pagetables.PageTables.unmap_loop PoolInst t false e va = ok (t₁, b) ∧
        Inv LP { t₁ with pool := LP.bar t₁.pool } ∧
        ({ t₁ with pool := LP.bar t₁.pool } : pagetables.PageTables P).bounds = t.bounds ∧
        ({ t₁ with pool := LP.bar t₁.pool } : pagetables.PageTables P).root = t.root := by
    intro e hev
    obtain ⟨t₁, b, hl, hi₁, hb₁, hr₁⟩ := unmap_loop_spec LP e (e.val - va.val + 1) t false va
      (by omega) hinv hev
    exact ⟨t₁, b, hl, inv_same LP hi₁ rfl rfl rfl (LP.bar_mem _) (LP.bar_used _), hb₁, hr₁⟩
  by_cases h₁ : t.bounds.code_va.val < len.val
  · obtain ⟨t₁, b, hl, h⟩ := tail t.bounds.code_va (le_refl _)
    exact ⟨{ flush := b }, _, by unfold pagetables.PageTables.unmap; simp [h₁, hl, LP.bar_eq], h⟩
  · obtain ⟨i, hi, hiv⟩ := sub_ok t.bounds.code_va len (by omega)
    by_cases h₂ : i.val < va.val
    · obtain ⟨t₁, b, hl, h⟩ := tail t.bounds.code_va (le_refl _)
      exact ⟨{ flush := b }, _, by
        unfold pagetables.PageTables.unmap; simp [h₁, hi, h₂, hl, LP.bar_eq], h⟩
    · obtain ⟨e, he, hev⟩ := add_ok va len (by have := u64_lt t.bounds.code_va; omega)
      obtain ⟨t₁, b, hl, h⟩ := tail e (by omega)
      exact ⟨{ flush := b }, _, by
        unfold pagetables.PageTables.unmap; simp [h₁, hi, h₂, he, hl, LP.bar_eq], h⟩
theorem none_ok (p : pagetables.Perms) : ∃ b, pagetables.Perms.none p = ok b ∧
    (b = true → p.read = false ∧ p.write = false ∧ p.exec = false) := by
  unfold pagetables.Perms.none
  rcases p with ⟨r, w, x, g⟩
  cases r <;> cases w <;> cases x <;> simp

/-- `guests` answers true only for a range that is the guest's: on page
boundaries, its pages below fwe's code page, its IPAs below the guest's
end. -/
theorem guests_spec (b : pagetables.Bounds) (va len : Std.U64) (ipa : pagetables.Ipa) :
    ∃ r, pagetables.guests b va len ipa = ok r ∧
      (r = true → va.val % 4096 = 0 ∧ len.val % 4096 = 0 ∧ ipa.val % 4096 = 0 ∧
        va.val + len.val ≤ b.code_va.val ∧ ipa.val + len.val ≤ b.guest_ipa_end.val) := by
  unfold pagetables.guests
  by_cases c₁ : va.val % 4096 = 0
  · by_cases c₂ : len.val % 4096 = 0
    · by_cases c₃ : ipa.val % 4096 = 0
      · by_cases c₄ : va.val ≤ b.code_va.val
        · obtain ⟨i, hi, hiv⟩ := sub_ok b.code_va va c₄
          by_cases c₅ : len.val ≤ i.val
          · by_cases c₆ : ipa.val ≤ b.guest_ipa_end.val
            · obtain ⟨i₂, hi₂, hi₂v⟩ := sub_ok b.guest_ipa_end ipa c₆
              by_cases c₇ : len.val ≤ i₂.val
              · exact ⟨true, by simp [aligned_eq, c₁, c₂, c₃, c₄, hi, c₅, c₆, hi₂, c₇],
                  fun _ => ⟨c₁, c₂, c₃, by omega, by omega⟩⟩
              · exact ⟨false, by simp [aligned_eq, c₁, c₂, c₃, c₄, hi, c₅, c₆, hi₂, c₇], by simp⟩
            · exact ⟨false, by simp [aligned_eq, c₁, c₂, c₃, c₄, hi, c₅, c₆], by simp⟩
          · exact ⟨false, by simp [aligned_eq, c₁, c₂, c₃, c₄, hi, c₅], by simp⟩
        · exact ⟨false, by simp [aligned_eq, c₁, c₂, c₃, c₄], by simp⟩
      · exact ⟨false, by simp [aligned_eq, c₁, c₂, c₃], by simp⟩
    · exact ⟨false, by simp [aligned_eq, c₁, c₂], by simp⟩
  · exact ⟨false, by simp [aligned_eq, c₁], by simp⟩

/-- `map` of any range: the invariant holds. A range that is not the
guest's (not on page boundaries, or reaching fwe's code page or the IPAs
past the guest's end) is refused, and nothing changes. With some access
given (`map` with none unmaps), no page outside `[va, va + len)` changes,
and a `map` that succeeds maps each page of the range to its IPA, `ipa`
plus its offset in the range, with `p`'s descriptor. -/
theorem map_spec (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) (hinv : Inv LP t)
    (va len : Std.U64) (ipa : pagetables.Ipa) (p : pagetables.Perms) :
    Refused LP t.bounds (pagetables.PageTables.map PoolInst t va len ipa p) ∨
    ∃ res t', pagetables.PageTables.map PoolInst t va len ipa p = ok (res, t') ∧ Inv LP t' ∧
      t'.bounds = t.bounds ∧ t'.root = t.root ∧
      (¬ (p.read = false ∧ p.write = false ∧ p.exec = false) →
        (∀ v, v < 2 ^ 40 → (v < va.val ∨ va.val + len.val ≤ v) →
          pg (LP.mem t'.pool) t.root.val v = pg (LP.mem t.pool) t.root.val v) ∧
        (∀ c, res = core.result.Result.Ok c → ∀ v, v < 2 ^ 40 → va.val ≤ v →
          v < va.val + len.val →
          ∃ d : pagetables.Ipa, d.val = ipa.val + (v - v % 4096 - va.val) ∧
            pg (LP.mem t'.pool) t.root.val v = some (pdv d p))) := by
  obtain ⟨pn, hpn, hpnt⟩ := none_ok p
  cases pn
  · obtain ⟨g, hg, hgp⟩ := guests_spec t.bounds va len ipa
    cases g
    · exact Or.inr ⟨core.result.Result.Err (), t, by unfold pagetables.PageTables.map; simp [hpn, hg],
        hinv, rfl, rfl, fun _ => ⟨fun _ _ _ => rfl, fun c h => by cases h⟩⟩
    · obtain ⟨c₁, c₂, c₃, c₄, c₅⟩ := hgp rfl
      rcases map_loop_spec LP va len ipa p c₁ c₂ c₃
        (len.val + 2) t false va true (by simp <;> omega) hinv c₄ c₅ c₁ (le_refl _) (by omega) with
        ⟨hbad, hl⟩ | ⟨t₁, b, ok₁, hl, hi₁, hb₁, hr₁, hout, hin⟩
      · exact Or.inl ⟨hbad, by unfold pagetables.PageTables.map; simp [hpn, hg, hl]⟩
      refine Or.inr ⟨if ok₁ then core.result.Result.Ok { flush := b } else core.result.Result.Err (),
        { t₁ with pool := LP.bar t₁.pool }, ?_,
        inv_same LP hi₁ rfl rfl rfl (LP.bar_mem _) (LP.bar_used _), hb₁, hr₁, fun _ => ⟨?_, ?_⟩⟩
      · unfold pagetables.PageTables.map
        cases ok₁ <;> simp [hpn, hg, hl, LP.bar_eq]
      · intro v hv ho
        show pg (LP.mem (LP.bar t₁.pool)) t.root.val v = _
        rw [LP.bar_mem]
        exact hout v hv ho
      · intro c hc v hv h₁ h₂
        cases ok₁
        · simp at hc
        · show ∃ d : pagetables.Ipa, _ ∧ pg (LP.mem (LP.bar t₁.pool)) t.root.val v = _
          rw [LP.bar_mem]
          exact hin rfl v hv h₁ h₂
  · obtain ⟨c, t', hu, hi', hb', hr'⟩ := unmap_spec LP t hinv va len
    exact Or.inr ⟨core.result.Result.Ok c, t', by unfold pagetables.PageTables.map; simp [hpn, hu],
      hi', hb', hr', fun h => absurd (hpnt rfl) h⟩

/-! ## Generations and freeing -/

theorem set_generation_spec (LP : LawfulPool PoolInst) (t : pagetables.PageTables P)
    (hinv : Inv LP t) (g : Std.U64) :
    ∃ t', pagetables.PageTables.set_generation PoolInst t g = ok t' ∧ Inv LP t' ∧
      t'.bounds = t.bounds ∧ t'.root = t.root :=
  ⟨_, rfl, inv_same LP hinv rfl rfl rfl rfl rfl, rfl, rfl⟩

/-- What `flushed`'s loop has done by entry `i`: the entries before it that
the flush covers are freed, the others kept in `later`. -/
def FlushedTo (LP : LawfulPool PoolInst) (t₀ : pagetables.PageTables P) (upto : Nat) (i : Nat)
    (p : P) (later : List (pagetables.Ipa × Std.U64)) : Prop :=
  LP.mem p = LP.mem t₀.pool ∧
  LP.used p = (fun y => LP.used t₀.pool y ∧
    ¬ ∃ x ∈ t₀.retired.val.take i, x.2.val ≤ upto ∧ x.1.val = y) ∧
  later = (t₀.retired.val.take i).filter (fun x => ¬ x.2.val ≤ upto)

theorem flushed_loop_spec (LP : LawfulPool PoolInst) (t₀ : pagetables.PageTables P)
    (hinv : Inv LP t₀) (upto : Std.U64) :
    ∀ (n : Nat) (i : Std.Usize) (p : P) (later : alloc.vec.Vec (pagetables.Ipa × Std.U64)),
    t₀.retired.val.length - i.val < n → i.val ≤ t₀.retired.val.length →
    FlushedTo LP t₀ upto.val i.val p later.val →
    ∃ p' later', pagetables.PageTables.flushed_loop PoolInst { t₀ with pool := p } upto later i =
        ok (p', t₀.bounds, t₀.root, t₀.generation, later') ∧
      FlushedTo LP t₀ upto.val t₀.retired.val.length p' later'.val := by
  have hlen := hinv.retired
  intro n
  induction n with
  | zero => intro i p later h; exact absurd h (Nat.not_lt_zero _)
  | succ n ih =>
    intro i p later hn hi hst
    by_cases hlt : i.val < t₀.retired.val.length
    · have hidx := exists_ok_of_spec (alloc.vec.Vec.index_usize_spec t₀.retired i hlt)
      obtain ⟨x, hx, hxv⟩ := hidx
      obtain ⟨i₁, hi₁, hi₁v⟩ := exists_ok_of_spec (UScalar.add_spec (x := i) (y := 1#usize)
        (by have := alloc.vec.Vec.len_ineq t₀.retired; scalar_tac))
      have htake : t₀.retired.val.take (i.val + 1) = t₀.retired.val.take i.val ++ [x] := by
        rw [hxv]; exact List.take_succ_eq_append_getElem hlt
      have hlt' : i < alloc.vec.Vec.len t₀.retired :=
        (UScalar.lt_equiv _ _).mpr (by rw [alloc.vec.Vec.len_val]; exact hlt)
      obtain ⟨hm, hu, hl⟩ := hst
      by_cases hg : x.2.val ≤ upto.val
      · -- Freed.
        obtain ⟨p', later', heq, hst'⟩ := ih i₁ (LP.fre p x.1) later (by simp at hi₁v; omega)
          (by simp at hi₁v; omega) (by
            refine ⟨by rw [LP.fre_mem, hm], ?_, ?_⟩
            · rw [LP.fre_used, hu]
              funext y
              simp only [hi₁v, show (1#usize : Std.Usize).val = 1 by scalar_tac, htake,
                List.mem_append, List.mem_singleton]
              apply propext
              constructor
              · rintro ⟨⟨h₁, h₂⟩, h₃⟩
                refine ⟨h₁, ?_⟩
                rintro ⟨z, hz | rfl, hz₁, hz₂⟩
                · exact h₂ ⟨z, hz, hz₁, hz₂⟩
                · exact h₃ hz₂.symm
              · rintro ⟨h₁, h₂⟩
                exact ⟨⟨h₁, fun ⟨z, hz, hz₁, hz₂⟩ => h₂ ⟨z, Or.inl hz, hz₁, hz₂⟩⟩,
                  fun h => h₂ ⟨x, Or.inr rfl, hg, h.symm⟩⟩
            · simp only [hi₁v, show (1#usize : Std.Usize).val = 1 by scalar_tac, htake,
                List.filter_append, hl]
              simp [hg])
        -- The table freed is out: retired, and listed once, so not freed yet.
        have hux : LP.used p x.1.val := by
          rw [hu]
          refine ⟨(hlen.1 x (by rw [hxv]; exact List.getElem_mem hlt)).1, ?_⟩
          rintro ⟨z, hz, -, hzx⟩
          obtain ⟨j, hj, hjz⟩ := List.mem_take_iff_getElem.mp hz
          have hji := (List.Nodup.getElem_inj_iff hlen.2 (i := j) (j := i.val)
            (hi := by simp; omega) (hj := by simp; exact hlt)).mp (by
              simp only [List.getElem_map]; rw [hjz, ← hxv]; exact hzx)
          omega
        refine ⟨p', later', ?_, hst'⟩
        rw [← heq]
        conv_lhs => unfold pagetables.PageTables.flushed_loop
        have hg' : x.2 ≤ upto := (UScalar.le_equiv _ _).mpr hg
        rcases x with ⟨xt, xg⟩
        simp [hlt', hlt, alloc.vec.Vec.index_slice_index, hx, hg', hg, LP.fre_eq, hux, hi₁]
      · -- Kept for a later flush.
        have hpush : later.val.length < Usize.max := by
          have : later.val.length ≤ i.val := by
            rw [hl]; exact (List.length_filter_le _ _).trans (List.length_take_le _ _)
          have := alloc.vec.Vec.len_ineq t₀.retired
          omega
        obtain ⟨later₂, hp, hpv⟩ := exists_ok_of_spec (alloc.vec.Vec.push_spec later x hpush)
        obtain ⟨p', later', heq, hst'⟩ := ih i₁ p later₂ (by simp at hi₁v; omega)
          (by simp at hi₁v; omega) (by
            refine ⟨hm, ?_, ?_⟩
            · rw [hu]
              funext y
              simp only [hi₁v, show (1#usize : Std.Usize).val = 1 by scalar_tac, htake,
                List.mem_append, List.mem_singleton]
              apply propext
              constructor
              · rintro ⟨h₁, h₂⟩
                refine ⟨h₁, ?_⟩
                rintro ⟨z, hz | rfl, hz₁, hz₂⟩
                · exact h₂ ⟨z, hz, hz₁, hz₂⟩
                · exact hg hz₁
              · rintro ⟨h₁, h₂⟩
                exact ⟨h₁, fun ⟨z, hz, hz₁, hz₂⟩ => h₂ ⟨z, Or.inl hz, hz₁, hz₂⟩⟩
            · rw [hpv, hl]
              simp only [hi₁v, show (1#usize : Std.Usize).val = 1 by scalar_tac, htake,
                List.filter_append]
              have hgx : upto.val < x.2.val := by omega
              simp [hgx])
        refine ⟨p', later', ?_, hst'⟩
        rw [← heq]
        conv_lhs => unfold pagetables.PageTables.flushed_loop
        have hg' : ¬ x.2 ≤ upto := fun h => hg ((UScalar.le_equiv _ _).mp h)
        rcases x with ⟨xt, xg⟩
        simp [hlt', hlt, alloc.vec.Vec.index_slice_index, hx, hg', hg, hp, hi₁]
    · have hieq : i.val = t₀.retired.val.length := by omega
      have hge : ¬ i < alloc.vec.Vec.len t₀.retired :=
        fun h => hlt (by have := (UScalar.lt_equiv _ _).mp h; rw [alloc.vec.Vec.len_val] at this; exact this)
      refine ⟨p, later, by unfold pagetables.PageTables.flushed_loop; simp [hge, hlt], ?_⟩
      rw [← hieq]
      exact hst

/-- `flushed` frees the retired tables the flush covers and keeps the
others: the invariant holds. -/
theorem flushed_spec (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) (hinv : Inv LP t)
    (upto : Std.U64) :
    ∃ t', pagetables.PageTables.flushed PoolInst t upto = ok t' ∧ Inv LP t' ∧
      t'.bounds = t.bounds ∧ t'.root = t.root := by
  obtain ⟨p', later', hl, hm, hu, hlv⟩ := flushed_loop_spec LP t hinv upto
    (t.retired.val.length + 1) 0#usize t.pool (alloc.vec.Vec.new _) (by simp) (by simp)
    ⟨rfl, by funext y; simp, by simp⟩
  rw [List.take_length] at hu hlv
  refine ⟨⟨p', t.bounds, t.root, later', t.generation⟩, ?_, ?_, rfl, rfl⟩
  · unfold pagetables.PageTables.flushed
    have : ({ t with pool := t.pool } : pagetables.PageTables P) = t := rfl
    rw [this] at hl
    simp [hl]
  · -- A table freed was retired: no walk reaches it.
    have hfreed : ∀ y, LP.used t.pool y → ¬ LP.used p' y →
        ∀ va k, va < 2 ^ 40 → k ≤ 3 → tbl (LP.mem t.pool) t.root.val va k ≠ some y := by
      intro y hy hny va k hva hk h
      rw [hu] at hny
      simp only [not_and, not_not] at hny
      obtain ⟨x, hx, -, hxy⟩ := hny hy
      exact (hinv.retired.1 x hx).2.2 va k hva hk (by rw [h, hxy])
    have hused : ∀ va k X, va < 2 ^ 40 → k ≤ 3 → tbl (LP.mem t.pool) t.root.val va k = some X →
        LP.used t.pool X → LP.used p' X := by
      intro va k X hva hk h hU
      by_contra hn
      exact hfreed X hU hn va k hva hk h
    have hroot : LP.used p' t.root.val :=
      hused 0 0 t.root.val (by decide) (by decide) rfl hinv.root.1
    refine ⟨hinv.apart, ⟨hroot, hinv.root.2⟩, ?_, ?_, ?_, ?_, ?_⟩
    · intro va k X hva hk1 hk h
      show _ ∧ _ ∧ _
      rw [hm] at h
      obtain ⟨hU, hP, hne⟩ := hinv.tables va k X hva hk1 hk h
      exact ⟨hused va k X hva hk h hU, hP, hne⟩
    · intro va va' k k' X hva hva' hk1 hk hk1' hk' h h'
      rw [hm] at h h'
      exact hinv.tree va va' k k' X hva hva' hk1 hk hk1' hk' h h'
    · show pg (LP.mem p') t.root.val t.bounds.code_va.val = _
      rw [hm]; exact hinv.code
    · intro va d hva h
      rw [hm] at h
      exact hinv.guest va d hva h
    · rw [hlv]
      refine ⟨?_, ?_⟩
      · intro x hx
        rw [List.mem_filter] at hx
        obtain ⟨hx, hxg⟩ := hx
        obtain ⟨hU, hP, hun⟩ := hinv.retired.1 x hx
        refine ⟨?_, hP, fun va k hva hk h => hun va k hva hk (by rw [← hm]; exact h)⟩
        rw [hu]
        refine ⟨hU, ?_⟩
        rintro ⟨z, hz, hz₁, hz₂⟩
        -- Tables are listed once: `z` is `x`.
        have hzx : z = x := by
          have hnd := hinv.retired.2
          exact List.inj_on_of_nodup_map hnd hz hx hz₂
        rw [hzx] at hz₁
        simp at hxg
        omega
      · exact hinv.retired.2.sublist (List.filter_sublist.map _)

/-! ## Making the tables -/

/-- `apart` answers true only for bounds that keep the guest's pages apart
from fwe's. -/
theorem apart_spec (b : pagetables.Bounds) :
    ∃ r, pagetables.apart b = ok r ∧
      (r = true → b.code_va.val % 4096 = 0 ∧ b.code_va.val < 2 ^ 40 ∧
        b.guest_ipa_end.val ≤ b.pool_start.val ∧ b.pool_end.val ≤ 2 ^ 48 ∧
        b.guest_ipa_end.val % 4096 = 0 ∧ b.pool_start.val ≤ b.pool_end.val ∧
        b.pool_end.val - b.pool_start.val ≤ 2 ^ 32) := by
  have hVA : pagetables.VA_LIMIT.val = 1099511627776 := by unfold pagetables.VA_LIMIT; decide
  have hIL : pagetables.IPA_LIMIT.val = 281474976710656 := by unfold pagetables.IPA_LIMIT; decide
  have hMP : pagetables.MAX_POOL.val = 4294967296 := by unfold pagetables.MAX_POOL; decide
  unfold pagetables.apart
  by_cases c₁ : b.code_va.val % 4096 = 0
  · by_cases c₂ : b.code_va.val < 1099511627776
    · have c₂' : b.code_va < pagetables.VA_LIMIT := (UScalar.lt_equiv _ _).mpr (by rw [hVA]; exact c₂)
      by_cases c₃ : b.code_ipa.val % 4096 = 0
      · by_cases c₄ : b.guest_ipa_end.val % 4096 = 0
        · by_cases c₅ : b.guest_ipa_end.val ≤ b.pool_start.val
          · by_cases c₆ : b.pool_start.val ≤ b.pool_end.val
            · obtain ⟨i, hi, hiv⟩ := sub_ok b.pool_end b.pool_start c₆
              by_cases c₇ : i.val ≤ 4294967296
              · have c₇' : i ≤ pagetables.MAX_POOL := (UScalar.le_equiv _ _).mpr (by rw [hMP]; exact c₇)
                by_cases c₈ : b.pool_end.val ≤ 281474976710656
                · have c₈' : b.pool_end ≤ pagetables.IPA_LIMIT :=
                    (UScalar.le_equiv _ _).mpr (by rw [hIL]; exact c₈)
                  have yes : b.code_va.val % 4096 = 0 ∧ b.code_va.val < 2 ^ 40 ∧
                      b.guest_ipa_end.val ≤ b.pool_start.val ∧ b.pool_end.val ≤ 2 ^ 48 ∧
                      b.guest_ipa_end.val % 4096 = 0 ∧ b.pool_start.val ≤ b.pool_end.val ∧
                      b.pool_end.val - b.pool_start.val ≤ 2 ^ 32 :=
                    ⟨c₁, by omega, c₅, by omega, c₄, c₆, by omega⟩
                  -- What is left decides only whether the code page is apart.
                  by_cases c₉ : b.guest_ipa_end.val ≤ b.code_ipa.val
                  · by_cases c₁₀ : b.code_ipa.val < 281474976710656
                    · have c₁₀' : b.code_ipa < pagetables.IPA_LIMIT :=
                        (UScalar.lt_equiv _ _).mpr (by rw [hIL]; exact c₁₀)
                      obtain ⟨j, hj, hjv⟩ := add_ok b.code_ipa pagetables.PAGE (by rw [PAGE_val]; omega)
                      by_cases c₁₁ : j.val ≤ b.pool_start.val
                      · exact ⟨true, by simp [aligned_eq, hVA, hIL, hMP, PAGE_val, c₁, c₂, c₂', c₃, c₄, c₅, c₆, hi, c₇, c₇', c₈, c₈', c₉,
                          c₁₀, c₁₀', hj, c₁₁], fun _ => yes⟩
                      · exact ⟨decide (b.pool_end.val ≤ b.code_ipa.val), by simp [aligned_eq, hVA, hIL,
                          hMP, PAGE_val, c₁, c₂, c₂', c₃, c₄, c₅, c₆, hi, c₇, c₇', c₈, c₈', c₉,
                          c₁₀, c₁₀', hj, c₁₁], fun _ => yes⟩
                    · have c₁₀' : ¬ b.code_ipa < pagetables.IPA_LIMIT := fun h =>
                        c₁₀ (by have := (UScalar.lt_equiv _ _).mp h; rw [hIL] at this; exact this)
                      exact ⟨false, by simp [aligned_eq, hVA, hIL, hMP, PAGE_val, c₁, c₂, c₂', c₃, c₄, c₅, c₆, hi, c₇, c₇', c₈, c₈', c₉,
                        c₁₀, c₁₀'], by simp⟩
                  · exact ⟨false, by simp [aligned_eq, hVA, hIL, hMP, PAGE_val, c₁, c₂, c₂', c₃, c₄, c₅, c₆, hi, c₇, c₇', c₈, c₈', c₉],
                      by simp⟩
                · have c₈' : ¬ b.pool_end ≤ pagetables.IPA_LIMIT := fun h =>
                    c₈ (by have := (UScalar.le_equiv _ _).mp h; rw [hIL] at this; exact this)
                  exact ⟨false, by simp [aligned_eq, hVA, hIL, hMP, PAGE_val, c₁, c₂, c₂', c₃, c₄, c₅, c₆, hi, c₇, c₇', c₈, c₈'], by simp⟩
              · have c₇' : ¬ i ≤ pagetables.MAX_POOL := fun h =>
                  c₇ (by have := (UScalar.le_equiv _ _).mp h; rw [hMP] at this; exact this)
                exact ⟨false, by simp [aligned_eq, hVA, hIL, hMP, PAGE_val, c₁, c₂, c₂', c₃, c₄, c₅, c₆, hi, c₇, c₇'], by simp⟩
            · exact ⟨false, by simp [aligned_eq, hVA, hIL, hMP, PAGE_val, c₁, c₂, c₂', c₃, c₄, c₅, c₆], by simp⟩
          · exact ⟨false, by simp [aligned_eq, hVA, hIL, hMP, PAGE_val, c₁, c₂, c₂', c₃, c₄, c₅], by simp⟩
        · exact ⟨false, by simp [aligned_eq, hVA, hIL, hMP, PAGE_val, c₁, c₂, c₂', c₃, c₄], by simp⟩
      · exact ⟨false, by simp [aligned_eq, hVA, hIL, hMP, PAGE_val, c₁, c₂, c₂', c₃], by simp⟩
    · have c₂' : ¬ b.code_va < pagetables.VA_LIMIT := fun h =>
        c₂ (by have := (UScalar.lt_equiv _ _).mp h; rw [hVA] at this; exact this)
      exact ⟨false, by simp [aligned_eq, hVA, hIL, hMP, PAGE_val, c₁, c₂, c₂'], by simp⟩
  · exact ⟨false, by simp [aligned_eq, c₁], by simp⟩

/-- The tables `new` makes, of a pool whose range is the bounds' pool's:
the invariant holds — fwe's code page is mapped as fwe's code, and no
guest page is mapped. -/
theorem new_spec (LP : LawfulPool PoolInst) (pool : P) (bounds : pagetables.Bounds) :
    Refused LP bounds (pagetables.PageTables.new PoolInst pool bounds) ∨
    ∃ r, pagetables.PageTables.new PoolInst pool bounds = ok r ∧ ∀ t, r = some t → Inv LP t := by
  obtain ⟨a, ha, hap⟩ := apart_spec bounds
  cases a
  · exact Or.inr ⟨none, by unfold pagetables.PageTables.new; simp [ha], by simp⟩
  · have hA := hap rfl
    set t₀ : pagetables.PageTables P :=
      ⟨pool, bounds, 0#u64, alloc.vec.Vec.new _, 0#u64⟩ with ht₀
    rcases alloc_table_spec LP t₀ with ⟨hbad, hal⟩ | ⟨r₁, t₁, hal, hb₁, hr₁, hret₁, hg₁, hres⟩
    · exact Or.inl ⟨hbad, by unfold pagetables.PageTables.new; simp [ha, ← ht₀, hal]⟩
    rcases r₁ with _ | R
    · exact Or.inr ⟨none, by unfold pagetables.PageTables.new; simp [ha, ← ht₀, hal], by simp⟩
    · obtain ⟨hnot, hu₁, hinR, hm₁⟩ := hres
      set t₂ : pagetables.PageTables P := { t₁ with root := R } with ht₂
      -- The root is clear: no walk reaches a table past it.
      have hnone : ∀ v k, 1 ≤ k → tbl (LP.mem t₂.pool) t₂.root.val v k = none := by
        intro v k hk
        apply tbl_none_past _ _ v 0 R.val rfl
        · unfold child
          show (if (LP.mem t₁.pool R.val (ix v 0)).val % 4 = 3 then _ else none) = none
          have h0 : (0#u64 : Std.U64).val = 0 := by scalar_tac
          simp [hm₁, h0]
        · omega
      have hT₂ : InvT LP t₂ := by
        refine ⟨by rw [ht₂, hb₁]; exact hA,
          ⟨by rw [ht₂, hu₁]; exact Or.inr rfl, by rw [ht₂, hb₁]; exact hinR⟩, ?_, ?_, ?_, ?_⟩
        · intro v k X _ hk1 _ h
          rw [hnone v k hk1] at h
          cases h
        · intro v v' k k' X _ _ hk1 _ _ _ h
          rw [hnone v k hk1] at h
          cases h
        · intro v d _ h
          unfold pg at h
          rw [hnone v 3 (by decide)] at h
          cases h
        · refine ⟨?_, ?_⟩
          · intro x hx
            rw [ht₂, hret₁] at hx
            change x ∈ ([] : List (pagetables.Ipa × Std.U64)) at hx
            simp at hx
          · rw [ht₂, hret₁]
            change (List.map _ ([] : List (pagetables.Ipa × Std.U64))).Nodup
            simp
      have hc40 := hA.2.1
      have hb₂ : t₂.bounds = bounds := by simp [ht₂, hb₁, ht₀]
      rcases leaf_made_spec LP t₂ hT₂ bounds.code_va hc40 with
        ⟨hbad, hlm⟩ | ⟨r₃, t₃, hlm, hi₃, hb₃, hr₃, hret₃, hg₃, -, -, hres₃⟩
      · exact Or.inl ⟨by rw [← hb₂]; exact hbad,
          by unfold pagetables.PageTables.new; simp [ha, ← ht₀, hal, ← ht₂, hlm]⟩
      rcases r₃ with _ | C
      · exact Or.inr ⟨none, by unfold pagetables.PageTables.new; simp [ha, ← ht₀, hal, ← ht₂, hlm],
          by simp⟩
      · have hC := hres₃ C rfl
        rw [← hr₃] at hC
        obtain ⟨hUC, -⟩ := level_only LP t₃ hi₃ hc40 (le_refl _) hC
        obtain ⟨i, hi, hiv⟩ := index_spec bounds.code_va 3#u32 (by decide)
        have hwr := LP.wr_eq t₃.pool C i (el1D bounds.code_ipa) hUC (by rw [hiv]; exact ix_lt _ _)
        have hcv : t₃.bounds.code_va = bounds.code_va := by rw [hb₃, ht₂, hb₁]
        obtain ⟨hT₄, -, -, htbl⟩ := inv_leaf_writeT LP t₃ hi₃ bounds.code_va.val hc40 C hC i hiv
          (el1D bounds.code_ipa) (fun h => absurd h (by rw [hcv]; exact lt_irrefl _))
        -- fwe's code page is now mapped.
        have hcode : pg (LP.mem (LP.wr t₃.pool C i (el1D bounds.code_ipa))) t₃.root.val
            bounds.code_va.val = some (el1D bounds.code_ipa) := by
          unfold pg
          rw [htbl _ 3 hc40 (le_refl _), hC]
          simp [LP.wr_mem, hiv, el1D_page]
        have hinv₄ : Inv LP { t₃ with pool := LP.wr t₃.pool C i (el1D bounds.code_ipa) } :=
          hT₄.withCode (by
            show pg _ t₃.root.val t₃.bounds.code_va.val = some (el1D t₃.bounds.code_ipa)
            rw [hcv, show t₃.bounds.code_ipa = bounds.code_ipa by rw [hb₃, ht₂, hb₁]]
            exact hcode)
        refine Or.inr ⟨some { t₃ with pool := LP.bar (LP.wr t₃.pool C i (el1D bounds.code_ipa)) }, ?_,
          ?_⟩
        · unfold pagetables.PageTables.new
          simp [ha, ← ht₀, hal, ← ht₂, hlm, hi, el1_code_descriptor_eq, hwr, LP.bar_eq]
        · intro t ht
          simp at ht
          subst ht
          exact inv_same LP hinv₄ rfl rfl rfl (LP.bar_mem _) (LP.bar_used _)

/-! ## What the hardware walks -/

/-- Every table a walk of the tables reaches is one of the pool's, inside
its range. -/
theorem walks_in_pool (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) (hinv : Inv LP t)
    (va level X : Nat) (hva : va < 2 ^ 40) (hl : level ≤ 3)
    (h : tbl (LP.mem t.pool) t.root.val va level = some X) :
    LP.used t.pool X ∧ InPool t.bounds X := by
  by_cases h0 : level = 0
  · subst h0
    simp only [tbl, Option.some.injEq] at h
    subst h
    exact hinv.root
  · obtain ⟨hU, hP, -⟩ := hinv.tables va level X hva (by omega) hl h
    exact ⟨hU, hP⟩

/-- A walk of fwe's code page finds it out of EL0's reach: neither
readable, writable nor executable by the guest. -/
theorem translate_code (LP : LawfulPool PoolInst) (t : pagetables.PageTables P) (hinv : Inv LP t) :
    ∃ (ipa : pagetables.Ipa) (p : pagetables.Perms), pagetables.PageTables.translate PoolInst t t.bounds.code_va =
      ok (some (ipa, p)) ∧ p.read = false ∧ p.write = false ∧ p.exec = false := by
  have hc40 := hinv.apart.2.1
  have hcode := hinv.code
  -- The code page's table and descriptor.
  obtain ⟨C, hC, hd⟩ : ∃ C, tbl (LP.mem t.pool) t.root.val t.bounds.code_va.val 3 = some C ∧
      LP.mem t.pool C (ix t.bounds.code_va.val 3) = el1D t.bounds.code_ipa := by
    unfold pg at hcode
    split at hcode
    · cases hcode
    · rename_i C hC
      split at hcode
      · simp at hcode; exact ⟨C, hC, hcode⟩
      · cases hcode
  obtain ⟨r, hr, hnone, hsome⟩ := leaf_spec LP t hinv.toT t.bounds.code_va hc40
  rcases r with _ | ⟨L2, C'⟩
  · exact absurd ((hnone.mp rfl).symm.trans hC) (by simp)
  · obtain ⟨-, hC3⟩ := hsome L2 C' rfl
    have hCC : C = C'.val := Option.some.inj (hC.symm.trans hC3)
    obtain ⟨i, hi, hiv⟩ := index_spec t.bounds.code_va 3#u32 (by decide)
    have hU : LP.used t.pool C'.val := (walks_in_pool LP t hinv _ 3 _ hc40 (le_refl _) hC3).1
    have hrd := LP.rd_eq t.pool C' i hU (by rw [hiv]; exact ix_lt _ _)
    rw [hiv, ← hCC] at hrd
    simp only [u32_3, hd] at hrd
    -- The descriptor's bits: a valid page, no EL0 access, not executable.
    set d := el1D t.bounds.code_ipa
    have h0 : (0#u64 : Std.U64).val = 0 := by scalar_tac
    have hv : d &&& (pagetables.VALID ||| pagetables.TABLE) = pagetables.VALID ||| pagetables.TABLE := by
      apply (UScalar.eq_equiv _ _).mpr
      unfold d el1D
      simp [UScalar.val_or, UScalar.val_and, VALID_val, TABLE_val, ATTR_NORMAL_val,
        AP_EL0_val, AP_RO_val, SH_INNER_val, AF_val, NG_val, PXN_val, UXN_val, GP_val,
        ADDR_MASK_val, Nat.and_or_distrib_right, Nat.and_assoc]
    have he : d &&& pagetables.AP_EL0 = 0#u64 := by
      apply (UScalar.eq_equiv _ _).mpr
      unfold d el1D
      simp [UScalar.val_or, UScalar.val_and, VALID_val, TABLE_val, ATTR_NORMAL_val,
        AP_EL0_val, AP_RO_val, SH_INNER_val, AF_val, NG_val, PXN_val, UXN_val, GP_val,
        ADDR_MASK_val, Nat.and_or_distrib_right, Nat.and_assoc, h0]
    have hx : ¬ d &&& pagetables.UXN = 0#u64 := by
      intro h
      have h' := congrArg UScalar.val h
      unfold d el1D at h'
      simp [UScalar.val_or, UScalar.val_and, VALID_val, TABLE_val, ATTR_NORMAL_val,
        AP_EL0_val, AP_RO_val, SH_INNER_val, AF_val, NG_val, PXN_val, UXN_val, GP_val,
        ADDR_MASK_val, Nat.and_or_distrib_right, Nat.and_assoc, h0] at h'
    have hm : (d &&& pagetables.ADDR_MASK).val < 2 ^ 48 := by
      rw [UScalar.val_and]
      exact Nat.lt_of_le_of_lt Nat.and_le_right (by unfold pagetables.ADDR_MASK; decide)
    obtain ⟨z, hz, hzv⟩ := sub_ok pagetables.PAGE 1#u64 (by rw [PAGE_val]; decide)
    have hlo : (t.bounds.code_va &&& z).val < 4096 := by
      rw [UScalar.val_and, hzv, PAGE_val]
      exact Nat.lt_of_le_of_lt Nat.and_le_right (by decide)
    obtain ⟨s, hs, -⟩ := add_ok (d &&& pagetables.ADDR_MASK) (t.bounds.code_va &&& z) (by omega)
    have hlim : ¬ t.bounds.code_va ≥ pagetables.VA_LIMIT := fun h => by
      have := (UScalar.le_equiv _ _).mp h
      have hVA : pagetables.VA_LIMIT.val = 2 ^ 40 := by unfold pagetables.VA_LIMIT; decide
      omega
    refine ⟨s, ⟨false, false, false, (d &&& pagetables.GP != 0#u64)⟩, ?_, rfl, rfl, rfl⟩
    unfold pagetables.PageTables.translate
    have hvN := congrArg UScalar.val hv
    have heN := congrArg UScalar.val he
    simp at hvN heN
    simp [hlim, hr, hi, hrd, pagetables.decode, lift, hv, hvN, he, heN, hx, hz, hs]

end fwe_addrspace

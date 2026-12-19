import Fwe.Addrspace.Funs
/-!
# What an index does, and the arithmetic the proofs share

Of `crates/addrspace`, translated by Aeneas (`Funs.lean`, made by
`tools/gen-lean.sh`). The region map and the room reach their ordered map
only through the trait `Index`; the proofs hold for any index that does
what its methods say (`Lawful`): its entries, as Lean sees them, are a
partial map from starts to ends and values (`abs`), each method's answer
is the one that map gives, and the edits change the map at one start.

- `Holds f s e`: the entry at `s` holds `[s, e)`; `Covered f p`: some
  entry holds `p`; `Apart f`: no entry is empty, none overlaps another.
- `cnt f lo hi`: how many entries start in `[lo, hi)`, which each loop
  that removes entries makes smaller (it ends).
-/
open Aeneas Aeneas.Std Result
namespace fwe_addrspace

/-- A computation that ends with a value for which `P` holds, and neither
fails nor runs forever, is `ok` of one. -/
theorem exists_ok_of_spec {α : Type} {m : Result α} {P : α → Prop} (h : m ⦃ x => P x ⦄) :
    ∃ x, m = ok x ∧ P x := by
  cases m
  · rename_i x
    rw [WP.spec_ok] at h
    exact ⟨x, rfl, h⟩
  · exact absurd h (by rw [WP.spec_vis]; exact id)
  · exact absurd h (by rw [WP.spec_div]; exact id)

theorem sub_ok (x y : Std.U64) (h : y.val ≤ x.val) :
    ∃ z : Std.U64, x - y = ok z ∧ z.val = x.val - y.val := by
  obtain ⟨z, hz, hp⟩ := exists_ok_of_spec (UScalar.sub_spec (x := x) (y := y) h)
  exact ⟨z, hz, hp.1⟩

theorem add_ok (x y : Std.U64) (h : x.val + y.val < 2 ^ 64) :
    ∃ z : Std.U64, x + y = ok z ∧ z.val = x.val + y.val := by
  obtain ⟨z, hz, hp⟩ := exists_ok_of_spec (UScalar.add_spec (x := x) (y := y) (by scalar_tac))
  exact ⟨z, hz, hp⟩

theorem rem_ok (x y : Std.U64) (h : y.val ≠ 0) :
    ∃ z : Std.U64, x % y = ok z ∧ z.val = x.val % y.val := by
  obtain ⟨z, hz, hp⟩ := exists_ok_of_spec (UScalar.rem_spec x h)
  exact ⟨z, hz, hp⟩

theorem u64_lt (x : Std.U64) : x.val < 2 ^ 64 := by scalar_tac

theorem U64_MAX_val : core.num.U64.MAX.val = 2 ^ 64 - 1 := by
  first | rfl | decide | simp [core.num.U64.MAX, U64.rMax]

/-- `max`'s answer. -/
def mx (a b : Std.U64) : Std.U64 := if a > b then a else b

/-- `min`'s answer. -/
def mn (a b : Std.U64) : Std.U64 := if a < b then a else b

theorem max_eq (a b : Std.U64) : max a b = ok (mx a b) := by
  unfold max mx
  by_cases h : a > b <;> simp [h]

theorem min_eq (a b : Std.U64) : min a b = ok (mn a b) := by
  unfold min mn
  by_cases h : a < b <;> simp [h]

theorem mx_val (a b : Std.U64) :
    (mx a b).val = if b.val < a.val then a.val else b.val := by
  unfold mx
  by_cases h : b.val < a.val <;> simp [h]

theorem mn_val (a b : Std.U64) :
    (mn a b).val = if a.val < b.val then a.val else b.val := by
  unfold mn
  by_cases h : a.val < b.val <;> simp [h]

/-- Rounding up by the remainder lands on a multiple. -/
theorem add_sub_mod (a n : Nat) (hn : 0 < n) : (a + (n - a % n)) % n = 0 := by
  have h₁ : a % n < n := Nat.mod_lt a hn
  have h₂ : a % n + n * (a / n) = a := Nat.mod_add_div a n
  have h₃ : a + (n - a % n) = n * (a / n + 1) := by
    rw [Nat.mul_add, Nat.mul_one]
    generalize a % n = r at h₁ h₂ ⊢
    generalize n * (a / n) = q at h₂ ⊢
    omega
  rw [h₃, Nat.mul_mod_right]

/-- `align_up`'s place, if any, is a multiple of `align` at or above `a`. -/
theorem align_up_spec (a align : Std.U64) (h : 0 < align.val) :
    ∃ r, align_up a align = ok r ∧ ∀ x, r = some x → a.val ≤ x.val ∧ x.val % align.val = 0 := by
  obtain ⟨r, hr, hrv⟩ := rem_ok a align (by omega)
  have hrlt : r.val < align.val := by rw [hrv]; exact Nat.mod_lt _ h
  unfold align_up
  by_cases h0 : r.val = 0
  · have hz : r = 0#u64 := (UScalar.eq_equiv _ _).mpr (by simp [h0])
    refine ⟨some a, by simp [hr, hz], ?_⟩
    intro x hx
    simp at hx
    subst hx
    exact ⟨le_refl _, by rw [← hrv]; exact h0⟩
  · have hnz : ¬ r = 0#u64 := fun hz => h0 (by rw [hz]; rfl)
    obtain ⟨i, hi, hiv⟩ := sub_ok align r (by omega)
    obtain ⟨i₁, hi₁, hi₁v⟩ := sub_ok core.num.U64.MAX i (by rw [U64_MAX_val]; have := u64_lt i; omega)
    rw [U64_MAX_val] at hi₁v
    by_cases hov : i₁.val < a.val
    · exact ⟨none, by simp [hr, hnz, hi, hi₁, hov], by simp⟩
    · obtain ⟨i₂, hi₂, hi₂v⟩ := add_ok a i (by have := u64_lt i; omega)
      refine ⟨some i₂, by simp [hr, hnz, hi, hi₁, hov, hi₂], ?_⟩
      intro x hx
      simp at hx
      subst hx
      constructor
      · omega
      · rw [hi₂v, hiv, hrv]
        exact add_sub_mod a.val align.val h

/-- `align_down`'s place is a multiple of `align` at or below `a`, and
within `align` of it. -/
theorem align_down_spec (a align : Std.U64) (h : 0 < align.val) :
    ∃ x, align_down a align = ok x ∧ x.val ≤ a.val ∧ x.val % align.val = 0 ∧
      a.val < x.val + align.val := by
  obtain ⟨r, hr, hrv⟩ := rem_ok a align (by omega)
  have hle : r.val ≤ a.val := by rw [hrv]; exact Nat.mod_le _ _
  obtain ⟨x, hx, hxv⟩ := sub_ok a r hle
  refine ⟨x, by unfold align_down; simp [hr, hx], by omega, ?_, ?_⟩
  · rw [hxv, hrv]
    exact Nat.sub_mod_eq_zero_of_mod_eq (Nat.mod_mod a.val align.val).symm
  · have := Nat.mod_lt a.val h
    omega

theorem mx_facts (a b : Std.U64) :
    a.val ≤ (mx a b).val ∧ b.val ≤ (mx a b).val ∧ ((mx a b).val = a.val ∨ (mx a b).val = b.val) := by
  rw [mx_val]; split <;> omega

theorem mn_facts (a b : Std.U64) :
    (mn a b).val ≤ a.val ∧ (mn a b).val ≤ b.val ∧ ((mn a b).val = a.val ∨ (mn a b).val = b.val) := by
  rw [mn_val]; split <;> omega

/-! ## Entries -/

/-- The entry at `s` holds `[s, e)`. -/
def Holds {V : Type} (f : Nat → Option (Nat × V)) (s e : Nat) : Prop := ∃ v, f s = some (e, v)

/-- Some entry holds `p`. -/
def Covered {V : Type} (f : Nat → Option (Nat × V)) (p : Nat) : Prop :=
  ∃ s e, Holds f s e ∧ s ≤ p ∧ p < e

/-- No entry is empty, and none overlaps another (they may touch). -/
def Apart {V : Type} (f : Nat → Option (Nat × V)) : Prop :=
  (∀ s e, Holds f s e → s < e) ∧
    ∀ s₁ e₁ s₂ e₂, Holds f s₁ e₁ → Holds f s₂ e₂ → s₁ < s₂ → e₁ ≤ s₂

/-- Every entry of `g` is one of `f`. -/
def Sub {V : Type} (g f : Nat → Option (Nat × V)) : Prop := ∀ s e, Holds g s e → Holds f s e

theorem holds_update {V : Type} (f : Nat → Option (Nat × V)) (s k e : Nat)
    (x : Option (Nat × V)) :
    Holds (Function.update f s x) k e ↔ (k = s ∧ ∃ v, x = some (e, v)) ∨ (k ≠ s ∧ Holds f k e) := by
  unfold Holds
  by_cases h : k = s
  · subst h
    simp
  · simp [Function.update_apply, h]

theorem holds_unique {V : Type} {f : Nat → Option (Nat × V)} {s e₁ e₂ : Nat}
    (h₁ : Holds f s e₁) (h₂ : Holds f s e₂) : e₁ = e₂ := by
  obtain ⟨v₁, hv₁⟩ := h₁
  obtain ⟨v₂, hv₂⟩ := h₂
  rw [hv₁] at hv₂
  simp at hv₂
  exact hv₂.1

theorem not_holds_of_none {V : Type} {f : Nat → Option (Nat × V)} {s e : Nat}
    (h : f s = none) : ¬ Holds f s e := by
  rintro ⟨v, hv⟩
  rw [h] at hv
  cases hv

theorem sub_update_none {V : Type} (f : Nat → Option (Nat × V)) (s : Nat) :
    Sub (Function.update f s none) f := by
  intro k e h
  rcases (holds_update f s k e none).mp h with ⟨_, v, hv⟩ | ⟨_, h'⟩
  · cases hv
  · exact h'

theorem apart_sub {V : Type} {g f : Nat → Option (Nat × V)} (h : Sub g f) (hf : Apart f) :
    Apart g :=
  ⟨fun s e hs => hf.1 s e (h s e hs),
    fun s₁ e₁ s₂ e₂ h₁ h₂ hlt => hf.2 s₁ e₁ s₂ e₂ (h s₁ e₁ h₁) (h s₂ e₂ h₂) hlt⟩

theorem covered_sub {V : Type} {g f : Nat → Option (Nat × V)} (h : Sub g f) {p : Nat}
    (hc : Covered g p) : Covered f p := by
  obtain ⟨s, e, hs, h₁, h₂⟩ := hc
  exact ⟨s, e, h s e hs, h₁, h₂⟩

/-- Removing the entry at `s` takes away what it held, and nothing else. -/
theorem covered_remove {V : Type} {f : Nat → Option (Nat × V)} {s e : Nat} (h : Holds f s e)
    (p : Nat) : Covered f p ↔ Covered (Function.update f s none) p ∨ (s ≤ p ∧ p < e) := by
  constructor
  · rintro ⟨k, ek, hk, h₁, h₂⟩
    by_cases hks : k = s
    · subst hks
      right
      have he := holds_unique hk h
      subst he
      exact ⟨h₁, h₂⟩
    · left
      exact ⟨k, ek, (holds_update f s k ek none).mpr (Or.inr ⟨hks, hk⟩), h₁, h₂⟩
  · rintro (⟨k, ek, hk, h₁, h₂⟩ | ⟨h₁, h₂⟩)
    · exact ⟨k, ek, sub_update_none f s k ek hk, h₁, h₂⟩
    · exact ⟨s, e, h, h₁, h₂⟩

/-- An entry put where there was none adds what it holds. -/
theorem covered_put_fresh {V : Type} {f : Nat → Option (Nat × V)} {s e : Nat} (v : V)
    (h₀ : f s = none) (p : Nat) :
    Covered (Function.update f s (some (e, v))) p ↔ Covered f p ∨ (s ≤ p ∧ p < e) := by
  constructor
  · rintro ⟨k, ek, hk, h₁, h₂⟩
    rcases (holds_update f s k ek _).mp hk with ⟨hks, v', hv⟩ | ⟨_, hk'⟩
    · right
      simp at hv
      obtain ⟨he, -⟩ := hv
      subst hks
      subst he
      exact ⟨h₁, h₂⟩
    · left
      exact ⟨k, ek, hk', h₁, h₂⟩
  · rintro (⟨k, ek, hk, h₁, h₂⟩ | ⟨h₁, h₂⟩)
    · have hne : k ≠ s := by
        intro hks
        subst hks
        exact not_holds_of_none h₀ hk
      exact ⟨k, ek, (holds_update f s k ek _).mpr (Or.inr ⟨hne, hk⟩), h₁, h₂⟩
    · exact ⟨s, e, (holds_update f s s e _).mpr (Or.inl ⟨rfl, v, rfl⟩), h₁, h₂⟩

/-- An entry put at `s`, apart from the others, leaves the entries apart. -/
theorem apart_put {V : Type} {f : Nat → Option (Nat × V)} {s e : Nat} (v : V) (hap : Apart f)
    (hse : s < e) (hbel : ∀ k ek, Holds f k ek → k < s → ek ≤ s)
    (habove : ∀ k ek, Holds f k ek → s < k → e ≤ k) :
    Apart (Function.update f s (some (e, v))) := by
  constructor
  · intro k ek hk
    rcases (holds_update f s k ek _).mp hk with ⟨hks, v', hv⟩ | ⟨_, hk'⟩
    · simp at hv
      obtain ⟨he, -⟩ := hv
      subst hks
      subst he
      exact hse
    · exact hap.1 k ek hk'
  · intro s₁ e₁ s₂ e₂ h₁ h₂ hlt
    rcases (holds_update f s s₁ e₁ _).mp h₁ with ⟨hs₁, v₁, hv₁⟩ | ⟨hne₁, h₁'⟩ <;>
      rcases (holds_update f s s₂ e₂ _).mp h₂ with ⟨hs₂, v₂, hv₂⟩ | ⟨hne₂, h₂'⟩
    · omega
    · simp at hv₁
      obtain ⟨he, -⟩ := hv₁
      subst hs₁
      subst he
      exact habove s₂ e₂ h₂' hlt
    · subst hs₂
      exact hbel s₁ e₁ h₁' hlt
    · exact hap.2 s₁ e₁ s₂ e₂ h₁' h₂' hlt

/-! ## The index's laws -/

/-- What `at_or_below` answers, for the entries `f`, at `a`. -/
def BelowIs {V : Type} (f : Nat → Option (Nat × V)) (a : Nat) :
    Option (Std.U64 × Std.U64) → Prop
  | none => ∀ k, k ≤ a → f k = none
  | some (s, e) => s.val ≤ a ∧ Holds f s.val e.val ∧ ∀ k, s.val < k → k ≤ a → f k = none

/-- What `at_or_above` answers, for the entries `f`, at `a`. -/
def AboveIs {V : Type} (f : Nat → Option (Nat × V)) (a : Nat) :
    Option (Std.U64 × Std.U64) → Prop
  | none => ∀ k, a ≤ k → f k = none
  | some (s, e) => a ≤ s.val ∧ Holds f s.val e.val ∧ ∀ k, a ≤ k → k < s.val → f k = none

/-- What `below` answers: the entry that starts below `a`. -/
def StrictBelowIs {V : Type} (f : Nat → Option (Nat × V)) (a : Nat) :
    Option (Std.U64 × Std.U64) → Prop
  | none => ∀ k, k < a → f k = none
  | some (s, e) => s.val < a ∧ Holds f s.val e.val ∧ ∀ k, s.val < k → k < a → f k = none

/-- An index that does what `Index` says: its entries are `abs`, each
lookup's answer is the one they give, and each edit changes them at one
start. -/
structure Lawful {I V : Type} (inst : Index I V) where
  abs : I → Nat → Option (Nat × V)
  keys : ∀ m k, (abs m k).isSome = true → k < 2 ^ 64
  findBelow : I → Std.U64 → Option (Std.U64 × Std.U64)
  findBelow_eq : ∀ m a, inst.at_or_below m a = ok (findBelow m a)
  findBelow_is : ∀ m a, BelowIs (abs m) a.val (findBelow m a)
  findAbove : I → Std.U64 → Option (Std.U64 × Std.U64)
  findAbove_eq : ∀ m a, inst.at_or_above m a = ok (findAbove m a)
  findAbove_is : ∀ m a, AboveIs (abs m) a.val (findAbove m a)
  put : I → Std.U64 → Std.U64 → V → I
  put_eq : ∀ m s e v, inst.put m s e v = ok (put m s e v)
  put_abs : ∀ m s e v, abs (put m s e v) = Function.update (abs m) s.val (some (e.val, v))
  setEnd : I → Std.U64 → Std.U64 → I
  setEnd_eq : ∀ m s e, inst.set_end m s e = ok (setEnd m s e)
  setEnd_abs : ∀ m s e,
    abs (setEnd m s e) = Function.update (abs m) s.val ((abs m s.val).map fun p => (e.val, p.2))
  del : I → Std.U64 → I
  del_eq : ∀ m s, inst.remove m s = ok (del m s)
  del_abs : ∀ m s, abs (del m s) = Function.update (abs m) s.val none

theorem below_spec {I V : Type} {inst : Index I V} (L : Lawful inst) (m : I) (a : Std.U64) :
    ∃ r, below inst m a = ok r ∧ StrictBelowIs (L.abs m) a.val r := by
  unfold below
  by_cases ha : a.val = 0
  · have h0 : a = 0#u64 := (UScalar.eq_equiv _ _).mpr (by simp [ha])
    refine ⟨none, by simp [h0], ?_⟩
    simp only [StrictBelowIs]
    intro k hk
    omega
  · obtain ⟨a₁, ha₁, hv⟩ := sub_ok a 1#u64 (by simp; omega)
    have h0 : ¬ a = 0#u64 := fun h => ha (by rw [h]; rfl)
    refine ⟨L.findBelow m a₁, by simp [h0, ha₁, L.findBelow_eq], ?_⟩
    have hb := L.findBelow_is m a₁
    rcases hB : L.findBelow m a₁ with _ | ⟨s, e⟩ <;> rw [hB] at hb <;>
      simp only [BelowIs, StrictBelowIs] at hb ⊢
    · intro k hk
      exact hb k (by simp at hv; omega)
    · obtain ⟨h₁, h₂, h₃⟩ := hb
      simp at hv
      exact ⟨by omega, h₂, fun k hk₁ hk₂ => h₃ k hk₁ (by omega)⟩

/-! ## The measure loops shrink -/

/-- How many entries start in `[lo, hi)`. -/
def cnt {V : Type} (f : Nat → Option (Nat × V)) (lo hi : Nat) : Nat :=
  ((Finset.range hi).filter (fun k => lo ≤ k ∧ (f k).isSome = true)).card

theorem cnt_remove {V : Type} (f : Nat → Option (Nat × V)) (lo hi s : Nat)
    (hs : (f s).isSome = true) (h₁ : lo ≤ s) (h₂ : s < hi) :
    cnt (Function.update f s none) lo hi < cnt f lo hi := by
  unfold cnt
  apply Finset.card_lt_card
  refine (Finset.ssubset_iff_of_subset ?_).mpr ⟨s, ?_, ?_⟩
  · intro k hk
    simp only [Finset.mem_filter, Finset.mem_range, Function.update_apply] at hk ⊢
    by_cases hks : k = s
    · simp [hks] at hk
    · simp only [hks, if_false] at hk
      exact hk
  · simp only [Finset.mem_filter, Finset.mem_range]
    exact ⟨h₂, h₁, hs⟩
  · simp [Finset.mem_filter, Function.update_apply]

theorem cnt_update_out {V : Type} (f : Nat → Option (Nat × V)) (lo hi k : Nat)
    (x : Option (Nat × V)) (h : ¬ (lo ≤ k ∧ k < hi)) :
    cnt (Function.update f k x) lo hi = cnt f lo hi := by
  unfold cnt
  apply congrArg
  apply Finset.filter_congr
  intro j hj
  simp only [Finset.mem_range] at hj
  simp only [Function.update_apply]
  by_cases hjk : j = k
  · subst hjk
    constructor
    · rintro ⟨h₁, -⟩
      exact absurd ⟨h₁, hj⟩ h
    · rintro ⟨h₁, -⟩
      exact absurd ⟨h₁, hj⟩ h
  · simp only [hjk, if_false]

theorem holds_isSome {V : Type} {f : Nat → Option (Nat × V)} {s e : Nat} (h : Holds f s e) :
    (f s).isSome = true := by
  obtain ⟨v, hv⟩ := h
  simp [hv]

end fwe_addrspace

import Fwe.Addrspace.Index
/-!
# The region map: mappings never overlap, and each edit maps what it says

Of `crates/addrspace/src/regions.rs`, translated by Aeneas (`Funs.lean`).
For any lawful index (`Lawful`) whose values are seen from an offset as
`Mapping` says (`Valued`: `atV v 0 = v`, `atV (atV v a) b = atV v (a + b)`,
and `continues` true exactly when the next value is the first seen from
the offset), and whose mappings are apart:

- `cut_spec`: a cut leaves every page mapped as it was, and no mapping
  across the cut;
- `clear_spec`: `clear` unmaps exactly `[start, end)`;
- `insert_spec`: `insert` maps exactly `[start, end)`, each page with the
  value seen from it, and leaves every other page as it was;
- `update_spec`: `update` changes the mapped pages of its range only, each
  to the edit of the mapping it was in;
- `find_free_spec`: the place `find_free` gives is aligned, inside its
  bounds, and mapped by nothing;

and every edit leaves the mappings apart.

The laws ask the index for a mapping's value only where a mapping starts,
as a map's lookup by start panics elsewhere: the proofs show the region map
asks for no other. `IndexModel.lean` builds an index that keeps the laws,
and fwe's own index (`crates/kernel/src/vmas.rs`) and mappings
(`crates/kernel/src/maps.rs`) are tested against them.
-/
open Aeneas Aeneas.Std Result
namespace fwe_addrspace

variable {I V : Type} {inst : Index I V}

/-- An index whose values are mappings: each seen from an offset as
`atV` says, and the index's own comparisons of them answer by it. -/
structure Valued (inst : Index I V) (L : Lawful inst) where
  atV : V → Nat → V
  at_zero : ∀ v, atV v 0 = v
  at_at : ∀ v a b, atV (atV v a) b = atV v (a + b)
  valueAt : I → Std.U64 → Std.U64 → V
  /-- Each look at a value is of a mapping that is there (the index's
  lookups by start, `self.0[&start]` for a map, panic otherwise): the
  proofs show every call the region map makes is of one. -/
  valueAt_eq : ∀ m s o, (L.abs m s.val).isSome = true →
    inst.value_at m s o = ok (valueAt m s o)
  valueAt_is : ∀ m s o e v, L.abs m s.val = some (e, v) → valueAt m s o = atV v o.val
  cont : I → Std.U64 → Std.U64 → V → Bool
  cont_eq : ∀ m s o n, (L.abs m s.val).isSome = true →
    inst.continues m s o n = ok (cont m s o n)
  cont_iff : ∀ m s o n e v, L.abs m s.val = some (e, v) →
    (cont m s o n = true ↔ n = atV v o.val)
  contFrom : I → V → Std.U64 → Std.U64 → Bool
  contFrom_eq : ∀ m v o s, (L.abs m s.val).isSome = true →
    inst.continues_from m v o s = ok (contFrom m v o s)
  contFrom_iff : ∀ m v o s e w, L.abs m s.val = some (e, w) →
    (contFrom m v o s = true ↔ w = atV v o.val)
  joinsF : I → Std.U64 → Std.U64 → Std.U64 → Bool
  joins_eq : ∀ m a o b, (L.abs m a.val).isSome = true → (L.abs m b.val).isSome = true →
    inst.joins m a o b = ok (joinsF m a o b)
  joins_iff : ∀ m a o b ea va eb vb, L.abs m a.val = some (ea, va) →
    L.abs m b.val = some (eb, vb) → (joinsF m a o b = true ↔ vb = atV va o.val)

variable {L : Lawful inst}

/-- Page `p` is mapped, with `w`: the mapping holding it, seen from it. -/
def Maps (A : Valued inst L) (f : Nat → Option (Nat × V)) (p : Nat) (w : V) : Prop :=
  ∃ s e v, f s = some (e, v) ∧ s ≤ p ∧ p < e ∧ w = A.atV v (p - s)

theorem maps_put_fresh (A : Valued inst L) {f : Nat → Option (Nat × V)} {k e : Nat} (v : V)
    (h₀ : f k = none) (p : Nat) (w : V) :
    Maps A (Function.update f k (some (e, v))) p w ↔
      Maps A f p w ∨ (k ≤ p ∧ p < e ∧ w = A.atV v (p - k)) := by
  constructor
  · rintro ⟨s, e', v', hs, h₁, h₂, hw⟩
    by_cases hsk : s = k
    · subst hsk
      simp at hs
      obtain ⟨he, hv⟩ := hs
      subst he
      subst hv
      exact Or.inr ⟨h₁, h₂, hw⟩
    · rw [Function.update_of_ne hsk] at hs
      exact Or.inl ⟨s, e', v', hs, h₁, h₂, hw⟩
  · rintro (⟨s, e', v', hs, h₁, h₂, hw⟩ | ⟨h₁, h₂, hw⟩)
    · have hsk : s ≠ k := by
        intro h
        subst h
        rw [h₀] at hs
        cases hs
      exact ⟨s, e', v', by rw [Function.update_of_ne hsk]; exact hs, h₁, h₂, hw⟩
    · exact ⟨k, e, v, by simp, h₁, h₂, hw⟩

theorem maps_remove (A : Valued inst L) {f : Nat → Option (Nat × V)} {s e : Nat} {v : V}
    (h : f s = some (e, v)) (p : Nat) (w : V) :
    Maps A f p w ↔
      Maps A (Function.update f s none) p w ∨ (s ≤ p ∧ p < e ∧ w = A.atV v (p - s)) := by
  constructor
  · rintro ⟨k, e', v', hk, h₁, h₂, hw⟩
    by_cases hks : k = s
    · subst hks
      rw [h] at hk
      simp at hk
      obtain ⟨he, hv⟩ := hk
      subst he
      subst hv
      exact Or.inr ⟨h₁, h₂, hw⟩
    · exact Or.inl ⟨k, e', v', by rw [Function.update_of_ne hks]; exact hk, h₁, h₂, hw⟩
  · rintro (⟨k, e', v', hk, h₁, h₂, hw⟩ | ⟨h₁, h₂, hw⟩)
    · by_cases hks : k = s
      · subst hks
        simp at hk
      · rw [Function.update_of_ne hks] at hk
        exact ⟨k, e', v', hk, h₁, h₂, hw⟩
    · exact ⟨s, e, v, h, h₁, h₂, hw⟩

/-- A page is covered exactly when it is mapped. -/
theorem covered_iff_maps (A : Valued inst L) (f : Nat → Option (Nat × V)) (p : Nat) :
    Covered f p ↔ ∃ w, Maps A f p w := by
  constructor
  · rintro ⟨s, e, ⟨v, hv⟩, h₁, h₂⟩
    exact ⟨A.atV v (p - s), s, e, v, hv, h₁, h₂, rfl⟩
  · rintro ⟨w, s, e, v, hv, h₁, h₂, -⟩
    exact ⟨s, e, ⟨v, hv⟩, h₁, h₂⟩

/-- The mapping at `s` cut back to end at `e'` (not past its end). -/
theorem shrink_eq {f : Nat → Option (Nat × V)} {s e' : Nat} {v : V} :
    Function.update f s (some (e', v)) =
      Function.update (Function.update f s none) s (some (e', v)) := by
  rw [Function.update_idem]

/-- A mapping split at `a`: its second part seen from `a`. -/
theorem maps_split (A : Valued inst L) {f : Nat → Option (Nat × V)} {s e a : Nat} {v : V}
    (h : f s = some (e, v)) (hsa : s < a) (hae : a < e) (hfa : f a = none) (p : Nat) (w : V) :
    Maps A (Function.update (Function.update f s (some (a, v))) a (some (e, A.atV v (a - s)))) p w ↔
      Maps A f p w := by
  have hfa' : Function.update f s (some (a, v)) a = none := by
    rw [Function.update_of_ne (by omega)]; exact hfa
  rw [maps_put_fresh A _ hfa' p w, shrink_eq, maps_put_fresh A _ (by simp) p w,
    maps_remove A h p w, A.at_at]
  constructor
  · rintro ((h₀ | ⟨h₁, h₂, hw⟩) | ⟨h₁, h₂, hw⟩)
    · exact Or.inl h₀
    · exact Or.inr ⟨h₁, by omega, hw⟩
    · refine Or.inr ⟨by omega, h₂, ?_⟩
      rw [hw]
      congr 1
      omega
  · rintro (h₀ | ⟨h₁, h₂, hw⟩)
    · exact Or.inl (Or.inl h₀)
    · by_cases hpa : p < a
      · exact Or.inl (Or.inr ⟨h₁, hpa, hw⟩)
      · refine Or.inr ⟨by omega, h₂, ?_⟩
        rw [hw]
        congr 1
        omega

/-- Two mappings that hold the same page are the same one. -/
theorem entry_unique {f : Nat → Option (Nat × V)} (hap : Apart f) {s₁ e₁ s₂ e₂ p : Nat}
    (h₁ : Holds f s₁ e₁) (h₂ : Holds f s₂ e₂) (hp₁ : s₁ ≤ p ∧ p < e₁) (hp₂ : s₂ ≤ p ∧ p < e₂) :
    s₁ = s₂ := by
  rcases Nat.lt_trichotomy s₁ s₂ with h | h | h
  · have := hap.2 s₁ e₁ s₂ e₂ h₁ h₂ h
    omega
  · exact h
  · have := hap.2 s₂ e₂ s₁ e₁ h₂ h₁ h
    omega

/-! ## `cut` -/

/-- A cut at `addr` maps every page as before, keeps the mappings apart,
and leaves none across `addr`. -/
theorem cut_spec (A : Valued inst L) (m : I) (addr : Std.U64) (hap : Apart (L.abs m)) :
    ∃ m', regions.cut inst m addr = ok m' ∧ Apart (L.abs m') ∧
      (∀ p w, Maps A (L.abs m') p w ↔ Maps A (L.abs m) p w) ∧
      (∀ s e, Holds (L.abs m') s e → s < addr.val → e ≤ addr.val) ∧
      (∀ s e, Holds (L.abs m') s e → addr.val ≤ s → Holds (L.abs m) s e ∨ s = addr.val) ∧
      (∀ s e, Holds (L.abs m') s e → s < addr.val → ∃ e', Holds (L.abs m) s e' ∧ e ≤ e') ∧
      (L.abs m' = L.abs m ∨ ∃ s e v, L.abs m s = some (e, v) ∧ s < addr.val ∧ addr.val < e ∧
        L.abs m' = Function.update (Function.update (L.abs m) s (some (addr.val, v))) addr.val
          (some (e, A.atV v (addr.val - s)))) := by
  obtain ⟨r, hr, hrs⟩ := below_spec L m addr
  rcases r with _ | ⟨s, e⟩
  · simp only [StrictBelowIs] at hrs
    refine ⟨m, by unfold regions.cut; simp [hr], hap, fun p w => Iff.rfl, ?_, ?_, ?_, Or.inl rfl⟩
    · intro k ek hk hks
      exact absurd hk (not_holds_of_none (hrs k hks))
    · intro k ek hk _
      exact Or.inl hk
    · intro k ek hk _
      exact ⟨ek, hk, le_refl _⟩
  · simp only [StrictBelowIs] at hrs
    obtain ⟨hsa, ⟨v, hv⟩, hgap⟩ := hrs
    have hH : Holds (L.abs m) s.val e.val := ⟨v, hv⟩
    have hse := hap.1 _ _ hH
    have hafter : ∀ k ek, Holds (L.abs m) k ek → s.val < k → e.val ≤ k :=
      fun k ek hk hsk => hap.2 s.val e.val k ek hH hk hsk
    by_cases hea : addr.val < e.val
    · obtain ⟨i, hi, hiv⟩ := sub_ok addr s (by omega)
      have hval := A.valueAt_is m s i e.val v hv
      have hset := L.setEnd_abs m s addr
      rw [hv] at hset
      simp only [Option.map_some] at hset
      have hput := L.put_abs (L.setEnd m s addr) addr e (A.valueAt m s i)
      have hfa : L.abs m addr.val = none := by
        by_contra hc
        obtain ⟨⟨ek, v'⟩, hv'⟩ := Option.ne_none_iff_exists'.mp hc
        have := hafter addr.val ek ⟨v', hv'⟩ hsa
        omega
      have habs : L.abs (L.put (L.setEnd m s addr) addr e (A.valueAt m s i)) =
          Function.update (Function.update (L.abs m) s.val (some (addr.val, v))) addr.val
            (some (e.val, A.atV v (addr.val - s.val))) := by
        rw [hput, hset, hval, hiv]
      refine ⟨L.put (L.setEnd m s addr) addr e (A.valueAt m s i), ?_, ?_, ?_, ?_, ?_, ?_,
        Or.inr ⟨s.val, e.val, v, hv, hsa, hea, habs⟩⟩
      · unfold regions.cut
        simp [hr, hea, hi, A.valueAt_eq, hv, L.setEnd_eq, L.put_eq]
      · rw [habs]
        have hap₁ : Apart (Function.update (L.abs m) s.val (some (addr.val, v))) := by
          refine apart_put v hap hsa ?_ ?_
          · intro k ek hk hks
            exact hap.2 k ek s.val e.val hk hH hks
          · intro k ek hk hks
            have := hafter k ek hk hks
            omega
        refine apart_put _ hap₁ hea ?_ ?_
        · intro k ek hk hka
          rcases (holds_update _ _ _ _ _).mp hk with ⟨hks, v', hv'⟩ | ⟨hne, hk'⟩
          · simp at hv'
            omega
          · rcases Nat.lt_or_gt_of_ne hne with h | h
            · have := hap.2 k ek s.val e.val hk' hH h
              omega
            · exact absurd hk' (not_holds_of_none (hgap k h hka))
        · intro k ek hk hka
          rcases (holds_update _ _ _ _ _).mp hk with ⟨hks, -⟩ | ⟨hne, hk'⟩
          · omega
          · exact hafter k ek hk' (by omega)
      · intro p w
        rw [habs]
        exact maps_split A hv hsa hea hfa p w
      · intro k ek hk hka
        rw [habs] at hk
        rcases (holds_update _ _ _ _ _).mp hk with ⟨hk₁, -⟩ | ⟨hne, hk'⟩
        · omega
        · rcases (holds_update _ _ _ _ _).mp hk' with ⟨hks, v', hv'⟩ | ⟨hne', hk''⟩
          · simp at hv'
            omega
          · rcases Nat.lt_or_gt_of_ne hne' with h | h
            · have := hap.2 k ek s.val e.val hk'' hH h
              omega
            · exact absurd hk'' (not_holds_of_none (hgap k h hka))
      · intro k ek hk hka
        rw [habs] at hk
        rcases (holds_update _ _ _ _ _).mp hk with ⟨hk₁, -⟩ | ⟨hne, hk'⟩
        · exact Or.inr hk₁
        · rcases (holds_update _ _ _ _ _).mp hk' with ⟨hks, -⟩ | ⟨_, hk''⟩
          · omega
          · exact Or.inl hk''
      · intro k ek hk hka
        rw [habs] at hk
        rcases (holds_update _ _ _ _ _).mp hk with ⟨hk₁, -⟩ | ⟨hne, hk'⟩
        · omega
        · rcases (holds_update _ _ _ _ _).mp hk' with ⟨hks, v', hv'⟩ | ⟨_, hk''⟩
          · simp at hv'
            subst hks
            exact ⟨e.val, hH, by omega⟩
          · exact ⟨ek, hk'', le_refl _⟩
    · refine ⟨m, by unfold regions.cut; simp [hr, hea], hap, fun p w => Iff.rfl, ?_, ?_, ?_,
        Or.inl rfl⟩
      · intro k ek hk hka
        rcases Nat.lt_trichotomy k s.val with h | h | h
        · have := hap.2 k ek s.val e.val hk hH h
          omega
        · subst h
          have := holds_unique hk hH
          omega
        · exact absurd hk (not_holds_of_none (hgap k h hka))
      · intro k ek hk _
        exact Or.inl hk
      · intro k ek hk _
        exact ⟨ek, hk, le_refl _⟩

/-! ## Removing the mappings that start in a range -/

theorem remove_from_loop_false (m : I) (start «end» : Std.U64) :
    regions.remove_from_loop inst m start «end» false = ok m := by
  unfold regions.remove_from_loop
  simp

/-- The mappings the removal leaves: those that start outside the range. -/
def outside (f : Nat → Option (Nat × V)) (start «end» : Nat) : Nat → Option (Nat × V) :=
  fun k => if start ≤ k ∧ k < «end» then none else f k

theorem remove_from_loop_spec (start «end» : Std.U64) :
    ∀ (n : Nat) (m : I), cnt (L.abs m) start.val «end».val < n →
    ∃ m', regions.remove_from_loop inst m start «end» true = ok m' ∧
      L.abs m' = outside (L.abs m) start.val «end».val := by
  intro n
  induction n with
  | zero => intro m h; exact absurd h (Nat.not_lt_zero _)
  | succ n ih =>
    intro m hn
    have ha := L.findAbove_is m start
    -- Nothing starts in the range: nothing changes.
    have stop : (∀ k, start.val ≤ k → k < «end».val → L.abs m k = none) →
        L.abs m = outside (L.abs m) start.val «end».val := by
      intro hnone
      funext k
      unfold outside
      split
      · rename_i hk
        exact hnone k hk.1 hk.2
      · rfl
    rcases hA : L.findAbove m start with _ | ⟨k, e⟩
    · rw [hA] at ha
      simp only [AboveIs] at ha
      refine ⟨m, ?_, stop (fun j hj _ => ha j hj)⟩
      unfold regions.remove_from_loop
      simp [L.findAbove_eq, hA, remove_from_loop_false]
    · rw [hA] at ha
      simp only [AboveIs] at ha
      obtain ⟨hk₁, hH, hgap⟩ := ha
      by_cases hke : k.val < «end».val
      · have hdel := L.del_abs m k
        obtain ⟨m', heq, habs⟩ := ih (L.del m k) (by
          rw [hdel]
          have := cnt_remove (L.abs m) start.val «end».val k.val (holds_isSome hH) hk₁ hke
          omega)
        refine ⟨m', ?_, ?_⟩
        · rw [← heq]
          conv_lhs => unfold regions.remove_from_loop
          simp [L.findAbove_eq, hA, hke, L.del_eq]
        · rw [habs, hdel]
          funext j
          unfold outside
          by_cases hj : start.val ≤ j ∧ j < «end».val
          · simp [hj]
          · have hjk : j ≠ k.val := by omega
            simp [hj, Function.update_of_ne hjk]
      · refine ⟨m, ?_, stop (fun j hj hje => hgap j hj (by omega))⟩
        unfold regions.remove_from_loop
        simp [L.findAbove_eq, hA, hke, remove_from_loop_false]

/-! ## `clear` -/

/-- What `clear` leaves, as `clear_spec` states it once its case is
known. -/
def Cleared (A : Valued inst L) (f f' : Nat → Option (Nat × V)) (start «end» : Nat) : Prop :=
  Apart f' ∧ (∀ p w, Maps A f' p w ↔ Maps A f p w ∧ ¬ (start ≤ p ∧ p < «end»)) ∧
    (∀ k, start ≤ k → k < «end» → f' k = none) ∧
    (∀ k e, Holds f' k e → k < start → e ≤ start) ∧
    (∀ k e, Holds f' k e → «end» ≤ k → Holds f k e ∨ k = «end»)

/-- `clear` of a range that is not empty unmaps exactly it, keeps the
mappings apart, and leaves nothing starting in it nor reaching into it
from below. -/
theorem clear_spec (A : Valued inst L) (m : I) (start «end» : Std.U64) (hap : Apart (L.abs m))
    (hlt : start.val < «end».val) :
    ∃ m', regions.clear inst m start «end» = ok m' ∧
      Cleared A (L.abs m) (L.abs m') start.val «end».val := by
  have hne : ¬ «end».val ≤ start.val := by omega
  obtain ⟨r, hr, hrs⟩ := below_spec L m «end»
  -- When nothing changes: nothing in the range.
  have same : (∀ k ek, Holds (L.abs m) k ek → k < «end».val → ek ≤ start.val) →
      Cleared A (L.abs m) (L.abs m) start.val «end».val := by
    intro hbel
    refine ⟨hap, ?_, ?_, ?_, fun k e hk _ => Or.inl hk⟩
    · intro p w
      constructor
      · intro hm
        refine ⟨hm, ?_⟩
        rintro ⟨h₁, h₂⟩
        obtain ⟨k, ek, v, hk, hk₁, hk₂, -⟩ := hm
        have := hbel k ek ⟨v, hk⟩ (by omega)
        omega
      · exact fun h => h.1
    · intro k hk₁ hk₂
      by_contra hc
      obtain ⟨⟨ek, v⟩, hv⟩ := Option.ne_none_iff_exists'.mp hc
      have := hbel k ek ⟨v, hv⟩ hk₂
      have := hap.1 k ek ⟨v, hv⟩
      omega
    · intro k ek hk hks
      exact hbel k ek hk (by omega)
  rcases r with _ | ⟨s, e⟩
  · simp only [StrictBelowIs] at hrs
    refine ⟨m, by unfold regions.clear; simp [hne, hr], same ?_⟩
    intro k ek hk hke
    exact absurd hk (not_holds_of_none (hrs k hke))
  · simp only [StrictBelowIs] at hrs
    obtain ⟨hsend, ⟨v, hv⟩, hgap⟩ := hrs
    have hH : Holds (L.abs m) s.val e.val := ⟨v, hv⟩
    have hse := hap.1 _ _ hH
    have hafter : ∀ k ek, Holds (L.abs m) k ek → s.val < k → e.val ≤ k :=
      fun k ek hk hsk => hap.2 s.val e.val k ek hH hk hsk
    have hbelow : ∀ k ek, Holds (L.abs m) k ek → k < s.val → ek ≤ s.val :=
      fun k ek hk hks => hap.2 k ek s.val e.val hk hH hks
    by_cases hes : start.val < e.val
    · by_cases hss : s.val ≤ start.val
      · -- The range starts inside the mapping at `s`: it is cut back to
        -- `[s, start)` (gone if it starts at `start`), its part past the
        -- range kept from `end`.
        have hf0 : ∀ p w, Maps A (Function.update (L.abs m) s.val none) p w →
            ¬ (s.val ≤ p ∧ p < «end».val) := by
          rintro p w ⟨k, ek, v', hk, h₁, h₂, -⟩ ⟨h₃, h₄⟩
          have hks : k ≠ s.val := by
            intro h; subst h; simp at hk
          rw [Function.update_of_ne hks] at hk
          rcases Nat.lt_or_gt_of_ne hks with h | h
          · have := hbelow k ek ⟨v', hk⟩ h
            omega
          · exact absurd hk (by rw [hgap k h (by omega)]; simp)
        -- The mappings below `s`, and none between it and `end`.
        have hbel_new : ∀ (g : Nat → Option (Nat × V)),
            (∀ k, k ≠ s.val → k ≠ «end».val → g k = L.abs m k) →
            (∀ ek, Holds g s.val ek → ek ≤ start.val) →
            ∀ k ek, Holds g k ek → k < start.val → ek ≤ start.val := by
          intro g hg hgs k ek hk hks
          by_cases hk₀ : k = s.val
          · subst hk₀; exact hgs ek hk
          · have hk' : Holds (L.abs m) k ek := by
              obtain ⟨v', hv'⟩ := hk
              exact ⟨v', by rw [← hg k hk₀ (by omega)]; exact hv'⟩
            rcases Nat.lt_or_gt_of_ne hk₀ with h | h
            · have := hbelow k ek hk' h
              omega
            · exact absurd hk' (not_holds_of_none (hgap k h (by omega)))
        by_cases hee : «end».val < e.val
        · have hfend : L.abs m «end».val = none := by
            by_contra hc
            obtain ⟨⟨ek, v'⟩, hv'⟩ := Option.ne_none_iff_exists'.mp hc
            have := hafter «end».val ek ⟨v', hv'⟩ hsend
            omega
          obtain ⟨i, hi, hiv⟩ := sub_ok «end» s (by omega)
          have hX := A.valueAt_is m s i e.val v hv
          rw [hiv] at hX
          set X := A.valueAt m s i with hXdef
          have hput := L.put_abs m «end» e X
          have hne_se : s.val ≠ «end».val := by omega
          have hsput : L.abs (L.put m «end» e X) s.val = some (e.val, v) := by
            rw [hput, Function.update_of_ne hne_se]; exact hv
          have hap₀ : Apart (Function.update (Function.update (L.abs m) s.val none) «end».val
              (some (e.val, X))) := by
            refine apart_put X (apart_sub (sub_update_none _ _) hap) hee ?_ ?_
            · intro k ek hk hke
              have hks : k ≠ s.val := by
                intro h; subst h; exact absurd hk (not_holds_of_none (by simp))
              have hk' := sub_update_none _ _ k ek hk
              rcases Nat.lt_or_gt_of_ne hks with h | h
              · have := hbelow k ek hk' h
                omega
              · exact absurd hk' (not_holds_of_none (hgap k h hke))
            · intro k ek hk hke
              exact hafter k ek (sub_update_none _ _ k ek hk) (by omega)
          have hmaps₀ : ∀ p w, Maps A (Function.update (Function.update (L.abs m) s.val none)
              «end».val (some (e.val, X))) p w ↔
              Maps A (Function.update (L.abs m) s.val none) p w ∨
                («end».val ≤ p ∧ p < e.val ∧ w = A.atV v (p - s.val)) := by
            intro p w
            rw [maps_put_fresh A X (by rw [Function.update_of_ne (Ne.symm hne_se)]; exact hfend) p w,
              hX, A.at_at]
            constructor
            · rintro (h | ⟨h₁, h₂, hw⟩)
              · exact Or.inl h
              · exact Or.inr ⟨h₁, h₂, by rw [hw]; congr 1; omega⟩
            · rintro (h | ⟨h₁, h₂, hw⟩)
              · exact Or.inl h
              · exact Or.inr ⟨h₁, h₂, by rw [hw]; congr 1; omega⟩
          by_cases hst : s.val < start.val
          · -- Cut back to `[s, start)`.
            have habs : L.abs (L.setEnd (L.put m «end» e X) s start) =
                Function.update (Function.update (Function.update (L.abs m) s.val none) «end».val
                  (some (e.val, X))) s.val (some (start.val, v)) := by
              rw [L.setEnd_abs, hsput]
              simp only [Option.map_some]
              rw [hput, Function.update_comm hne_se, Function.update_idem]
            refine ⟨L.setEnd (L.put m «end» e X) s start, ?_, ?_⟩
            · unfold regions.clear
              have h₁ : ¬ s.val > start.val := by omega
              simp [hne, hr, hes, hss, hee, hi, A.valueAt_eq, hv, L.put_eq, hst, L.setEnd_eq, hXdef]
            · rw [habs]
              refine ⟨?_, ?_, ?_, ?_, ?_⟩
              · refine apart_put v hap₀ hst ?_ ?_
                · intro k ek hk hks
                  rcases (holds_update _ _ _ _ _).mp hk with ⟨hk', -⟩ | ⟨hne', hk'⟩
                  · omega
                  · exact hbelow k ek (sub_update_none _ _ k ek hk') hks
                · intro k ek hk hks
                  rcases (holds_update _ _ _ _ _).mp hk with ⟨hk', v', hv'⟩ | ⟨hne', hk'⟩
                  · omega
                  · have hk'' := sub_update_none _ _ k ek hk'
                    rcases Nat.lt_or_ge k «end».val with h | h
                    · exact absurd hk'' (not_holds_of_none (hgap k hks h))
                    · omega
              · intro p w
                rw [maps_put_fresh A v (by rw [Function.update_of_ne hne_se]; simp) p w, hmaps₀ p w,
                  maps_remove A hv p w]
                constructor
                · rintro ((h | ⟨h₁, h₂, hw⟩) | ⟨h₁, h₂, hw⟩)
                  · exact ⟨Or.inl h, fun hp => hf0 p w h ⟨by omega, hp.2⟩⟩
                  · exact ⟨Or.inr ⟨by omega, h₂, hw⟩, by omega⟩
                  · exact ⟨Or.inr ⟨h₁, by omega, hw⟩, by omega⟩
                · rintro ⟨h | ⟨h₁, h₂, hw⟩, hp⟩
                  · exact Or.inl (Or.inl h)
                  · by_cases hps : p < start.val
                    · exact Or.inr ⟨h₁, hps, hw⟩
                    · exact Or.inl (Or.inr ⟨by omega, h₂, hw⟩)
              · intro k hk₁ hk₂
                have hks : k ≠ s.val := by omega
                rw [Function.update_of_ne hks, Function.update_of_ne (by omega),
                  Function.update_of_ne hks]
                exact hgap k (by omega) hk₂
              · apply hbel_new
                · intro k hks hke
                  rw [Function.update_of_ne hks, Function.update_of_ne hke, Function.update_of_ne hks]
                · intro ek hk
                  obtain ⟨v', hv'⟩ := hk
                  simp at hv'
                  omega
              · intro k ek hk hke
                rcases (holds_update _ _ _ _ _).mp hk with ⟨hk', -⟩ | ⟨_, hk'⟩
                · omega
                · rcases (holds_update _ _ _ _ _).mp hk' with ⟨hk'', -⟩ | ⟨_, hk''⟩
                  · exact Or.inr hk''
                  · exact Or.inl (sub_update_none _ _ k ek hk'')
          · -- It started at `start`: gone.
            have hst' : s.val = start.val := by omega
            have habs : L.abs (L.del (L.put m «end» e X) s) =
                Function.update (Function.update (L.abs m) s.val none) «end».val
                  (some (e.val, X)) := by
              rw [L.del_abs, hput, Function.update_comm (Ne.symm hne_se)]
            refine ⟨L.del (L.put m «end» e X) s, ?_, ?_⟩
            · unfold regions.clear
              simp [hne, hr, hes, hss, hee, hi, A.valueAt_eq, hv, L.put_eq, hst, L.del_eq, hXdef]
            · rw [habs]
              refine ⟨hap₀, ?_, ?_, ?_, ?_⟩
              · intro p w
                rw [hmaps₀ p w, maps_remove A hv p w]
                constructor
                · rintro (h | ⟨h₁, h₂, hw⟩)
                  · exact ⟨Or.inl h, fun hp => hf0 p w h ⟨by omega, hp.2⟩⟩
                  · exact ⟨Or.inr ⟨by omega, h₂, hw⟩, by omega⟩
                · rintro ⟨h | ⟨h₁, h₂, hw⟩, hp⟩
                  · exact Or.inl h
                  · exact Or.inr ⟨by omega, h₂, hw⟩
              · intro k hk₁ hk₂
                rw [Function.update_of_ne (by omega)]
                by_cases hks : k = s.val
                · subst hks; simp
                · rw [Function.update_of_ne hks]
                  exact hgap k (by omega) hk₂
              · intro k ek hk hks
                rcases (holds_update _ _ _ _ _).mp hk with ⟨hk', -⟩ | ⟨_, hk'⟩
                · omega
                · have hk'' := sub_update_none _ _ k ek hk'
                  have hne' : k ≠ s.val := by
                    intro h; subst h; exact absurd hk' (not_holds_of_none (by simp))
                  rcases Nat.lt_or_gt_of_ne hne' with h | h
                  · have := hbelow k ek hk'' h
                    omega
                  · omega
              · intro k ek hk hke
                rcases (holds_update _ _ _ _ _).mp hk with ⟨hk', -⟩ | ⟨_, hk'⟩
                · exact Or.inr hk'
                · exact Or.inl (sub_update_none _ _ k ek hk')
        · -- It ends by `end`: nothing kept past the range.
          have hnot : ¬ (e > «end») := by simp; omega
          by_cases hst : s.val < start.val
          · have habs : L.abs (L.setEnd m s start) =
                Function.update (Function.update (L.abs m) s.val none) s.val (some (start.val, v)) := by
              rw [L.setEnd_abs, hv]
              simp only [Option.map_some]
              rw [Function.update_idem]
            refine ⟨L.setEnd m s start, ?_, ?_⟩
            · unfold regions.clear
              simp [hne, hr, hes, hss, hee, hnot, hst, L.setEnd_eq]
            · rw [habs]
              refine ⟨?_, ?_, ?_, ?_, ?_⟩
              · rw [← shrink_eq]
                refine apart_put v hap hst ?_ ?_
                · exact fun k ek hk hks => hbelow k ek hk hks
                · intro k ek hk hks
                  have := hafter k ek hk hks
                  omega
              · intro p w
                rw [maps_put_fresh A v (by simp) p w, maps_remove A hv p w]
                constructor
                · rintro (h | ⟨h₁, h₂, hw⟩)
                  · exact ⟨Or.inl h, fun hp => hf0 p w h ⟨by omega, hp.2⟩⟩
                  · exact ⟨Or.inr ⟨h₁, by omega, hw⟩, by omega⟩
                · rintro ⟨h | ⟨h₁, h₂, hw⟩, hp⟩
                  · exact Or.inl h
                  · exact Or.inr ⟨h₁, by omega, hw⟩
              · intro k hk₁ hk₂
                have hks : k ≠ s.val := by omega
                rw [Function.update_of_ne hks, Function.update_of_ne hks]
                exact hgap k (by omega) hk₂
              · apply hbel_new
                · intro k hks _
                  rw [Function.update_of_ne hks, Function.update_of_ne hks]
                · intro ek hk
                  obtain ⟨v', hv'⟩ := hk
                  simp at hv'
                  omega
              · intro k ek hk hke
                rcases (holds_update _ _ _ _ _).mp hk with ⟨hk', -⟩ | ⟨_, hk'⟩
                · omega
                · exact Or.inl (sub_update_none _ _ k ek hk')
          · have hst' : s.val = start.val := by omega
            refine ⟨L.del m s, ?_, ?_⟩
            · unfold regions.clear
              simp [hne, hr, hes, hss, hee, hnot, hst, L.del_eq]
            · rw [L.del_abs]
              refine ⟨apart_sub (sub_update_none _ _) hap, ?_, ?_, ?_, ?_⟩
              · intro p w
                rw [maps_remove A hv p w]
                constructor
                · intro h
                  exact ⟨Or.inl h, fun hp => hf0 p w h ⟨by omega, hp.2⟩⟩
                · rintro ⟨h | ⟨h₁, h₂, hw⟩, hp⟩
                  · exact h
                  · omega
              · intro k hk₁ hk₂
                by_cases hks : k = s.val
                · subst hks; simp
                · rw [Function.update_of_ne hks]
                  exact hgap k (by omega) hk₂
              · intro k ek hk hks
                have hk' := sub_update_none _ _ k ek hk
                have hne' : k ≠ s.val := by
                  intro h; subst h; exact absurd hk (not_holds_of_none (by simp))
                rcases Nat.lt_or_gt_of_ne hne' with h | h
                · have := hbelow k ek hk' h
                  omega
                · omega
              · intro k ek hk _
                exact Or.inl (sub_update_none _ _ k ek hk)
      · -- The range starts before `s`: cut at both ends, and every
        -- mapping that starts in it removed.
        obtain ⟨m₁, hc₁, hap₁, hmaps₁, hbel₁, habove₁, hshr₁, -⟩ := cut_spec A m start hap
        obtain ⟨m₂, hc₂, hap₂, hmaps₂, hbel₂, habove₂, hshr₂, -⟩ := cut_spec A m₁ «end» hap₁
        obtain ⟨m₃, hrem, habs₃⟩ := remove_from_loop_spec (L := L) start «end»
          (cnt (L.abs m₂) start.val «end».val + 1) m₂ (by omega)
        -- No mapping of the second cut reaches past `start` from below it.
        have hbel₂' : ∀ k ek, Holds (L.abs m₂) k ek → k < start.val → ek ≤ start.val := by
          intro k ek hk hks
          obtain ⟨ek', hk', hle⟩ := hshr₂ k ek hk (by omega)
          have := hbel₁ k ek' hk' hks
          omega
        have hsub₃ : Sub (L.abs m₃) (L.abs m₂) := by
          intro k ek hk
          rw [habs₃] at hk
          obtain ⟨v', hv'⟩ := hk
          unfold outside at hv'
          split at hv'
          · cases hv'
          · exact ⟨v', hv'⟩
        refine ⟨m₃, ?_, ?_⟩
        · unfold regions.clear
          simp [hne, hr, hes, hss, hc₁, hc₂, hrem]
        · refine ⟨apart_sub hsub₃ hap₂, ?_, ?_, ?_, ?_⟩
          · intro p w
            rw [← hmaps₁ p w, ← hmaps₂ p w, habs₃]
            constructor
            · rintro ⟨k, ek, v', hk, h₁, h₂, hw⟩
              unfold outside at hk
              split at hk
              · cases hk
              · rename_i hkr
                refine ⟨⟨k, ek, v', hk, h₁, h₂, hw⟩, ?_⟩
                rintro ⟨hp₁, hp₂⟩
                by_cases hks : k < start.val
                · have := hbel₂' k ek ⟨v', hk⟩ hks
                  omega
                · omega
            · rintro ⟨⟨k, ek, v', hk, h₁, h₂, hw⟩, hp⟩
              refine ⟨k, ek, v', ?_, h₁, h₂, hw⟩
              unfold outside
              split
              · rename_i hkr
                have := hbel₂ k ek ⟨v', hk⟩ hkr.2
                omega
              · exact hk
          · intro k hk₁ hk₂
            rw [habs₃]
            unfold outside
            simp [hk₁, hk₂]
          · intro k ek hk hks
            exact hbel₂' k ek (hsub₃ k ek hk) hks
          · intro k ek hk hke
            rcases habove₂ k ek (hsub₃ k ek hk) hke with h | h
            · rcases habove₁ k ek h (by omega) with h' | h'
              · exact Or.inl h'
              · omega
            · exact Or.inr h
    · refine ⟨m, by unfold regions.clear; simp [hne, hr, hes], same ?_⟩
      intro k ek hk hke
      rcases Nat.lt_trichotomy k s.val with h | h | h
      · have := hbelow k ek hk h
        omega
      · subst h
        have := holds_unique hk hH
        omega
      · exact absurd hk (not_holds_of_none (hgap k h hke))

/-! ## `insert` -/

/-- `joined_before`'s start, if any, is of a mapping that ends at `start`
and that `value` continues. -/
theorem joined_before_spec (A : Valued inst L) (m : I) (start : Std.U64) (value : V) :
    ∃ r, regions.joined_before inst m start value = ok r ∧
      ∀ ps, r = some ps → ps.val < start.val ∧
        ∃ vps, L.abs m ps.val = some (start.val, vps) ∧ value = A.atV vps (start.val - ps.val) := by
  obtain ⟨r, hr, hrs⟩ := below_spec L m start
  rcases r with _ | ⟨ps, pe⟩
  · exact ⟨none, by unfold regions.joined_before; simp [hr], by simp⟩
  · simp only [StrictBelowIs] at hrs
    obtain ⟨hps, ⟨v, hv⟩, -⟩ := hrs
    by_cases hpe : pe = start
    · subst hpe
      obtain ⟨i, hi, hiv⟩ := sub_ok pe ps (by omega)
      have hc := A.cont_iff m ps i value pe.val v hv
      cases hb : A.cont m ps i value
      · exact ⟨none, by unfold regions.joined_before; simp [hr, hi, A.cont_eq, hv, hb], by simp⟩
      · refine ⟨some ps, by unfold regions.joined_before; simp [hr, hi, A.cont_eq, hv, hb], ?_⟩
        intro ps' h
        simp at h
        subst h
        rw [hiv] at hc
        exact ⟨hps, v, hv, hc.mp hb⟩
    · exact ⟨none, by unfold regions.joined_before; simp [hr, hpe], by simp⟩

/-- `joined_after`'s end, if any, is of a mapping that starts at `end` and
continues `value` (mapped from `start`). -/
theorem joined_after_spec (A : Valued inst L) (m : I) (start «end» : Std.U64) (value : V)
    (hle : start.val ≤ «end».val) :
    ∃ r, regions.joined_after inst m start «end» value = ok r ∧
      ∀ ne, r = some ne → ∃ vn, L.abs m «end».val = some (ne.val, vn) ∧
        vn = A.atV value («end».val - start.val) := by
  have ha := L.findAbove_is m «end»
  rcases hA : L.findAbove m «end» with _ | ⟨ns, ne⟩
  · exact ⟨none, by unfold regions.joined_after; simp [L.findAbove_eq, hA], by simp⟩
  · rw [hA] at ha
    simp only [AboveIs] at ha
    obtain ⟨-, ⟨v, hv⟩, -⟩ := ha
    by_cases hns : ns = «end»
    · subst hns
      obtain ⟨i, hi, hiv⟩ := sub_ok ns start hle
      have hc := A.contFrom_iff m value i ns ne.val v hv
      cases hb : A.contFrom m value i ns
      · exact ⟨none, by unfold regions.joined_after; simp [L.findAbove_eq, hA, hi, A.contFrom_eq, hv, hb],
          by simp⟩
      · refine ⟨some ne, by unfold regions.joined_after; simp [L.findAbove_eq, hA, hi, A.contFrom_eq, hv, hb],
          ?_⟩
        intro ne' h
        simp at h
        subst h
        rw [hiv] at hc
        exact ⟨v, hv, hc.mp hb⟩
    · exact ⟨none, by unfold regions.joined_after; simp [L.findAbove_eq, hA, hns], by simp⟩

/-- `insert` of a range that is not empty maps exactly it, each page with
`value` seen from it, leaves every other page as it was, and keeps the
mappings apart. -/
theorem insert_spec (A : Valued inst L) (m : I) (start «end» : Std.U64) (value : V)
    (hap : Apart (L.abs m)) (hlt : start.val < «end».val) :
    ∃ m', regions.insert inst m start «end» value = ok m' ∧ Apart (L.abs m') ∧
      ∀ p w, Maps A (L.abs m') p w ↔
        (start.val ≤ p ∧ p < «end».val ∧ w = A.atV value (p - start.val)) ∨
          (¬ (start.val ≤ p ∧ p < «end».val) ∧ Maps A (L.abs m) p w) := by
  have hne : ¬ «end».val ≤ start.val := by omega
  obtain ⟨m₁, hc, hap₁, hmaps₁, hnone₁, hbel₁, -⟩ := clear_spec A m start «end» hap hlt
  -- What the stages after `clear` keep, for the entries `g` they leave
  -- before the last edit, ending the new mapping at `last`.
  have stage : ∀ (g : Nat → Option (Nat × V)) (last : Nat),
      «end».val ≤ last → Apart g →
      (∀ k, start.val ≤ k → k < last → g k = none) →
      (∀ k e, Holds g k e → k < start.val → e ≤ start.val) →
      (∀ k e, Holds g k e → start.val < k → last ≤ k) →
      (∀ p w, (Maps A g p w ∨ (start.val ≤ p ∧ p < last ∧ w = A.atV value (p - start.val))) ↔
        (Maps A (L.abs m₁) p w ∨
          (start.val ≤ p ∧ p < «end».val ∧ w = A.atV value (p - start.val)))) →
      ∀ f', ((f' = Function.update g start.val (some (last, value))) ∨
        (∃ ps vps, ps < start.val ∧ g ps = some (start.val, vps) ∧
          value = A.atV vps (start.val - ps) ∧ f' = Function.update g ps (some (last, vps)))) →
      Apart f' ∧ ∀ p w, Maps A f' p w ↔
        (start.val ≤ p ∧ p < «end».val ∧ w = A.atV value (p - start.val)) ∨
          (¬ (start.val ≤ p ∧ p < «end».val) ∧ Maps A (L.abs m) p w) := by
    intro g last hlast hapg hnoneg hbelg habovg hmapsg f' hf'
    -- First: what `f'` maps, as `g` and the new mapping.
    have hfirst : Apart f' ∧ ∀ p w, Maps A f' p w ↔
        Maps A g p w ∨ (start.val ≤ p ∧ p < last ∧ w = A.atV value (p - start.val)) := by
      rcases hf' with rfl | ⟨ps, vps, hps, hg, hval, rfl⟩
      · refine ⟨apart_put value hapg (by omega) hbelg habovg, ?_⟩
        intro p w
        exact maps_put_fresh A value (hnoneg _ (le_refl _) (by omega)) p w
      · have hH : Holds g ps start.val := ⟨vps, hg⟩
        refine ⟨?_, ?_⟩
        · rw [show Function.update g ps (some (last, vps)) =
              Function.update (Function.update g ps none) ps (some (last, vps)) from shrink_eq]
          refine apart_put vps (apart_sub (sub_update_none _ _) hapg) (by omega) ?_ ?_
          · intro k ek hk hks
            exact hapg.2 k ek ps start.val (sub_update_none _ _ k ek hk) hH hks
          · intro k ek hk hks
            have hk' := sub_update_none _ _ k ek hk
            have hstart := hapg.2 ps start.val k ek hH hk' hks
            rcases Nat.lt_or_ge start.val k with h | h
            · exact habovg k ek hk' h
            · have : k = start.val := by omega
              subst this
              exact absurd hk' (not_holds_of_none (hnoneg _ (le_refl _) (by omega)))
        · intro p w
          rw [shrink_eq, maps_put_fresh A vps (by simp) p w, maps_remove A hg p w]
          constructor
          · rintro (h | ⟨h₁, h₂, hw⟩)
            · exact Or.inl (Or.inl h)
            · by_cases hp : p < start.val
              · exact Or.inl (Or.inr ⟨h₁, hp, hw⟩)
              · refine Or.inr ⟨by omega, h₂, ?_⟩
                rw [hw, hval, A.at_at]
                congr 1
                omega
          · rintro ((h | ⟨h₁, h₂, hw⟩) | ⟨h₁, h₂, hw⟩)
            · exact Or.inl h
            · exact Or.inr ⟨h₁, by omega, hw⟩
            · refine Or.inr ⟨by omega, h₂, ?_⟩
              rw [hw, hval, A.at_at]
              congr 1
              omega
    refine ⟨hfirst.1, ?_⟩
    intro p w
    rw [hfirst.2 p w, hmapsg p w, hmaps₁ p w]
    constructor
    · rintro (⟨h, hp⟩ | h)
      · exact Or.inr ⟨hp, h⟩
      · exact Or.inl h
    · rintro (h | ⟨hp, h⟩)
      · exact Or.inr h
      · exact Or.inl ⟨h, hp⟩
  -- The entries `clear` left: none from `start` to `end`.
  have habove₁ : ∀ k e, Holds (L.abs m₁) k e → start.val < k → «end».val ≤ k := by
    intro k e hk hks
    by_contra h
    exact not_holds_of_none (hnone₁ k (by omega) (by omega)) hk
  obtain ⟨rb, hrb, hrbp⟩ := joined_before_spec A m₁ start value
  obtain ⟨ra, hra, hrap⟩ := joined_after_spec A m₁ start «end» value (by omega)
  -- The last edit, given what the stages before leave (`m₂`, `g`, the
  -- new mapping's end `last'`).
  have finish : ∀ (m₂ : I) (last' : Std.U64) (g : Nat → Option (Nat × V)),
      L.abs m₂ = g → «end».val ≤ last'.val → Apart g →
      (∀ k, start.val ≤ k → k < last'.val → g k = none) →
      (∀ k e, Holds g k e → k < start.val → e ≤ start.val) →
      (∀ k e, Holds g k e → start.val < k → last'.val ≤ k) →
      (∀ p w, (Maps A g p w ∨ (start.val ≤ p ∧ p < last'.val ∧ w = A.atV value (p - start.val))) ↔
        (Maps A (L.abs m₁) p w ∨
          (start.val ≤ p ∧ p < «end».val ∧ w = A.atV value (p - start.val)))) →
      (∀ k, k < start.val → g k = L.abs m₁ k) →
      (∀ m', (rb = none ∧ m' = L.put m₂ start last' value) ∨
          (∃ ps, rb = some ps ∧ m' = L.setEnd m₂ ps last') →
        Apart (L.abs m') ∧ ∀ p w, Maps A (L.abs m') p w ↔
          (start.val ≤ p ∧ p < «end».val ∧ w = A.atV value (p - start.val)) ∨
            (¬ (start.val ≤ p ∧ p < «end».val) ∧ Maps A (L.abs m) p w)) := by
    intro m₂ last' g habs₂ hle hapg hnoneg hbelg habovg hmapsg hlow m' hm'
    rcases hm' with ⟨-, rfl⟩ | ⟨ps, hps, rfl⟩
    · exact stage g last'.val hle hapg hnoneg hbelg habovg hmapsg _
        (Or.inl (by rw [L.put_abs, habs₂]))
    · obtain ⟨hps', vps, hvps, hval⟩ := hrbp ps hps
      have hg : g ps.val = some (start.val, vps) := by rw [hlow _ hps']; exact hvps
      exact stage g last'.val hle hapg hnoneg hbelg habovg hmapsg _
        (Or.inr ⟨ps.val, vps, hps', hg, hval, by
          rw [L.setEnd_abs, habs₂, hg]
          simp⟩)
  rcases ra with _ | ne
  · -- Nothing after to merge with: the new mapping ends at `end`.
    have facts := finish m₁ «end» (L.abs m₁) rfl (le_refl _) hap₁ hnone₁ hbel₁ habove₁
      (fun p w => Iff.rfl) (fun k _ => rfl)
    rcases rb with _ | ps
    · exact ⟨L.put m₁ start «end» value,
        by unfold regions.insert; simp [hne, hc, hrb, hra, L.put_eq],
        facts _ (Or.inl ⟨rfl, rfl⟩)⟩
    · exact ⟨L.setEnd m₁ ps «end»,
        by unfold regions.insert; simp [hne, hc, hrb, hra, L.setEnd_eq],
        facts _ (Or.inr ⟨ps, rfl, rfl⟩)⟩
  · -- The mapping at `end` continues it: merged, the new one ends at
    -- its end.
    obtain ⟨vn, hvn, hval⟩ := hrap ne rfl
    have hH : Holds (L.abs m₁) «end».val ne.val := ⟨vn, hvn⟩
    have hen := hap₁.1 _ _ hH
    have hdel := L.del_abs m₁ «end»
    have facts := finish (L.del m₁ «end») ne (Function.update (L.abs m₁) «end».val none) hdel
      (by omega) (apart_sub (sub_update_none _ _) hap₁)
      (by
        intro k hk₁ hk₂
        by_cases hke : k = «end».val
        · subst hke; simp
        · rw [Function.update_of_ne hke]
          by_cases hk : k < «end».val
          · exact hnone₁ k hk₁ hk
          · by_contra hc'
            obtain ⟨⟨ek, v'⟩, hv'⟩ := Option.ne_none_iff_exists'.mp hc'
            have := hap₁.2 «end».val ne.val k ek hH ⟨v', hv'⟩ (by omega)
            omega)
      (fun k e hk hks => hbel₁ k e (sub_update_none _ _ k e hk) hks)
      (by
        intro k ek hk hks
        have hk' := sub_update_none _ _ k ek hk
        have hke : k ≠ «end».val := by
          intro h; subst h; exact absurd hk (not_holds_of_none (by simp))
        have := habove₁ k ek hk' hks
        exact hap₁.2 «end».val ne.val k ek hH hk' (by omega))
      (by
        intro p w
        rw [maps_remove A hvn p w]
        constructor
        · rintro (h | ⟨h₁, h₂, hw⟩)
          · exact Or.inl (Or.inl h)
          · by_cases hp : p < «end».val
            · exact Or.inr ⟨h₁, hp, hw⟩
            · refine Or.inl (Or.inr ⟨by omega, h₂, ?_⟩)
              rw [hw, hval, A.at_at]
              congr 1
              omega
        · rintro ((h | ⟨h₁, h₂, hw⟩) | ⟨h₁, h₂, hw⟩)
          · exact Or.inl h
          · refine Or.inr ⟨by omega, h₂, ?_⟩
            rw [hw, hval, A.at_at]
            congr 1
            omega
          · exact Or.inr ⟨h₁, by omega, hw⟩)
      (fun k hk => by rw [Function.update_of_ne (by omega)])
    rcases rb with _ | ps
    · exact ⟨L.put (L.del m₁ «end») start ne value,
        by unfold regions.insert; simp [hne, hc, hrb, hra, L.del_eq, L.put_eq],
        facts _ (Or.inl ⟨rfl, rfl⟩)⟩
    · exact ⟨L.setEnd (L.del m₁ «end») ps ne,
        by unfold regions.insert; simp [hne, hc, hrb, hra, L.del_eq, L.setEnd_eq],
        facts _ (Or.inr ⟨ps, rfl, rfl⟩)⟩

/-! ## `update` -/

/-- Where a page's mapping is after a cut at `addr`: from `addr` if it
held the page across `addr`, else from where it was, with its value seen
from its new start. -/
theorem cut_entry (A : Valued inst L) {f f' : Nat → Option (Nat × V)} {addr : Nat}
    (hap : Apart f) (hnc : ∀ s e, Holds f' s e → s < addr → e ≤ addr)
    (hf' : f' = f ∨ ∃ s e v, f s = some (e, v) ∧ s < addr ∧ addr < e ∧
      f' = Function.update (Function.update f s (some (addr, v))) addr
        (some (e, A.atV v (addr - s))))
    {p k e : Nat} {v : V} (hk : f k = some (e, v)) (hp : k ≤ p ∧ p < e) :
    ∃ e', f' (if k < addr ∧ addr ≤ p then addr else k) =
        some (e', A.atV v ((if k < addr ∧ addr ≤ p then addr else k) - k)) ∧
      (if k < addr ∧ addr ≤ p then addr else k) ≤ p ∧ p < e' := by
  rcases hf' with rfl | ⟨s, es, vs, hs, hsa, hae, rfl⟩
  · by_cases hc : k < addr ∧ addr ≤ p
    · have := hnc k e ⟨v, hk⟩ hc.1
      omega
    · simp only [hc, if_false, Nat.sub_self, A.at_zero]
      exact ⟨e, hk, hp.1, hp.2⟩
  · have hfa : f addr = none := by
      by_contra hc
      obtain ⟨⟨ea, va⟩, hva⟩ := Option.ne_none_iff_exists'.mp hc
      have := hap.2 s es addr ea ⟨vs, hs⟩ ⟨va, hva⟩ hsa
      omega
    have hka : k ≠ addr := by
      intro h; subst h; rw [hfa] at hk; cases hk
    by_cases hks : k = s
    · subst hks
      rw [hs] at hk
      simp at hk
      obtain ⟨he, hv⟩ := hk
      subst he
      subst hv
      by_cases hc : k < addr ∧ addr ≤ p
      · simp only [hc, and_self, if_true]
        exact ⟨es, by simp, by simp [hc.2], hp.2⟩
      · have hpa : p < addr := by omega
        simp only [hc, if_false, Nat.sub_self, A.at_zero]
        refine ⟨addr, ?_, hp.1, hpa⟩
        rw [Function.update_of_ne hka]
        simp
    · have hc : ¬ (k < addr ∧ addr ≤ p) := by
        rintro ⟨h₁, h₂⟩
        have := entry_unique (p := addr) hap ⟨v, hk⟩ ⟨vs, hs⟩ ⟨by omega, by omega⟩ ⟨by omega, hae⟩
        exact hks this
      simp only [hc, if_false, Nat.sub_self, A.at_zero]
      refine ⟨e, ?_, hp.1, hp.2⟩
      rw [Function.update_of_ne hka, Function.update_of_ne hks]
      exact hk

/-- What `update` makes of a mapping, at the index's laws. -/
structure EditLaw {F : Type} (EditInst : Edit F V) (fe : F) where
  editF : V → V
  edit_eq : ∀ v, EditInst.edit fe v = ok (editF v)

/-- The mappings with the ones that start in `[a, b)` edited. -/
def edited (g : V → V) (f : Nat → Option (Nat × V)) (a b : Nat) : Nat → Option (Nat × V) :=
  fun k => if a ≤ k ∧ k < b then (f k).map (fun x => (x.1, g x.2)) else f k

theorem update_loop_false {F : Type} (EditInst : Edit F V) (m : I) («end» : Std.U64) (fe : F)
    (a : Std.U64) : regions.update_loop inst EditInst m «end» fe a false = ok m := by
  unfold regions.update_loop
  simp

theorem update_loop_spec (A : Valued inst L) {F : Type} (EditInst : Edit F V) (fe : F)
    (E : EditLaw EditInst fe) («end» : Std.U64) :
    ∀ (n : Nat) (m : I) (a : Std.U64), 2 ^ 64 - a.val < n → Apart (L.abs m) →
    ∃ m', regions.update_loop inst EditInst m «end» fe a true = ok m' ∧
      L.abs m' = edited E.editF (L.abs m) a.val «end».val := by
  intro n
  induction n with
  | zero => intro m a h; exact absurd h (Nat.not_lt_zero _)
  | succ n ih =>
    intro m a hn hap
    have ha := L.findAbove_is m a
    have stop : (∀ k, a.val ≤ k → k < «end».val → L.abs m k = none) →
        L.abs m = edited E.editF (L.abs m) a.val «end».val := by
      intro hnone
      funext k
      unfold edited
      split
      · rename_i hk
        rw [hnone k hk.1 hk.2]
        rfl
      · rfl
    rcases hA : L.findAbove m a with _ | ⟨k, e⟩
    · rw [hA] at ha
      simp only [AboveIs] at ha
      refine ⟨m, ?_, stop (fun j hj _ => ha j hj)⟩
      unfold regions.update_loop
      simp [L.findAbove_eq, hA, update_loop_false]
    · rw [hA] at ha
      simp only [AboveIs] at ha
      obtain ⟨hak, ⟨v, hv⟩, hgap⟩ := ha
      have hH : Holds (L.abs m) k.val e.val := ⟨v, hv⟩
      have hke := hap.1 _ _ hH
      by_cases hkend : k.val < «end».val
      · have hval : A.valueAt m k 0#u64 = v := by
          rw [A.valueAt_is m k 0#u64 e.val v hv]
          simp [A.at_zero]
        have hput := L.put_abs m k e (E.editF v)
        have hap₁ : Apart (L.abs (L.put m k e (E.editF v))) := by
          rw [hput, shrink_eq]
          refine apart_put _ (apart_sub (sub_update_none _ _) hap) hke ?_ ?_
          · intro j ej hj hjk
            exact hap.2 j ej k.val e.val (sub_update_none _ _ j ej hj) hH hjk
          · intro j ej hj hjk
            exact hap.2 k.val e.val j ej hH (sub_update_none _ _ j ej hj) hjk
        obtain ⟨m', heq, habs⟩ := ih (L.put m k e (E.editF v)) e
          (by have := u64_lt e; omega) hap₁
        refine ⟨m', ?_, ?_⟩
        · rw [← heq]
          conv_lhs => unfold regions.update_loop
          simp [L.findAbove_eq, hA, hkend, A.valueAt_eq, hv, hval, E.edit_eq, L.put_eq]
        · rw [habs, hput]
          funext j
          unfold edited
          by_cases hjk : j = k.val
          · subst hjk
            simp [hak, hkend, hv, show ¬ (e.val ≤ k.val) by omega]
          · rw [Function.update_of_ne hjk]
            by_cases hj₁ : a.val ≤ j ∧ j < «end».val
            · by_cases hj₂ : e.val ≤ j ∧ j < «end».val
              · simp [hj₁, hj₂]
              · -- Between `a` and `e`, but not `k`: no mapping starts there.
                have hnone : L.abs m j = none := by
                  rcases Nat.lt_or_gt_of_ne hjk with h | h
                  · exact hgap j hj₁.1 h
                  · by_contra hc
                    obtain ⟨⟨ej, vj⟩, hvj⟩ := Option.ne_none_iff_exists'.mp hc
                    have := hap.2 k.val e.val j ej hH ⟨vj, hvj⟩ h
                    omega
                simp [hj₁, hj₂, hnone]
            · have hj₂ : ¬ (e.val ≤ j ∧ j < «end».val) := by omega
              simp [hj₁, hj₂]
      · refine ⟨m, ?_, stop (fun j hj hje => hgap j hj (by omega))⟩
        unfold regions.update_loop
        simp [L.findAbove_eq, hA, hkend, update_loop_false]

/-- An edited entry holds what it held. -/
theorem holds_edited {g : V → V} {f : Nat → Option (Nat × V)} {a b k e : Nat}
    (h : Holds (edited g f a b) k e) : Holds f k e := by
  obtain ⟨v, hv⟩ := h
  unfold edited at hv
  split at hv
  · obtain ⟨⟨e', v'⟩, h', hx⟩ := Option.map_eq_some_iff.mp hv
    simp at hx
    exact ⟨v', by rw [h', hx.1]⟩
  · exact ⟨v, hv⟩

/-- The step `merge_around` takes at the mapping at `cur`. -/
theorem step_at_spec (A : Valued inst L) (m : I) (cur «end» : Std.U64) (hap : Apart (L.abs m))
    {ec : Nat} {vc : V} (hcur : L.abs m cur.val = some (ec, vc)) :
    ∃ st, regions.step_at inst m cur «end» = ok st ∧
      match st with
      | regions.Step.Stop => True
      | regions.Step.Next ns => cur.val < ns.val ∧ (L.abs m ns.val).isSome = true
      | regions.Step.Merge ns ne => ns.val = ec ∧
          ∃ vn, L.abs m ns.val = some (ne.val, vn) ∧ vn = A.atV vc (ns.val - cur.val) := by
  have hb := L.findBelow_is m cur
  have hcH : Holds (L.abs m) cur.val ec := ⟨vc, hcur⟩
  have hcec := hap.1 _ _ hcH
  rcases hB : L.findBelow m cur with _ | ⟨s, ce⟩
  · rw [hB] at hb
    simp only [BelowIs] at hb
    rw [hb cur.val (le_refl _)] at hcur
    cases hcur
  · rw [hB] at hb
    simp only [BelowIs] at hb
    obtain ⟨hs, hsH, hgap⟩ := hb
    -- The entry found is the one at `cur`.
    have hsc : s.val = cur.val := by
      by_contra h
      have := hgap cur.val (by omega) (le_refl _)
      rw [this] at hcur
      cases hcur
    have hce : ce.val = ec := by
      rw [hsc] at hsH
      exact holds_unique hsH hcH
    have ha := L.findAbove_is m ce
    rcases hA : L.findAbove m ce with _ | ⟨ns, ne⟩
    · exact ⟨regions.Step.Stop, by unfold regions.step_at; simp [L.findBelow_eq, hB, L.findAbove_eq, hA],
        trivial⟩
    · rw [hA] at ha
      simp only [AboveIs] at ha
      obtain ⟨hcn, ⟨vn, hvn⟩, -⟩ := ha
      by_cases hne : «end».val < ns.val
      · exact ⟨regions.Step.Stop,
          by unfold regions.step_at; simp [L.findBelow_eq, hB, L.findAbove_eq, hA, hne], trivial⟩
      · have hnext : cur.val < ns.val ∧ (L.abs m ns.val).isSome = true :=
          ⟨by omega, by simp [hvn]⟩
        by_cases heq : ns = ce
        · subst heq
          obtain ⟨i, hi, hiv⟩ := sub_ok ns cur (by omega)
          have hj := A.joins_iff m cur i ns ec vc ne.val vn hcur hvn
          cases hjb : A.joinsF m cur i ns
          · exact ⟨regions.Step.Next ns,
              by unfold regions.step_at; simp [L.findBelow_eq, hB, L.findAbove_eq, hA, hne, hi,
                A.joins_eq, hcur, hvn, hjb], hnext⟩
          · refine ⟨regions.Step.Merge ns ne,
              by unfold regions.step_at; simp [L.findBelow_eq, hB, L.findAbove_eq, hA, hne, hi,
                A.joins_eq, hcur, hvn, hjb], ?_⟩
            rw [hiv] at hj
            exact ⟨hce, vn, hvn, hj.mp hjb⟩
        · exact ⟨regions.Step.Next ns,
            by unfold regions.step_at; simp [L.findBelow_eq, hB, L.findAbove_eq, hA, hne, heq],
            hnext⟩

/-- How many entries start past `k` is fewer for a later `k` that is an
entry's start. -/
theorem cnt_lt_of_key {f : Nat → Option (Nat × V)} {lo lo' hi k : Nat}
    (hk : (f k).isSome = true) (h₁ : lo ≤ k) (h₂ : k < lo') (h₃ : k < hi) :
    cnt f lo' hi < cnt f lo hi := by
  unfold cnt
  apply Finset.card_lt_card
  refine (Finset.ssubset_iff_of_subset ?_).mpr ⟨k, ?_, ?_⟩
  · intro j hj
    simp only [Finset.mem_filter, Finset.mem_range] at hj ⊢
    exact ⟨hj.1, by omega, hj.2.2⟩
  · simp only [Finset.mem_filter, Finset.mem_range]
    exact ⟨h₃, h₁, hk⟩
  · simp only [Finset.mem_filter, Finset.mem_range]
    omega

theorem merge_around_loop_false (m : I) («end» cur : Std.U64) :
    regions.merge_around_loop inst m «end» cur false = ok m := by
  unfold regions.merge_around_loop
  simp

theorem merge_around_loop_spec (A : Valued inst L) («end» : Std.U64) :
    ∀ (n : Nat) (m : I) (cur : Std.U64), cnt (L.abs m) (cur.val + 1) (2 ^ 64) < n →
    Apart (L.abs m) → (L.abs m cur.val).isSome = true →
    ∃ m', regions.merge_around_loop inst m «end» cur true = ok m' ∧ Apart (L.abs m') ∧
      ∀ p w, Maps A (L.abs m') p w ↔ Maps A (L.abs m) p w := by
  intro n
  induction n with
  | zero => intro m cur h; exact absurd h (Nat.not_lt_zero _)
  | succ n ih =>
    intro m cur hn hap hcur
    obtain ⟨⟨ec, vc⟩, hc⟩ := Option.isSome_iff_exists.mp hcur
    obtain ⟨st, hst, hstp⟩ := step_at_spec A m cur «end» hap hc
    rcases st with ⟨ns, ne⟩ | ns | _
    · -- Merge: the mapping at `ns` joins the one at `cur`.
      obtain ⟨hns, vn, hvn, hval⟩ := hstp
      have hcH : Holds (L.abs m) cur.val ec := ⟨vc, hc⟩
      have hnH : Holds (L.abs m) ns.val ne.val := ⟨vn, hvn⟩
      have hcn := hap.1 _ _ hcH
      have hnn := hap.1 _ _ hnH
      have hne_cn : cur.val ≠ ns.val := by omega
      have hdel := L.del_abs m ns
      have hset := L.setEnd_abs (L.del m ns) cur ne
      rw [hdel, Function.update_of_ne hne_cn, hc] at hset
      simp only [Option.map_some] at hset
      -- After the merge: `[cur, ne)` with `vc`, the two gone.
      have habs : L.abs (L.setEnd (L.del m ns) cur ne) =
          Function.update (Function.update (Function.update (L.abs m) cur.val none) ns.val none)
            cur.val (some (ne.val, vc)) := by
        rw [hset, Function.update_comm hne_cn, Function.update_idem]
      have hap₁ : Apart (L.abs (L.setEnd (L.del m ns) cur ne)) := by
        rw [habs]
        have hsub : Sub (Function.update (Function.update (L.abs m) cur.val none) ns.val none)
            (L.abs m) := fun k e hk =>
          sub_update_none _ _ k e (sub_update_none _ _ k e hk)
        refine apart_put vc (apart_sub hsub hap) (by omega) ?_ ?_
        · intro k ek hk hkc
          exact hap.2 k ek cur.val ec (hsub k ek hk) hcH hkc
        · intro k ek hk hkc
          have hk' := hsub k ek hk
          have hkn : k ≠ ns.val := by
            intro h; subst h; exact absurd hk (not_holds_of_none (by simp))
          rcases Nat.lt_or_gt_of_ne hkn with h | h
          · have := hap.2 cur.val ec k ek hcH hk' hkc
            omega
          · exact hap.2 ns.val ne.val k ek hnH hk' h
      have hcnt : cnt (L.abs (L.setEnd (L.del m ns) cur ne)) (cur.val + 1) (2 ^ 64) < n := by
        rw [habs, cnt_update_out _ _ _ _ _ (by omega)]
        have h₁ := cnt_remove (Function.update (L.abs m) cur.val none) (cur.val + 1) (2 ^ 64) ns.val
          (by rw [Function.update_of_ne hne_cn.symm, hvn]; rfl) (by omega) (u64_lt ns)
        have h₂ := cnt_update_out (L.abs m) (cur.val + 1) (2 ^ 64) cur.val none (by omega)
        omega
      obtain ⟨m', heq, hap', hmaps'⟩ := ih (L.setEnd (L.del m ns) cur ne) cur hcnt hap₁
        (by rw [habs]; simp)
      refine ⟨m', ?_, hap', ?_⟩
      · rw [← heq]
        conv_lhs => unfold regions.merge_around_loop
        simp [hst, L.del_eq, L.setEnd_eq]
      · intro p w
        have hvn' : Function.update (L.abs m) cur.val none ns.val = some (ne.val, vn) := by
          rw [Function.update_of_ne hne_cn.symm]; exact hvn
        rw [hmaps' p w, habs, maps_put_fresh A vc (by simp [Function.update_of_ne hne_cn]) p w,
          maps_remove A hc p w, maps_remove A hvn' p w]
        rw [hval, A.at_at]
        constructor
        · rintro (h | ⟨h₁, h₂, hw⟩)
          · exact Or.inl (Or.inl h)
          · by_cases hp : p < ns.val
            · exact Or.inr ⟨h₁, by omega, hw⟩
            · exact Or.inl (Or.inr ⟨by omega, h₂, by rw [hw]; congr 1; omega⟩)
        · rintro ((h | ⟨h₁, h₂, hw⟩) | ⟨h₁, h₂, hw⟩)
          · exact Or.inl h
          · exact Or.inr ⟨by omega, h₂, by rw [hw]; congr 1; omega⟩
          · exact Or.inr ⟨h₁, by omega, hw⟩
    · -- Next: on to the mapping at `ns`.
      obtain ⟨hcn, hns⟩ := hstp
      obtain ⟨m', heq, hap', hmaps'⟩ := ih m ns (by
        have := cnt_lt_of_key hns (lo := cur.val + 1) (lo' := ns.val + 1) (hi := 2 ^ 64)
          (by omega) (by omega) (u64_lt ns)
        omega) hap hns
      refine ⟨m', ?_, hap', hmaps'⟩
      rw [← heq]
      conv_lhs => unfold regions.merge_around_loop
      simp [hst]
    · refine ⟨m, ?_, hap, fun p w => Iff.rfl⟩
      unfold regions.merge_around_loop
      simp [hst, merge_around_loop_false]

/-- `merge_around` keeps every page mapped as it was, and the mappings
apart. -/
theorem merge_around_spec (A : Valued inst L) (m : I) (start «end» : Std.U64)
    (hap : Apart (L.abs m)) :
    ∃ m', regions.merge_around inst m start «end» = ok m' ∧ Apart (L.abs m') ∧
      ∀ p w, Maps A (L.abs m') p w ↔ Maps A (L.abs m) p w := by
  obtain ⟨r, hr, hrs⟩ := below_spec L m start
  have from_entry : ∀ s : Std.U64, (L.abs m s.val).isSome = true →
      ∃ m', regions.merge_around_loop inst m «end» s true = ok m' ∧ Apart (L.abs m') ∧
        ∀ p w, Maps A (L.abs m') p w ↔ Maps A (L.abs m) p w := fun s hs =>
    merge_around_loop_spec A «end» (cnt (L.abs m) (s.val + 1) (2 ^ 64) + 1) m s (by omega) hap hs
  rcases r with _ | ⟨s, e⟩
  · have ha := L.findAbove_is m start
    rcases hA : L.findAbove m start with _ | ⟨s, e⟩
    · exact ⟨m, by unfold regions.merge_around; simp [hr, L.findAbove_eq, hA], hap,
        fun p w => Iff.rfl⟩
    · rw [hA] at ha
      simp only [AboveIs] at ha
      obtain ⟨-, ⟨v, hv⟩, -⟩ := ha
      obtain ⟨m', heq, h⟩ := from_entry s (by simp [hv])
      exact ⟨m', by unfold regions.merge_around; simp [hr, L.findAbove_eq, hA, heq], h⟩
  · simp only [StrictBelowIs] at hrs
    obtain ⟨-, ⟨v, hv⟩, -⟩ := hrs
    obtain ⟨m', heq, h⟩ := from_entry s (by simp [hv])
    exact ⟨m', by unfold regions.merge_around; simp [hr, heq], h⟩

/-- `update` of a range that is not empty leaves every page outside it as
it was; a page in it is mapped as before, with the edit of the mapping
that held it, cut to start at the range if it started before. And the
mappings stay apart. -/
theorem update_spec (A : Valued inst L) {F : Type} (EditInst : Edit F V) (fe : F)
    (E : EditLaw EditInst fe) (m : I) (start «end» : Std.U64) (hap : Apart (L.abs m))
    (hlt : start.val < «end».val) :
    ∃ m', regions.update inst EditInst m start «end» fe = ok m' ∧ Apart (L.abs m') ∧
      ∀ p w, Maps A (L.abs m') p w ↔
        (¬ (start.val ≤ p ∧ p < «end».val) ∧ Maps A (L.abs m) p w) ∨
        (start.val ≤ p ∧ p < «end».val ∧ ∃ k e v, L.abs m k = some (e, v) ∧ k ≤ p ∧ p < e ∧
          w = A.atV (E.editF (A.atV v ((if k < start.val then start.val else k) - k)))
            (p - (if k < start.val then start.val else k))) := by
  have hne : ¬ «end».val ≤ start.val := by omega
  obtain ⟨m₁, hc₁, hap₁, hmaps₁, hbel₁, habove₁, hshr₁, hex₁⟩ := cut_spec A m start hap
  obtain ⟨m₂, hc₂, hap₂, hmaps₂, hbel₂, habove₂, hshr₂, hex₂⟩ := cut_spec A m₁ «end» hap₁
  obtain ⟨m₃, hl, habs₃⟩ := update_loop_spec A EditInst fe E «end»
    (2 ^ 64 - start.val + 1) m₂ start (by omega) hap₂
  -- The edit changes values only.
  have hap₃ : Apart (L.abs m₃) := by
    rw [habs₃]
    exact apart_sub (fun k e h => holds_edited h) hap₂
  obtain ⟨m₄, hm, hap₄, hmaps₄⟩ := merge_around_spec A m₃ start «end» hap₃
  refine ⟨m₄, ?_, hap₄, ?_⟩
  · unfold regions.update
    simp [hne, hc₁, hc₂, hl, hm]
  -- No mapping of `m₂` reaches `start` from below it, nor `end`.
  have hbel₂' : ∀ k ek, Holds (L.abs m₂) k ek → k < start.val → ek ≤ start.val := by
    intro k ek hk hks
    obtain ⟨ek', hk', hle⟩ := hshr₂ k ek hk (by omega)
    have := hbel₁ k ek' hk' hks
    omega
  -- Where a page's mapping in `m` is in `m₂`.
  have track : ∀ p k e v, L.abs m k = some (e, v) → k ≤ p → p < e →
      start.val ≤ p → p < «end».val →
      ∃ e₂, L.abs m₂ (if k < start.val then start.val else k) =
          some (e₂, A.atV v ((if k < start.val then start.val else k) - k)) ∧
        (if k < start.val then start.val else k) ≤ p ∧ p < e₂ := by
    intro p k e v hk h₁ h₂ hs he
    obtain ⟨e₁, hk₁, hp₁, hp₁'⟩ := cut_entry A hap hbel₁ hex₁ hk ⟨h₁, h₂⟩
    have hif : (if k < start.val ∧ start.val ≤ p then start.val else k) =
        (if k < start.val then start.val else k) := by
      by_cases hks : k < start.val <;> simp [hks, hs]
    rw [hif] at hk₁ hp₁
    obtain ⟨e₂, hk₂, hp₂, hp₂'⟩ := cut_entry A hap₁ hbel₂ hex₂ hk₁ ⟨hp₁, hp₁'⟩
    have hif₂ : ∀ x : Nat, (if x < «end».val ∧ «end».val ≤ p then «end».val else x) = x := by
      intro x; simp [show ¬ «end».val ≤ p by omega]
    rw [hif₂, Nat.sub_self, A.at_zero] at hk₂
    rw [hif₂] at hp₂
    exact ⟨e₂, hk₂, hp₂, hp₂'⟩
  intro p w
  rw [hmaps₄ p w, habs₃]
  by_cases hp : start.val ≤ p ∧ p < «end».val
  · constructor
    · rintro ⟨k₃, e₃, v₃, hk₃, h₁, h₂, hw⟩
      -- The mapping in `m₂` that held `p`: in the range.
      unfold edited at hk₃
      have hk₃r : start.val ≤ k₃ ∧ k₃ < «end».val := by
        by_contra hc
        rw [if_neg hc] at hk₃
        by_cases hks : k₃ < start.val
        · have := hbel₂' k₃ e₃ ⟨v₃, hk₃⟩ hks
          omega
        · omega
      rw [if_pos hk₃r] at hk₃
      obtain ⟨⟨e₂, v₂⟩, hk₂, hx⟩ := Option.map_eq_some_iff.mp hk₃
      simp at hx
      obtain ⟨he, hv⟩ := hx
      subst he
      -- `p` was mapped in `m`, by a mapping whose cut is this one.
      have hmapped : Maps A (L.abs m) p (A.atV v₂ (p - k₃)) :=
        (hmaps₁ p _).mp ((hmaps₂ p _).mp ⟨k₃, e₂, v₂, hk₂, h₁, h₂, rfl⟩)
      obtain ⟨k, e, v, hk, hk₁, hk₂', -⟩ := hmapped
      obtain ⟨e₂', hkk, hp₁, hp₂⟩ := track p k e v hk hk₁ hk₂' hp.1 hp.2
      have hsame := entry_unique hap₂ ⟨_, hkk⟩ ⟨v₂, hk₂⟩ ⟨hp₁, hp₂⟩ ⟨h₁, h₂⟩
      rw [hsame, hk₂] at hkk
      simp at hkk
      refine Or.inr ⟨hp.1, hp.2, k, e, v, hk, hk₁, hk₂', ?_⟩
      rw [hw, ← hv, hkk.2, hsame]
    · rintro (⟨hp', -⟩ | ⟨-, -, k, e, v, hk, hk₁, hk₂, hw⟩)
      · exact absurd hp hp'
      · obtain ⟨e₂, hkk, hp₁, hp₂⟩ := track p k e v hk hk₁ hk₂ hp.1 hp.2
        refine ⟨if k < start.val then start.val else k, e₂, _, ?_, hp₁, hp₂, hw⟩
        unfold edited
        have hr : start.val ≤ (if k < start.val then start.val else k) ∧
            (if k < start.val then start.val else k) < «end».val := by
          constructor <;> split <;> omega
        rw [if_pos hr, hkk]
        rfl
  · -- Outside the range: as in `m₂`, so as in `m`.
    have houts : ∀ k e v, k ≤ p → p < e →
        (edited E.editF (L.abs m₂) start.val «end».val k = some (e, v) ↔
          L.abs m₂ k = some (e, v)) := by
      intro k e v h₁ h₂
      unfold edited
      split
      · rename_i hk
        constructor
        · intro h
          obtain ⟨⟨e', v'⟩, h', hx⟩ := Option.map_eq_some_iff.mp h
          simp at hx
          obtain ⟨he, -⟩ := hx
          have := hbel₂ k e' ⟨v', h'⟩ hk.2
          omega
        · intro h
          have := hbel₂ k e ⟨v, h⟩ hk.2
          omega
      · exact Iff.rfl
    constructor
    · rintro ⟨k, e, v, hk, h₁, h₂, hw⟩
      exact Or.inl ⟨hp, (hmaps₁ p w).mp ((hmaps₂ p w).mp
        ⟨k, e, v, (houts k e v h₁ h₂).mp hk, h₁, h₂, hw⟩)⟩
    · rintro (⟨-, h⟩ | ⟨h₁, h₂, -⟩)
      · obtain ⟨k, e, v, hk, h₁, h₂, hw⟩ := (hmaps₂ p w).mpr ((hmaps₁ p w).mpr h)
        exact ⟨k, e, v, (houts k e v h₁ h₂).mpr hk, h₁, h₂, hw⟩
      · exact absurd ⟨h₁, h₂⟩ hp

/-! ## `find_free` -/

/-- `fits`'s place, if any, is on an `align` boundary with `len` bytes
inside `[gs, ge)`. -/
theorem fits_spec (gs ge len align : Std.U64) (td : Bool) (h : 0 < align.val) :
    ∃ r, regions.fits gs ge len align td = ok r ∧
      ∀ a, r = some a → gs.val ≤ a.val ∧ a.val + len.val ≤ ge.val ∧ a.val % align.val = 0 := by
  have hlen := u64_lt len
  cases td
  · obtain ⟨r, hr, hrp⟩ := align_up_spec gs align h
    rcases r with _ | x
    · exact ⟨none, by unfold regions.fits; simp [hr], by simp⟩
    · obtain ⟨hx₁, hx₂⟩ := hrp x rfl
      obtain ⟨i, hi, hiv⟩ := sub_ok core.num.U64.MAX len
        (by rw [U64_MAX_val]; have := u64_lt len; omega)
      rw [U64_MAX_val] at hiv
      by_cases hle : x.val ≤ i.val
      · obtain ⟨j, hj, hjv⟩ := add_ok x len (by omega)
        by_cases hfit : j.val ≤ ge.val
        · refine ⟨some x, by unfold regions.fits; simp [hr, hi, hle, hj, hfit], ?_⟩
          intro a ha
          simp at ha
          subst ha
          exact ⟨hx₁, by omega, hx₂⟩
        · exact ⟨none, by unfold regions.fits; simp [hr, hi, hle, hj, hfit], by simp⟩
      · exact ⟨none, by unfold regions.fits; simp [hr, hi, hle], by simp⟩
  · by_cases hl : ge.val < len.val
    · exact ⟨none, by unfold regions.fits; simp [hl], by simp⟩
    · obtain ⟨i, hi, hiv⟩ := sub_ok ge len (by omega)
      obtain ⟨x, hx, hx₁, hx₂, -⟩ := align_down_spec i align h
      by_cases hgs : gs.val ≤ x.val
      · refine ⟨some x, by unfold regions.fits; simp [hl, hi, hx, hgs], ?_⟩
        intro a ha
        simp at ha
        subst ha
        exact ⟨hgs, by omega, hx₂⟩
      · exact ⟨none, by unfold regions.fits; simp [hl, hi, hx, hgs], by simp⟩

/-- No mapping that starts below `a` reaches past it. -/
def NoCross (f : Nat → Option (Nat × V)) (a : Nat) : Prop :=
  ∀ k e, Holds f k e → k < a → e ≤ a

/-- A place of `len` free bytes on an `align` boundary inside `[lo, hi)`. -/
def FreePlace (f : Nat → Option (Nat × V)) (len lo hi align a : Nat) : Prop :=
  lo ≤ a ∧ a + len ≤ hi ∧ a % align = 0 ∧ ∀ p, a ≤ p → p < a + len → ¬ Covered f p

/-- A step of the walk: the place it keeps is free, and it goes on past
the next mapping, which reaches no further. -/
theorem gap_step_spec (m : I) (hap : Apart (L.abs m)) (len hi align : Std.U64) (td : Bool)
    (lo : Nat) (halign : 0 < align.val) (a : Std.U64) (found : Option Std.U64)
    (hlo : lo ≤ a.val) (hnc : NoCross (L.abs m) a.val)
    (hfound : ∀ x, found = some x → FreePlace (L.abs m) len.val lo hi.val align.val x.val) :
    ∃ f' nx, regions.gap_step inst m len hi align td a found = ok (f', nx) ∧
      (∀ x, f' = some x → FreePlace (L.abs m) len.val lo hi.val align.val x.val) ∧
      (∀ e, nx = some e → a.val < e.val ∧ NoCross (L.abs m) e.val) := by
  have ha := L.findAbove_is m a
  -- A place `fits` finds in the gap from `a` to `ge` is free.
  have place : ∀ ge : Std.U64, ge.val ≤ hi.val →
      (∀ k, a.val ≤ k → k < ge.val → L.abs m k = none) →
      ∀ x : Std.U64, a.val ≤ x.val → x.val + len.val ≤ ge.val → x.val % align.val = 0 →
        FreePlace (L.abs m) len.val lo hi.val align.val x.val := by
    intro ge hge hnone x hx₁ hx₂ hx₃
    refine ⟨by omega, by omega, hx₃, ?_⟩
    rintro p hp₁ hp₂ ⟨k, ek, hk, hk₁, hk₂⟩
    by_cases hka : k < a.val
    · have := hnc k ek hk hka
      omega
    · exact not_holds_of_none (hnone k (by omega) (by omega)) hk
  rcases hA : L.findAbove m a with _ | ⟨s, e⟩
  · rw [hA] at ha
    simp only [AboveIs] at ha
    have hnone : ∀ k, a.val ≤ k → k < hi.val → L.abs m k = none := fun k hk _ => ha k hk
    by_cases hg : a.val < hi.val
    · obtain ⟨q, hq, hqp⟩ := fits_spec a hi len align td halign
      rcases q with _ | x
      · exact ⟨found, none, by unfold regions.gap_step; simp [L.findAbove_eq, hA, hg, hq],
          hfound, by simp⟩
      · obtain ⟨hx₁, hx₂, hx₃⟩ := hqp x rfl
        refine ⟨some x, none, by unfold regions.gap_step; simp [L.findAbove_eq, hA, hg, hq], ?_,
          by simp⟩
        intro y hy
        simp at hy
        subst hy
        exact place hi (le_refl _) hnone x hx₁ hx₂ hx₃
    · exact ⟨found, none, by unfold regions.gap_step; simp [L.findAbove_eq, hA, hg], hfound,
        by simp⟩
  · rw [hA] at ha
    simp only [AboveIs] at ha
    obtain ⟨has, hH, hgap⟩ := ha
    have hse := hap.1 _ _ hH
    have hmn := mn_val s hi
    have hge : (mn s hi).val ≤ hi.val := by rw [hmn]; split <;> omega
    have hnone : ∀ k, a.val ≤ k → k < (mn s hi).val → L.abs m k = none := by
      intro k hk₁ hk₂
      exact hgap k hk₁ (by rw [hmn] at hk₂; split at hk₂ <;> omega)
    -- Past the mapping at `s`, nothing reaches further than `e`.
    have hnext : a.val < e.val ∧ NoCross (L.abs m) e.val := by
      refine ⟨by omega, ?_⟩
      intro k ek hk hke
      by_cases hka : k < a.val
      · have := hnc k ek hk hka
        omega
      · rcases Nat.lt_trichotomy k s.val with h | h | h
        · exact absurd hk (not_holds_of_none (hgap k (by omega) h))
        · subst h
          have := holds_unique hk hH
          omega
        · have := hap.2 s.val e.val k ek hH hk h
          omega
    -- Whether the walk goes on, given whether it stops here.
    have goes : ∀ stop : Bool, ∀ e' : Option Std.U64,
        e' = (if !stop ∧ s.val < hi.val ∧ e.val < hi.val then some e else none) →
        ∀ x, e' = some x → a.val < x.val ∧ NoCross (L.abs m) x.val := by
      intro stop e' he' x hx
      rw [he'] at hx
      split at hx
      · simp at hx
        subst hx
        exact hnext
      · cases hx
    by_cases hg : a.val < (mn s hi).val
    · obtain ⟨q, hq, hqp⟩ := fits_spec a (mn s hi) len align td halign
      rcases q with _ | x
      · by_cases hgo : s.val < hi.val ∧ e.val < hi.val
        · exact ⟨found, some e, by
            unfold regions.gap_step; simp [L.findAbove_eq, hA, min_eq, hg, hq, hgo.1, hgo.2],
            hfound, goes false _ (by simp [hgo]) ⟩
        · exact ⟨found, none, by
            unfold regions.gap_step
            by_cases hs : s.val < hi.val
            · have : ¬ e.val < hi.val := fun h => hgo ⟨hs, h⟩
              simp [L.findAbove_eq, hA, min_eq, hg, hq, hs, this]
            · simp [L.findAbove_eq, hA, min_eq, hg, hq, hs], hfound, by simp⟩
      · obtain ⟨hx₁, hx₂, hx₃⟩ := hqp x rfl
        have hfree : FreePlace (L.abs m) len.val lo hi.val align.val x.val :=
          place (mn s hi) hge hnone x hx₁ hx₂ hx₃
        have hkeep : ∀ y, some x = some y → FreePlace (L.abs m) len.val lo hi.val align.val y.val := by
          intro y hy
          simp at hy
          subst hy
          exact hfree
        cases td
        · exact ⟨some x, none, by unfold regions.gap_step; simp [L.findAbove_eq, hA, min_eq, hg, hq],
            hkeep, by simp⟩
        · by_cases hgo : s.val < hi.val ∧ e.val < hi.val
          · exact ⟨some x, some e, by
              unfold regions.gap_step; simp [L.findAbove_eq, hA, min_eq, hg, hq, hgo.1, hgo.2],
              hkeep, goes false _ (by simp [hgo])⟩
          · exact ⟨some x, none, by
              unfold regions.gap_step
              by_cases hs : s.val < hi.val
              · have : ¬ e.val < hi.val := fun h => hgo ⟨hs, h⟩
                simp [L.findAbove_eq, hA, min_eq, hg, hq, hs, this]
              · simp [L.findAbove_eq, hA, min_eq, hg, hq, hs], hkeep, by simp⟩
    · by_cases hgo : s.val < hi.val ∧ e.val < hi.val
      · exact ⟨found, some e, by
          unfold regions.gap_step; simp [L.findAbove_eq, hA, min_eq, hg, hgo.1, hgo.2],
          hfound, goes false _ (by simp [hgo])⟩
      · exact ⟨found, none, by
          unfold regions.gap_step
          by_cases hs : s.val < hi.val
          · have : ¬ e.val < hi.val := fun h => hgo ⟨hs, h⟩
            simp [L.findAbove_eq, hA, min_eq, hg, hs, this]
          · simp [L.findAbove_eq, hA, min_eq, hg, hs], hfound, by simp⟩

theorem find_free_loop_false (m : I) (len hi align : Std.U64) (td : Bool) (a : Std.U64)
    (found : Option Std.U64) :
    regions.find_free_loop inst m len hi align td a found false = ok found := by
  unfold regions.find_free_loop
  simp

theorem find_free_loop_spec (m : I) (hap : Apart (L.abs m)) (len hi align : Std.U64) (td : Bool)
    (lo : Nat) (halign : 0 < align.val) :
    ∀ (n : Nat) (a : Std.U64) (found : Option Std.U64), 2 ^ 64 - a.val < n →
    lo ≤ a.val → NoCross (L.abs m) a.val →
    (∀ x, found = some x → FreePlace (L.abs m) len.val lo hi.val align.val x.val) →
    ∃ r, regions.find_free_loop inst m len hi align td a found true = ok r ∧
      ∀ x, r = some x → FreePlace (L.abs m) len.val lo hi.val align.val x.val := by
  intro n
  induction n with
  | zero => intro a found h; exact absurd h (Nat.not_lt_zero _)
  | succ n ih =>
    intro a found hn hlo hnc hfound
    obtain ⟨f', nx, hs, hf', hnx⟩ := gap_step_spec m hap len hi align td lo halign a found hlo hnc hfound
    rcases nx with _ | e
    · refine ⟨f', ?_, hf'⟩
      unfold regions.find_free_loop
      simp [hs, find_free_loop_false]
    · obtain ⟨hae, hnce⟩ := hnx e rfl
      obtain ⟨r, hr, hrp⟩ := ih e f' (by have := u64_lt e; omega) (by omega) hnce hf'
      refine ⟨r, ?_, hrp⟩
      rw [← hr]
      conv_lhs => unfold regions.find_free_loop
      simp [hs]

/-- `find_free`'s place, if any, is aligned, inside `[lo, hi)` with its
`len` bytes, and mapped by nothing. -/
theorem find_free_spec (m : I) (hap : Apart (L.abs m)) (len lo hi align : Std.U64) (td : Bool)
    (halign : 0 < align.val) :
    ∃ r, regions.find_free inst m len lo hi align td = ok r ∧
      ∀ x, r = some x → FreePlace (L.abs m) len.val lo.val hi.val align.val x.val := by
  have hb := L.findBelow_is m lo
  -- From a start `a` the walk's spec holds for, whether it walks at all.
  have walk : ∀ a : Std.U64, lo.val ≤ a.val → NoCross (L.abs m) a.val →
      ∃ r, regions.find_free_loop inst m len hi align td a none (decide (a < hi)) = ok r ∧
        ∀ x, r = some x → FreePlace (L.abs m) len.val lo.val hi.val align.val x.val := by
    intro a hla hnc
    by_cases hah : a.val < hi.val
    · have : decide (a < hi) = true := by simp [hah]
      rw [this]
      exact find_free_loop_spec m hap len hi align td lo.val halign (2 ^ 64 - a.val + 1) a none
        (by omega) hla hnc (by simp)
    · have : decide (a < hi) = false := by simp [hah]
      rw [this, find_free_loop_false]
      exact ⟨none, rfl, by simp⟩
  rcases hB : L.findBelow m lo with _ | ⟨s, e⟩
  · rw [hB] at hb
    simp only [BelowIs] at hb
    obtain ⟨r, hr, hrp⟩ := walk lo (le_refl _)
      (fun k ek hk hkl => absurd hk (not_holds_of_none (hb k (by omega))))
    exact ⟨r, by unfold regions.find_free; simp [L.findBelow_eq, hB]; simpa using hr, hrp⟩
  · rw [hB] at hb
    simp only [BelowIs] at hb
    obtain ⟨hsl, hH, hgap⟩ := hb
    have hse := hap.1 _ _ hH
    by_cases hel : lo.val < e.val
    · obtain ⟨r, hr, hrp⟩ := walk e (by omega) (by
        intro k ek hk hke
        rcases Nat.lt_trichotomy k s.val with h | h | h
        · have := hap.2 k ek s.val e.val hk hH h
          omega
        · subst h
          have := holds_unique hk hH
          omega
        · by_cases hkl : k ≤ lo.val
          · exact absurd hk (not_holds_of_none (hgap k h hkl))
          · have := hap.2 s.val e.val k ek hH hk h
            omega)
      exact ⟨r, by unfold regions.find_free; simp [L.findBelow_eq, hB, hel]; simpa using hr, hrp⟩
    · obtain ⟨r, hr, hrp⟩ := walk lo (le_refl _) (by
        intro k ek hk hkl
        rcases Nat.lt_trichotomy k s.val with h | h | h
        · have := hap.2 k ek s.val e.val hk hH h
          omega
        · subst h
          have := holds_unique hk hH
          omega
        · exact absurd hk (not_holds_of_none (hgap k h (by omega))))
      exact ⟨r, by unfold regions.find_free; simp [L.findBelow_eq, hB, hel]; simpa using hr, hrp⟩
end fwe_addrspace

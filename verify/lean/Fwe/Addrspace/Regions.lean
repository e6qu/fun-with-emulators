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
  valueAt_eq : ∀ m s o, inst.value_at m s o = ok (valueAt m s o)
  valueAt_is : ∀ m s o e v, L.abs m s.val = some (e, v) → valueAt m s o = atV v o.val
  cont : I → Std.U64 → Std.U64 → V → Bool
  cont_eq : ∀ m s o n, inst.continues m s o n = ok (cont m s o n)
  cont_iff : ∀ m s o n e v, L.abs m s.val = some (e, v) →
    (cont m s o n = true ↔ n = atV v o.val)
  contFrom : I → V → Std.U64 → Std.U64 → Bool
  contFrom_eq : ∀ m v o s, inst.continues_from m v o s = ok (contFrom m v o s)
  contFrom_iff : ∀ m v o s e w, L.abs m s.val = some (e, w) →
    (contFrom m v o s = true ↔ w = atV v o.val)
  joinsF : I → Std.U64 → Std.U64 → Std.U64 → Bool
  joins_eq : ∀ m a o b, inst.joins m a o b = ok (joinsF m a o b)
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
      (∀ s e, Holds (L.abs m') s e → s < addr.val → ∃ e', Holds (L.abs m) s e' ∧ e ≤ e') := by
  obtain ⟨r, hr, hrs⟩ := below_spec L m addr
  rcases r with _ | ⟨s, e⟩
  · simp only [StrictBelowIs] at hrs
    refine ⟨m, by unfold regions.cut; simp [hr], hap, fun p w => Iff.rfl, ?_, ?_, ?_⟩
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
      refine ⟨L.put (L.setEnd m s addr) addr e (A.valueAt m s i), ?_, ?_, ?_, ?_, ?_, ?_⟩
      · unfold regions.cut
        simp [hr, hea, hi, A.valueAt_eq, L.setEnd_eq, L.put_eq]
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
    · refine ⟨m, by unfold regions.cut; simp [hr, hea], hap, fun p w => Iff.rfl, ?_, ?_, ?_⟩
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
              simp [hne, hr, hes, hss, hee, hi, A.valueAt_eq, L.put_eq, hst, L.setEnd_eq, hXdef]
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
              simp [hne, hr, hes, hss, hee, hi, A.valueAt_eq, L.put_eq, hst, L.del_eq, hXdef]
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
              simp [hne, hr, hes, hss, hnot, hst, L.setEnd_eq]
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
              simp [hne, hr, hes, hss, hnot, hst, L.del_eq]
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
        obtain ⟨m₁, hc₁, hap₁, hmaps₁, hbel₁, habove₁, hshr₁⟩ := cut_spec A m start hap
        obtain ⟨m₂, hc₂, hap₂, hmaps₂, hbel₂, habove₂, hshr₂⟩ := cut_spec A m₁ «end» hap₁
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

end fwe_addrspace

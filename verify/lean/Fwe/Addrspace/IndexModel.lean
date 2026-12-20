import Fwe.Addrspace.Regions
/-!
# An index that keeps the index's laws

The proofs of the room, the region map and the page tables hold for any
index that keeps `Lawful` (and `Valued`, for the region map) and any pool
that keeps `LawfulPool`. Were those laws contradictory, the proofs would
say nothing. This file and `PoolModel.lean` build an index, an edit and
a pool that keep every law:

- `FM`: entries as a function from start to end and value, every start and
  end a `u64`; `fb` and `fa` answer the nearest start at or below and at or
  above an address; `lawful` and `valued` keep `Lawful` and `Valued` for
  values seen from an offset by any `atV` with `atV v 0 = v` and
  `atV (atV v a) b = atV v (a + b)` (offsets into a file, `v + o`, are one);
- `keep`: an edit that leaves a mapping as it is; `keepLaw` keeps
  `EditLaw`, which the region map's `update` takes of an edit;
- `Pl` (`PoolModel.lean`): a pool that hands out its range's pages in
  turn; `lawfulPool` keeps `LawfulPool`.
-/
open Aeneas Aeneas.Std Result
namespace fwe_addrspace
namespace model

/-! ## An index -/

/-- Entries: each start's end and value, every start and end a `u64`. -/
structure FM (V : Type) where
  f : Nat → Option (Nat × V)
  bnd : ∀ k e v, f k = some (e, v) → k < 2 ^ 64 ∧ e < 2 ^ 64

def u64 (x : Nat) (h : x < 2 ^ 64) : Std.U64 := UScalar.ofNatCore x h

theorem u64_val (x : Nat) (h : x < 2 ^ 64) : (u64 x h).val = x :=
  UScalar.ofNatCore_val_eq h

variable {V : Type}

/-- The entry that starts at `k`, as `u64`s. -/
def entry (m : FM V) (k : Nat) : Option (Std.U64 × Std.U64) :=
  match h : m.f k with
  | none => none
  | some (e, v) => some (u64 k (m.bnd k e v h).1, u64 e (m.bnd k e v h).2)

theorem entry_is (m : FM V) (k : Nat) :
    (entry m k = none ∧ m.f k = none) ∨
      ∃ s e, entry m k = some (s, e) ∧ s.val = k ∧ Holds m.f k e.val := by
  unfold entry
  split
  · rename_i h
    exact Or.inl ⟨rfl, h⟩
  · rename_i e v h
    exact Or.inr ⟨_, _, rfl, u64_val _ _, v, by rw [u64_val]; exact h⟩

/-- The entry that starts nearest at or below `a`. -/
def fb (m : FM V) (a : Nat) : Option (Std.U64 × Std.U64) :=
  entry m (Nat.findGreatest (fun k => (m.f k).isSome = true) a)

theorem fb_is (m : FM V) (a : Nat) : BelowIs m.f a (fb m a) := by
  have hle := Nat.findGreatest_le (P := fun k => (m.f k).isSome = true) a
  have hgr : ∀ k, Nat.findGreatest (fun k => (m.f k).isSome = true) a < k → k ≤ a →
      m.f k = none := by
    intro k h₁ h₂
    have h := Nat.findGreatest_is_greatest h₁ h₂
    cases hk : m.f k with
    | none => rfl
    | some p => exact (h (by simp [hk])).elim
  have hsp : ∀ k, k ≤ a → (m.f k).isSome = true →
      (m.f (Nat.findGreatest (fun k => (m.f k).isSome = true) a)).isSome = true :=
    fun k h₁ h₂ => Nat.findGreatest_spec (P := fun k => (m.f k).isSome = true) h₁ h₂
  unfold fb
  generalize Nat.findGreatest (fun k => (m.f k).isSome = true) a = g at hle hgr hsp ⊢
  rcases entry_is m g with ⟨hr, hn⟩ | ⟨s, e, hr, hs, hh⟩
  · rw [hr]
    simp only [BelowIs]
    intro k hk
    cases hk' : m.f k with
    | none => rfl
    | some p =>
      have h := hsp k hk (by simp [hk'])
      rw [hn] at h
      simp at h
  · rw [hr]
    simp only [BelowIs]
    exact ⟨by omega, by rw [hs]; exact hh, fun k h₁ h₂ => hgr k (by omega) h₂⟩

/-- The entry that starts nearest at or above `a`. -/
noncomputable def fa (m : FM V) (a : Nat) : Option (Std.U64 × Std.U64) :=
  @dite _ (∃ k, a ≤ k ∧ (m.f k).isSome = true) (Classical.propDecidable _)
    (fun h => entry m (Nat.find h)) (fun _ => none)

theorem fa_is (m : FM V) (a : Nat) : AboveIs m.f a (fa m a) := by
  unfold fa
  split
  · rename_i h
    have h₁ := Nat.find_spec h
    have hmin : ∀ k, a ≤ k → k < Nat.find h → m.f k = none := by
      intro k hk₁ hk₂
      have hn := Nat.find_min h hk₂
      cases hk : m.f k with
      | none => rfl
      | some p => exact (hn ⟨hk₁, by simp [hk]⟩).elim
    rcases entry_is m (Nat.find h) with ⟨hr, hn⟩ | ⟨s, e, hr, hs, hh⟩
    · rw [hn] at h₁
      simp at h₁
    · rw [hr]
      simp only [AboveIs]
      exact ⟨by omega, by rw [hs]; exact hh, fun k h₂ h₃ => hmin k h₂ (by omega)⟩
  · rename_i h
    simp only [AboveIs]
    intro k hk
    cases hk' : m.f k with
    | none => rfl
    | some p => exact (h ⟨k, hk, by simp [hk']⟩).elim

theorem bnd_update (m : FM V) (s : Nat) (x : Option (Nat × V))
    (hx : ∀ e v, x = some (e, v) → s < 2 ^ 64 ∧ e < 2 ^ 64) :
    ∀ k e v, Function.update m.f s x k = some (e, v) → k < 2 ^ 64 ∧ e < 2 ^ 64 := by
  intro k e v h
  by_cases hk : k = s
  · subst hk
    rw [Function.update_apply, if_pos rfl] at h
    exact hx e v h
  · rw [Function.update_apply, if_neg hk] at h
    exact m.bnd k e v h

def put (m : FM V) (s e : Std.U64) (v : V) : FM V :=
  ⟨Function.update m.f s.val (some (e.val, v)), bnd_update m _ _ (by
    intro e' v' h
    cases h
    exact ⟨u64_lt s, u64_lt e⟩)⟩

def setEnd (m : FM V) (s e : Std.U64) : FM V :=
  ⟨Function.update m.f s.val ((m.f s.val).map fun p => (e.val, p.2)), bnd_update m _ _ (by
    intro e' v' h
    rcases hs : m.f s.val with _ | ⟨e₀, v₀⟩ <;> simp [hs] at h
    obtain ⟨rfl, rfl⟩ := h
    exact ⟨(m.bnd _ _ _ hs).1, u64_lt e⟩)⟩

def del (m : FM V) (s : Std.U64) : FM V :=
  ⟨Function.update m.f s.val none, bnd_update m _ _ (by
    intro e' v' h
    cases h)⟩

variable [Inhabited V] [DecidableEq V] (atV : V → Nat → V)

/-- The value at offset `o` of the entry at `s`. -/
def valueAt (m : FM V) (s o : Std.U64) : V :=
  match m.f s.val with
  | some (_, v) => atV v o.val
  | none => default

def contFrom (m : FM V) (v : V) (o s : Std.U64) : Bool :=
  match m.f s.val with
  | some (_, w) => decide (w = atV v o.val)
  | none => false

def joinsF (m : FM V) (a o b : Std.U64) : Bool :=
  match m.f b.val with
  | some (_, vb) => decide (vb = valueAt atV m a o)
  | none => false

/-- The index. -/
noncomputable def inst : Index (FM V) V where
  at_or_below m a := ok (fb m a.val)
  at_or_above m a := ok (fa m a.val)
  value_at m s o := ok (valueAt atV m s o)
  continues m s o n := ok (decide (n = valueAt atV m s o))
  continues_from m v o s := ok (contFrom atV m v o s)
  joins m a o b := ok (joinsF atV m a o b)
  put m s e v := ok (put m s e v)
  set_end m s e := ok (setEnd m s e)
  remove m s := ok (del m s)

/-- The index keeps `Lawful`. -/
noncomputable def lawful : Lawful (inst atV) where
  abs m := m.f
  keys m k h := by
    rcases hk : m.f k with _ | ⟨e, v⟩
    · simp [hk] at h
    · exact (m.bnd k e v hk).1
  findBelow m a := fb m a.val
  findBelow_eq _ _ := rfl
  findBelow_is m a := fb_is m a.val
  findAbove m a := fa m a.val
  findAbove_eq _ _ := rfl
  findAbove_is m a := fa_is m a.val
  put := put
  put_eq _ _ _ _ := rfl
  put_abs _ _ _ _ := rfl
  setEnd := setEnd
  setEnd_eq _ _ _ := rfl
  setEnd_abs _ _ _ := rfl
  del := del
  del_eq _ _ := rfl
  del_abs _ _ := rfl

/-- The index keeps `Valued`, for values seen from an offset by an `atV`
with its two laws. -/
noncomputable def valued (h₀ : ∀ v, atV v 0 = v) (h₂ : ∀ v a b, atV (atV v a) b = atV v (a + b)) :
    Valued (inst atV) (lawful atV) where
  atV := atV
  at_zero := h₀
  at_at := h₂
  valueAt := valueAt atV
  valueAt_eq _ _ _ _ := rfl
  valueAt_is m s o e v h := by
    show valueAt atV m s o = atV v o.val
    unfold valueAt
    rw [show m.f s.val = some (e, v) from h]
  cont m s o n := decide (n = valueAt atV m s o)
  cont_eq _ _ _ _ _ := rfl
  cont_iff m s o n e v h := by
    have h' : m.f s.val = some (e, v) := h
    simp [valueAt, h']
  contFrom := contFrom atV
  contFrom_eq _ _ _ _ _ := rfl
  contFrom_iff m v o s e w h := by
    have h' : m.f s.val = some (e, w) := h
    simp [contFrom, h']
  joinsF := joinsF atV
  joins_eq _ _ _ _ _ _ := rfl
  joins_iff m a o b ea va eb vb ha hb := by
    have ha' : m.f a.val = some (ea, va) := ha
    have hb' : m.f b.val = some (eb, vb) := hb
    simp [joinsF, valueAt, ha', hb']

/-- Values that are offsets into a file keep `Valued`. -/
noncomputable def offsets : Valued (inst (V := Nat) (fun v o => v + o)) (lawful _) :=
  valued _ (fun _ => rfl) (fun v a b => by omega)

/-- So do values that carry nothing, as the room's are. -/
noncomputable def plain : Lawful (inst (V := Unit) (fun _ _ => ())) := lawful _

/-- An index with no entries: its entries are apart. -/
def empty : FM V := ⟨fun _ => none, fun _ _ _ h => by cases h⟩

theorem empty_apart : Apart (empty (V := V)).f := by
  unfold Apart Holds empty
  refine ⟨?_, ?_⟩
  · intro s e h
    obtain ⟨v, hv⟩ := h
    cases hv
  · intro s₁ e₁ s₂ e₂ h
    obtain ⟨v, hv⟩ := h
    cases hv

/-! ## An edit -/

/-- An edit that leaves each mapping as it is. -/
def keep : Edit Unit V := ⟨fun _ v => ok v⟩

/-- It keeps `EditLaw`, which the region map's `update` takes of an edit:
one that always succeeds, with what it makes of a mapping. -/
def keepLaw : EditLaw (keep (V := V)) () := ⟨id, fun _ => rfl⟩

end model
end fwe_addrspace

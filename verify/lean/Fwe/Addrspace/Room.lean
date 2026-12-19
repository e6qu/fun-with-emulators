import Fwe.Addrspace.Index
/-!
# The room's free index: what is noted free or taken, and the places taken

Of `crates/addrspace/src/room.rs`, translated by Aeneas (`Funs.lean`). For
any lawful index (`Lawful`) of free ranges that are apart:

- `note_free_spec`: a range reaching into the host's window is refused
  (`note_free`'s check panics); for any other, what `note_free` leaves is
  the free space with the range added, its ranges still apart. That the
  free space stays outside the window rests on the check, not on the
  callers;
- `note_taken_spec`: what `note_taken` leaves is the free space with the
  range taken away, its ranges still apart;
-/
open Aeneas Aeneas.Std Result
namespace fwe_addrspace

variable {I : Type} {inst : Index I Unit}

/-! ## `note_free` -/

theorem note_free_loop_false (free : I) (lo hi : Std.U64) :
    room.note_free_loop inst free lo hi false = ok (free, hi) := by
  unfold room.note_free_loop
  simp

/-- Two ranges that meet, `[lo, hi)` and `[s, e)` from inside it, are one
up to the larger end. -/
theorem merge_ranges (lo hi s e m p : Nat) (h₁ : lo ≤ s) (h₂ : s ≤ hi) (hm₁ : hi ≤ m)
    (hm₂ : e ≤ m) (hm₃ : m = hi ∨ m = e) :
    (lo ≤ p ∧ p < m) ↔ (s ≤ p ∧ p < e) ∨ (lo ≤ p ∧ p < hi) := by
  omega

/-- `note_free`'s loop: every free range starting from `lo` up to the end
it reaches is merged into `[lo, hi)`, which grows to take them in. -/
theorem note_free_loop_spec (L : Lawful inst) (lo : Std.U64) :
    ∀ (n : Nat) (free : I) (hi : Std.U64),
    cnt (L.abs free) lo.val (2 ^ 64) < n →
    Apart (L.abs free) →
    (∀ s e, Holds (L.abs free) s e → s < lo.val → e ≤ lo.val) →
    lo.val < hi.val →
    ∃ free' hi', room.note_free_loop inst free lo hi true = ok (free', hi') ∧
      hi.val ≤ hi'.val ∧ Apart (L.abs free') ∧
      (∀ s e, Holds (L.abs free') s e → s < lo.val → e ≤ lo.val) ∧
      (∀ k, lo.val ≤ k → k ≤ hi'.val → L.abs free' k = none) ∧
      (∀ p, (Covered (L.abs free') p ∨ (lo.val ≤ p ∧ p < hi'.val)) ↔
        (Covered (L.abs free) p ∨ (lo.val ≤ p ∧ p < hi.val))) := by
  intro n
  induction n with
  | zero => intro free hi h; exact absurd h (Nat.not_lt_zero _)
  | succ n ih =>
    intro free hi hn hap hbel hlh
    have ha := L.findAbove_is free lo
    -- The loop stops here: nothing starts from `lo` to `hi`.
    have stop : (∀ k, lo.val ≤ k → k ≤ hi.val → L.abs free k = none) →
        room.note_free_loop inst free lo hi true = ok (free, hi) →
        ∃ free' hi', room.note_free_loop inst free lo hi true = ok (free', hi') ∧
          hi.val ≤ hi'.val ∧ Apart (L.abs free') ∧
          (∀ s e, Holds (L.abs free') s e → s < lo.val → e ≤ lo.val) ∧
          (∀ k, lo.val ≤ k → k ≤ hi'.val → L.abs free' k = none) ∧
          (∀ p, (Covered (L.abs free') p ∨ (lo.val ≤ p ∧ p < hi'.val)) ↔
            (Covered (L.abs free) p ∨ (lo.val ≤ p ∧ p < hi.val))) := by
      intro hnone heq
      exact ⟨free, hi, heq, le_refl _, hap, hbel, hnone, fun p => Iff.rfl⟩
    rcases hA : L.findAbove free lo with _ | ⟨s, e⟩
    · rw [hA] at ha
      simp only [AboveIs] at ha
      apply stop (fun k hk _ => ha k hk)
      conv_lhs => unfold room.note_free_loop
      simp [L.findAbove_eq, hA, note_free_loop_false]
    · rw [hA] at ha
      simp only [AboveIs] at ha
      obtain ⟨hls, hH, hgap⟩ := ha
      by_cases hsh : s.val ≤ hi.val
      · -- `[s, e)` is merged, and the loop goes on.
        have hstep : room.note_free_loop inst free lo hi true =
            room.note_free_loop inst (L.del free s) lo (mx hi e) true := by
          conv_lhs => unfold room.note_free_loop
          simp [L.findAbove_eq, hA, hsh, max_eq, L.del_eq]
        have hse := hap.1 _ _ hH
        have hmx := mx_val hi e
        have hdel := L.del_abs free s
        have hcnt : cnt (L.abs (L.del free s)) lo.val (2 ^ 64) < n := by
          rw [hdel]
          have := cnt_remove (L.abs free) lo.val (2 ^ 64) s.val (holds_isSome hH) hls (u64_lt s)
          omega
        have hsub : Sub (L.abs (L.del free s)) (L.abs free) := by
          rw [hdel]; exact sub_update_none _ _
        obtain ⟨f', h', heq, hle, hap', hbel', hnone', hcov'⟩ :=
          ih (L.del free s) (mx hi e) hcnt (apart_sub hsub hap)
            (fun k ek hk hkl => hbel k ek (hsub k ek hk) hkl)
            (by rw [hmx]; split <;> omega)
        refine ⟨f', h', by rw [hstep, heq], ?_, hap', hbel', hnone', ?_⟩
        · rw [hmx] at hle; split at hle <;> omega
        · intro p
          rw [hcov' p, covered_remove hH p, ← hdel,
            merge_ranges lo.val hi.val s.val e.val (mx hi e).val p hls hsh
              (by rw [hmx]; split <;> omega) (by rw [hmx]; split <;> omega)
              (by rw [hmx]; split <;> simp)]
          exact or_assoc.symm
      · -- `[s, e)` starts past `hi`: the loop stops.
        apply stop (fun k hk hkh => hgap k hk (by omega))
        conv_lhs => unfold room.note_free_loop
        simp [L.findAbove_eq, hA, hsh, note_free_loop_false]

/-- `in_window` answers whether `[host, host + len)` (its end at most
`u64::MAX`) reaches into the host's window `[TOP, HOST_END)`. -/
theorem in_window_spec (host len : Std.U64) :
    ∃ b, room.in_window host len = ok b ∧
      (b = true ↔ host.val < room.HOST_END.val ∧ room.TOP.val < host.val + len.val ∧
        room.TOP.val < (2 ^ 64 - 1 : Nat)) := by
  have hlen := u64_lt len
  have hT : room.TOP.val = 1103806595072 := by unfold room.TOP; decide
  obtain ⟨i, hi, hiv⟩ := sub_ok core.num.U64.MAX len (by rw [U64_MAX_val]; omega)
  rw [U64_MAX_val] at hiv
  unfold room.in_window
  by_cases hs : i.val < host.val
  · have hs' : host > i := (UScalar.lt_equiv _ _).mpr hs
    by_cases hh : host.val < room.HOST_END.val
    · have hh' : host < room.HOST_END := (UScalar.lt_equiv _ _).mpr hh
      refine ⟨decide (core.num.U64.MAX > room.TOP), by simp [hi, hs', hs, hh', hh], ?_⟩
      simp only [decide_eq_true_eq]
      rw [gt_iff_lt, UScalar.lt_equiv, U64_MAX_val]
      omega
    · have hh' : ¬ host < room.HOST_END := fun h => hh ((UScalar.lt_equiv _ _).mp h)
      refine ⟨false, by simp [hi, hs', hs, hh', hh], ?_⟩
      constructor
      · intro h; cases h
      · intro h; exact absurd h.1 hh
  · have hs' : ¬ host > i := fun h => hs ((UScalar.lt_equiv _ _).mp h)
    obtain ⟨e, he, hev⟩ := add_ok host len (by omega)
    by_cases hh : host.val < room.HOST_END.val
    · have hh' : host < room.HOST_END := (UScalar.lt_equiv _ _).mpr hh
      refine ⟨decide (e > room.TOP), by simp [hi, hs', hs, he, hh', hh], ?_⟩
      simp only [decide_eq_true_eq]
      rw [gt_iff_lt, UScalar.lt_equiv]
      omega
    · have hh' : ¬ host < room.HOST_END := fun h => hh ((UScalar.lt_equiv _ _).mp h)
      refine ⟨false, by simp [hi, hs', hs, he, hh', hh], ?_⟩
      constructor
      · intro h; cases h
      · intro h; exact absurd h.1 hh

/-- `note_free` of a range that reaches into the host's window panics (its
check); of any other, it adds `[start, end)` to the free space, and keeps
its ranges apart. Nothing is assumed of the range: that it is outside the
window is the check's. -/
theorem note_free_spec (L : Lawful inst) (free : I) (start «end» : Std.U64)
    (hap : Apart (L.abs free)) :
    (start.val < «end».val ∧ start.val < room.HOST_END.val ∧ room.TOP.val < «end».val ∧
      room.note_free inst free start «end» = fail .assertionFailure) ∨
    ∃ free', room.note_free inst free start «end» = ok free' ∧ Apart (L.abs free') ∧
      (∀ p, Covered (L.abs free') p ↔ Covered (L.abs free) p ∨ (start.val ≤ p ∧ p < «end».val)) ∧
      ∀ p, start.val ≤ p → p < «end».val → p < room.TOP.val ∨ room.HOST_END.val ≤ p := by
  by_cases hse : «end».val ≤ start.val
  · refine Or.inr ⟨free, by unfold room.note_free; simp [hse], hap, ?_, fun p h₁ h₂ => by omega⟩
    intro p
    constructor
    · exact Or.inl
    · rintro (h | ⟨h₁, h₂⟩)
      · exact h
      · omega
  · -- The check: does the range reach into the window?
    obtain ⟨i, hi, hiv⟩ := sub_ok «end» start (by omega)
    obtain ⟨b, hbw, hbiff⟩ := in_window_spec start i
    have hT : room.TOP.val = 1103806595072 := by unfold room.TOP; decide
    have hend : start.val + i.val = «end».val := by omega
    rw [hend] at hbiff
    cases b
    case true =>
      obtain ⟨h₁, h₂, -⟩ := hbiff.mp rfl
      exact Or.inl ⟨by omega, h₁, h₂, by unfold room.note_free; simp [hse, hi, hbw, massert]⟩
    have hout : ∀ p, start.val ≤ p → p < «end».val → p < room.TOP.val ∨ room.HOST_END.val ≤ p := by
      intro p h₁ h₂
      have hn : ¬ (start.val < room.HOST_END.val ∧ room.TOP.val < «end».val ∧
          room.TOP.val < (2 ^ 64 - 1 : Nat)) := fun h => by
        have := hbiff.mpr h
        cases this
      omega
    refine Or.inr ?_
    -- The loop's result, put at `lo`, holds what the loop's spec says.
    have finish : ∀ (lo : Std.U64) (f₂ : I) (h₂ : Std.U64),
        Apart (L.abs f₂) → lo.val < h₂.val →
        (∀ s e, Holds (L.abs f₂) s e → s < lo.val → e ≤ lo.val) →
        (∀ k, lo.val ≤ k → k ≤ h₂.val → L.abs f₂ k = none) →
        Apart (L.abs (L.put f₂ lo h₂ ())) ∧
          ∀ p, Covered (L.abs (L.put f₂ lo h₂ ())) p ↔
            Covered (L.abs f₂) p ∨ (lo.val ≤ p ∧ p < h₂.val) := by
      intro lo f₂ h₂ hap₂ hlt hbel₂ hnone₂
      rw [L.put_abs]
      refine ⟨apart_put () hap₂ hlt hbel₂ ?_, covered_put_fresh () (hnone₂ _ (le_refl _) (by omega))⟩
      intro k ek hk hks
      by_contra hc
      exact not_holds_of_none (hnone₂ k (by omega) (by omega)) hk
    have hb := L.findBelow_is free start
    rcases hB : L.findBelow free start with _ | ⟨s, e⟩
    · rw [hB] at hb
      simp only [BelowIs] at hb
      obtain ⟨f₂, h₂, hl, hle, hap₂, hbel₂, hnone₂, hcov₂⟩ :=
        note_free_loop_spec L start (cnt (L.abs free) start.val (2 ^ 64) + 1) free «end»
          (by omega) hap
          (fun s e hH hs => absurd hH (not_holds_of_none (hb s (by omega)))) (by omega)
      obtain ⟨happ, hcovp⟩ := finish start f₂ h₂ hap₂ (by omega) hbel₂ hnone₂
      refine ⟨L.put f₂ start h₂ (), ?_, happ, fun p => by rw [hcovp p, hcov₂ p], hout⟩
      unfold room.note_free
      simp [hse, hi, hbw, massert, L.findBelow_eq, hB, hl, L.put_eq]
    · rw [hB] at hb
      simp only [BelowIs] at hb
      obtain ⟨hss, hH, hgap⟩ := hb
      have hse' := hap.1 _ _ hH
      by_cases he : start.val ≤ e.val
      · -- `[s, e)` reaches `start`: merged, from `s`.
        have hmx := mx_val «end» e
        have hdel := L.del_abs free s
        have hsub : Sub (L.abs (L.del free s)) (L.abs free) := by
          rw [hdel]; exact sub_update_none _ _
        obtain ⟨f₂, h₂, hl, hle, hap₂, hbel₂, hnone₂, hcov₂⟩ :=
          note_free_loop_spec L s (cnt (L.abs (L.del free s)) s.val (2 ^ 64) + 1) (L.del free s)
            (mx «end» e) (by omega) (apart_sub hsub hap)
            (fun k ek hk hks => by
              have hk' := hsub k ek hk
              exact hap.2 k ek s.val e.val hk' hH hks)
            (by rw [hmx]; split <;> omega)
        obtain ⟨happ, hcovp⟩ := finish s f₂ h₂ hap₂
          (by rw [hmx] at hle; split at hle <;> omega) hbel₂ hnone₂
        refine ⟨L.put f₂ s h₂ (), ?_, happ, ?_, hout⟩
        · unfold room.note_free
          simp [hse, hi, hbw, massert, L.findBelow_eq, hB, he, max_eq, L.del_eq, hl, L.put_eq]
        · intro p
          rw [hcovp p, hcov₂ p, covered_remove hH p, ← hdel]
          have hm : (s.val ≤ p ∧ p < (mx «end» e).val) ↔
              (s.val ≤ p ∧ p < e.val) ∨ (start.val ≤ p ∧ p < «end».val) := by
            rw [hmx]; split <;> omega
          rw [hm]
          exact or_assoc.symm
      · -- `[s, e)` ends before `start`: `[start, end)` from `start`.
        obtain ⟨f₂, h₂, hl, hle, hap₂, hbel₂, hnone₂, hcov₂⟩ :=
          note_free_loop_spec L start (cnt (L.abs free) start.val (2 ^ 64) + 1) free «end»
            (by omega) hap
            (fun k ek hk hks => by
              rcases Nat.lt_trichotomy k s.val with hlt | heq | hgt
              · have := hap.2 k ek s.val e.val hk hH hlt
                omega
              · subst heq
                have := holds_unique hk hH
                omega
              · exact absurd hk (not_holds_of_none (hgap k hgt (by omega))))
            (by omega)
        obtain ⟨happ, hcovp⟩ := finish start f₂ h₂ hap₂ (by omega) hbel₂ hnone₂
        refine ⟨L.put f₂ start h₂ (), ?_, happ, fun p => by rw [hcovp p, hcov₂ p], hout⟩
        unfold room.note_free
        simp [hse, hi, hbw, massert, L.findBelow_eq, hB, he, hl, L.put_eq]

/-! ## `note_taken` -/

theorem note_taken_loop_false (free : I) (start «end» : Std.U64) :
    room.note_taken_loop inst free start «end» false = ok free := by
  unfold room.note_taken_loop
  simp

/-- What `note_taken`'s loop keeps: every free range starting in
`[start, end)` is cut back to its part past `end`, and nothing outside
the range changes. -/
theorem note_taken_loop_spec (L : Lawful inst) (start «end» : Std.U64) :
    ∀ (n : Nat) (free : I),
    cnt (L.abs free) start.val «end».val < n →
    Apart (L.abs free) →
    (∀ s e, Holds (L.abs free) s e → s < start.val → e ≤ start.val) →
    ∃ free', room.note_taken_loop inst free start «end» true = ok free' ∧
      Apart (L.abs free') ∧
      (∀ s e, Holds (L.abs free') s e → s < start.val → e ≤ start.val) ∧
      (∀ k, start.val ≤ k → k < «end».val → L.abs free' k = none) ∧
      (∀ p, ¬ (start.val ≤ p ∧ p < «end».val) →
        (Covered (L.abs free') p ↔ Covered (L.abs free) p)) := by
  intro n
  induction n with
  | zero => intro free h; exact absurd h (Nat.not_lt_zero _)
  | succ n ih =>
    intro free hn hap hbel
    have ha := L.findAbove_is free start
    have stop : (∀ k, start.val ≤ k → k < «end».val → L.abs free k = none) →
        room.note_taken_loop inst free start «end» true = ok free →
        ∃ free', room.note_taken_loop inst free start «end» true = ok free' ∧
          Apart (L.abs free') ∧
          (∀ s e, Holds (L.abs free') s e → s < start.val → e ≤ start.val) ∧
          (∀ k, start.val ≤ k → k < «end».val → L.abs free' k = none) ∧
          (∀ p, ¬ (start.val ≤ p ∧ p < «end».val) →
            (Covered (L.abs free') p ↔ Covered (L.abs free) p)) := by
      intro hnone heq
      exact ⟨free, heq, hap, hbel, hnone, fun p _ => Iff.rfl⟩
    rcases hA : L.findAbove free start with _ | ⟨s, e⟩
    · rw [hA] at ha
      simp only [AboveIs] at ha
      apply stop (fun k hk _ => ha k hk)
      conv_lhs => unfold room.note_taken_loop
      simp [L.findAbove_eq, hA, note_taken_loop_false]
    · rw [hA] at ha
      simp only [AboveIs] at ha
      obtain ⟨hls, hH, hgap⟩ := ha
      by_cases hse : s.val < «end».val
      · have hlt := hap.1 _ _ hH
        have hdel := L.del_abs free s
        have hsub : Sub (L.abs (L.del free s)) (L.abs free) := by
          rw [hdel]; exact sub_update_none _ _
        have hcnt₁ : cnt (L.abs (L.del free s)) start.val «end».val <
            cnt (L.abs free) start.val «end».val := by
          rw [hdel]
          exact cnt_remove (L.abs free) start.val «end».val s.val (holds_isSome hH) hls hse
        -- The entries after `s` start at or past `e`.
        have hafter : ∀ k ek, Holds (L.abs free) k ek → s.val < k → e.val ≤ k :=
          fun k ek hk hsk => hap.2 s.val e.val k ek hH hk hsk
        by_cases hee : «end».val < e.val
        · -- `[end, e)` is kept.
          have hstep : room.note_taken_loop inst free start «end» true =
              room.note_taken_loop inst (L.put (L.del free s) «end» e ()) start «end» true := by
            conv_lhs => unfold room.note_taken_loop
            simp [L.findAbove_eq, hA, hse, hee, L.del_eq, L.put_eq]
          have hput := L.put_abs (L.del free s) «end» e ()
          have hfree_end : L.abs (L.del free s) «end».val = none := by
            rw [hdel, Function.update_apply]
            split
            · rfl
            · by_contra hc
              obtain ⟨⟨ek, v⟩, hv⟩ := Option.ne_none_iff_exists'.mp hc
              have := hafter «end».val ek ⟨v, hv⟩ (by omega)
              omega
          have hap₂ : Apart (L.abs (L.put (L.del free s) «end» e ())) := by
            rw [hput]
            refine apart_put () (apart_sub hsub hap) hee ?_ ?_
            · intro k ek hk hke
              have hk' := hsub k ek hk
              have hks : k ≠ s.val := by
                intro h; subst h; rw [hdel] at hk
                exact absurd hk (not_holds_of_none (by simp))
              rcases Nat.lt_or_gt_of_ne hks with hlt' | hgt'
              · have := hap.2 k ek s.val e.val hk' hH hlt'
                omega
              · have := hafter k ek hk' hgt'
                omega
            · intro k ek hk hke
              exact hafter k ek (hsub k ek hk) (by omega)
          have hcnt₂ : cnt (L.abs (L.put (L.del free s) «end» e ())) start.val «end».val < n := by
            rw [hput, cnt_update_out _ _ _ _ _ (by omega)]
            omega
          obtain ⟨f', heq, hap', hbel', hnone', hcov'⟩ :=
            ih (L.put (L.del free s) «end» e ()) hcnt₂ hap₂
              (fun k ek hk hks => by
                rw [hput] at hk
                rcases (holds_update _ _ _ _ _).mp hk with ⟨hk', -⟩ | ⟨_, hk'⟩
                · omega
                · exact hbel k ek (hsub k ek hk') hks)
          refine ⟨f', by rw [hstep, heq], hap', hbel', hnone', ?_⟩
          intro p hp
          rw [hcov' p hp, hput, covered_put_fresh () hfree_end p, covered_remove hH p, ← hdel]
          constructor
          · rintro (h | ⟨h₁, h₂⟩)
            · exact Or.inl h
            · exact Or.inr ⟨by omega, h₂⟩
          · rintro (h | ⟨h₁, h₂⟩)
            · exact Or.inl h
            · exact Or.inr ⟨by omega, h₂⟩
        · -- `[s, e)` ends by `end`: it goes.
          have hstep : room.note_taken_loop inst free start «end» true =
              room.note_taken_loop inst (L.del free s) start «end» true := by
            conv_lhs => unfold room.note_taken_loop
            simp [L.findAbove_eq, hA, hse, hee, L.del_eq]
          obtain ⟨f', heq, hap', hbel', hnone', hcov'⟩ :=
            ih (L.del free s) (by omega) (apart_sub hsub hap)
              (fun k ek hk hks => hbel k ek (hsub k ek hk) hks)
          refine ⟨f', by rw [hstep, heq], hap', hbel', hnone', ?_⟩
          intro p hp
          rw [hcov' p hp, covered_remove hH p, ← hdel]
          constructor
          · exact Or.inl
          · rintro (h | ⟨h₁, h₂⟩)
            · exact h
            · omega
      · apply stop (fun k hk hke => hgap k hk (by omega))
        conv_lhs => unfold room.note_taken_loop
        simp [L.findAbove_eq, hA, hse, note_taken_loop_false]

/-- Nothing in `[start, end)` is covered by entries none of which starts
in it and none of which, starting below it, reaches it. -/
theorem uncovered_range {f : Nat → Option (Nat × Unit)} {start «end» p : Nat}
    (hbel : ∀ s e, Holds f s e → s < start → e ≤ start)
    (hnone : ∀ k, start ≤ k → k < «end» → f k = none)
    (hp : start ≤ p ∧ p < «end») : ¬ Covered f p := by
  rintro ⟨k, ek, hk, h₁, h₂⟩
  by_cases hks : k < start
  · have := hbel k ek hk hks
    omega
  · exact not_holds_of_none (hnone k (by omega) (by omega)) hk

/-- `note_taken` takes `[start, end)` away from the free space, and keeps
its ranges apart. -/
theorem note_taken_spec (L : Lawful inst) (free : I) (start «end» : Std.U64)
    (hap : Apart (L.abs free)) :
    ∃ free', room.note_taken inst free start «end» = ok free' ∧ Apart (L.abs free') ∧
      ∀ p, Covered (L.abs free') p ↔
        Covered (L.abs free) p ∧ ¬ (start.val ≤ p ∧ p < «end».val) := by
  by_cases hse : «end».val ≤ start.val
  · refine ⟨free, by unfold room.note_taken; simp [hse], hap, ?_⟩
    intro p
    constructor
    · intro h; exact ⟨h, by omega⟩
    · exact fun h => h.1
  · -- The loop, from what the first edit leaves, gives the result.
    have finish : ∀ free₁ : I,
        room.note_taken inst free start «end» =
          room.note_taken_loop inst free₁ start «end» true →
        Apart (L.abs free₁) →
        (∀ s e, Holds (L.abs free₁) s e → s < start.val → e ≤ start.val) →
        (∀ p, ¬ (start.val ≤ p ∧ p < «end».val) →
          (Covered (L.abs free₁) p ↔ Covered (L.abs free) p)) →
        ∃ free', room.note_taken inst free start «end» = ok free' ∧ Apart (L.abs free') ∧
          ∀ p, Covered (L.abs free') p ↔
            Covered (L.abs free) p ∧ ¬ (start.val ≤ p ∧ p < «end».val) := by
      intro free₁ hfirst hap₁ hbel₁ hcov₁
      obtain ⟨f', heq, hap', hbel', hnone', hcov'⟩ :=
        note_taken_loop_spec L start «end» (cnt (L.abs free₁) start.val «end».val + 1) free₁
          (by omega) hap₁ hbel₁
      refine ⟨f', by rw [hfirst, heq], hap', ?_⟩
      intro p
      by_cases hp : start.val ≤ p ∧ p < «end».val
      · exact ⟨fun h => absurd h (uncovered_range hbel' hnone' hp), fun h => absurd hp h.2⟩
      · rw [hcov' p hp, hcov₁ p hp]
        exact ⟨fun h => ⟨h, hp⟩, fun h => h.1⟩
    obtain ⟨r, hr, hrs⟩ := below_spec L free start
    rcases r with _ | ⟨s, e⟩
    · simp only [StrictBelowIs] at hrs
      apply finish free _ hap
        (fun k ek hk hks => absurd hk (not_holds_of_none (hrs k hks))) (fun p _ => Iff.rfl)
      unfold room.note_taken
      simp [hse, hr]
    · simp only [StrictBelowIs] at hrs
      obtain ⟨hss, hH, hgap⟩ := hrs
      have hlt := hap.1 _ _ hH
      -- Entries below `start` other than `s` end by `s`.
      have hbelow_s : ∀ k ek, Holds (L.abs free) k ek → k < start.val → k ≠ s.val → ek ≤ s.val := by
        intro k ek hk hks hne
        rcases Nat.lt_or_gt_of_ne hne with h | h
        · exact hap.2 k ek s.val e.val hk hH h
        · exact absurd hk (not_holds_of_none (hgap k h hks))
      have hafter : ∀ k ek, Holds (L.abs free) k ek → s.val < k → e.val ≤ k :=
        fun k ek hk hsk => hap.2 s.val e.val k ek hH hk hsk
      by_cases hcross : start.val < e.val
      · -- `[s, e)` reaches into the range: cut back to `[s, start)`,
        -- and `[end, e)` kept.
        have hse₁ := L.setEnd_abs free s start
        obtain ⟨⟨⟩, hv⟩ := hH
        rw [hv] at hse₁
        simp only [Option.map_some] at hse₁
        -- After the cut, as `update (update f s none) s ...`.
        have hcut : L.abs (L.setEnd free s start) =
            Function.update (Function.update (L.abs free) s.val none) s.val (some (start.val, ())) := by
          rw [hse₁, Function.update_idem]
        have hH : Holds (L.abs free) s.val e.val := ⟨(), hv⟩
        have hap₁ : Apart (L.abs (L.setEnd free s start)) := by
          rw [hse₁]
          refine apart_put () hap (by omega) ?_ ?_
          · intro k ek hk hks
            exact hap.2 k ek s.val e.val hk hH hks
          · intro k ek hk hks
            have := hafter k ek hk hks
            omega
        have hbel₁ : ∀ k ek, Holds (L.abs (L.setEnd free s start)) k ek → k < start.val →
            ek ≤ start.val := by
          intro k ek hk hks
          rw [hse₁] at hk
          rcases (holds_update _ _ _ _ _).mp hk with ⟨hk', v', hv'⟩ | ⟨hne, hk'⟩
          · simp at hv'
            omega
          · have := hbelow_s k ek hk' hks hne
            omega
        have hcov₁ : ∀ p, ¬ (start.val ≤ p ∧ p < «end».val) →
            (Covered (L.abs (L.setEnd free s start)) p ↔
              Covered (Function.update (L.abs free) s.val none) p ∨ (s.val ≤ p ∧ p < start.val)) := by
          intro p _
          rw [hcut]
          exact covered_put_fresh () (by simp) p
        by_cases hee : «end».val < e.val
        · have hput := L.put_abs (L.setEnd free s start) «end» e ()
          have hfree_end : L.abs (L.setEnd free s start) «end».val = none := by
            rw [hse₁, Function.update_apply]
            split
            · omega
            · by_contra hc
              obtain ⟨⟨ek, v'⟩, hv'⟩ := Option.ne_none_iff_exists'.mp hc
              have := hafter «end».val ek ⟨v', hv'⟩ (by omega)
              omega
          apply finish (L.put (L.setEnd free s start) «end» e ())
          · unfold room.note_taken
            simp [hse, hr, hcross, hee, L.setEnd_eq, L.put_eq]
          · rw [hput]
            refine apart_put () hap₁ hee ?_ ?_
            · intro k ek hk hke
              rw [hse₁] at hk
              rcases (holds_update _ _ _ _ _).mp hk with ⟨hk', v', hv'⟩ | ⟨hne, hk'⟩
              · simp at hv'
                omega
              · rcases Nat.lt_or_gt_of_ne hne with h | h
                · have := hap.2 k ek s.val e.val hk' hH h
                  omega
                · have := hafter k ek hk' h
                  omega
            · intro k ek hk hke
              rw [hse₁] at hk
              rcases (holds_update _ _ _ _ _).mp hk with ⟨hk', v', hv'⟩ | ⟨hne, hk'⟩
              · omega
              · exact hafter k ek hk' (by omega)
          · intro k ek hk hks
            rw [hput] at hk
            rcases (holds_update _ _ _ _ _).mp hk with ⟨hk', -⟩ | ⟨_, hk'⟩
            · omega
            · exact hbel₁ k ek hk' hks
          · intro p hp
            rw [hput, covered_put_fresh () hfree_end p, hcov₁ p hp, covered_remove hH p]
            constructor
            · rintro ((h | ⟨h₁, h₂⟩) | ⟨h₁, h₂⟩)
              · exact Or.inl h
              · exact Or.inr ⟨h₁, by omega⟩
              · exact Or.inr ⟨by omega, h₂⟩
            · rintro (h | ⟨h₁, h₂⟩)
              · exact Or.inl (Or.inl h)
              · by_cases hp' : p < start.val
                · exact Or.inl (Or.inr ⟨h₁, hp'⟩)
                · exact Or.inr ⟨by omega, h₂⟩
        · apply finish (L.setEnd free s start)
          · unfold room.note_taken
            simp [hse, hr, hcross, hee, L.setEnd_eq]
          · exact hap₁
          · exact hbel₁
          · intro p hp
            rw [hcov₁ p hp, covered_remove hH p]
            constructor
            · rintro (h | ⟨h₁, h₂⟩)
              · exact Or.inl h
              · exact Or.inr ⟨h₁, by omega⟩
            · rintro (h | ⟨h₁, h₂⟩)
              · exact Or.inl h
              · by_cases hp' : p < start.val
                · exact Or.inr ⟨h₁, hp'⟩
                · omega
      · -- `[s, e)` ends by `start`: the loop alone.
        apply finish free _ hap
          (fun k ek hk hks => by
            by_cases hne : k = s.val
            · subst hne
              have := holds_unique hk hH
              omega
            · have := hbelow_s k ek hk hks hne
              omega)
          (fun p _ => Iff.rfl)
        unfold room.note_taken
        simp [hse, hr, hcross]

/-! ## Places -/

/-- `range_from` answers a free range that holds `at` or lies above it. -/
theorem range_from_spec (L : Lawful inst) (free : I) (hap : Apart (L.abs free)) (a : Std.U64) :
    ∃ r, room.range_from inst free a = ok r ∧
      ∀ s e, r = some (s, e) → Holds (L.abs free) s.val e.val ∧ a.val < e.val := by
  have above : ∀ s e, L.findAbove free a = some (s, e) →
      Holds (L.abs free) s.val e.val ∧ a.val < e.val := by
    intro s e h
    have ha := L.findAbove_is free a
    rw [h] at ha
    simp only [AboveIs] at ha
    obtain ⟨h₁, h₂, -⟩ := ha
    exact ⟨h₂, Nat.lt_of_le_of_lt h₁ (hap.1 _ _ h₂)⟩
  rcases hB : L.findBelow free a with _ | ⟨s, e⟩
  · exact ⟨L.findAbove free a, by unfold room.range_from; simp [L.findBelow_eq, hB, L.findAbove_eq],
      above⟩
  · by_cases he : a.val < e.val
    · refine ⟨some (s, e), by unfold room.range_from; simp [L.findBelow_eq, hB, he], ?_⟩
      intro s' e' h
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨h₁, h₂⟩ := h
      subst h₁
      subst h₂
      have hb := L.findBelow_is free a
      rw [hB] at hb
      simp only [BelowIs] at hb
      exact ⟨hb.2.1, he⟩
    · exact ⟨L.findAbove free a,
        by unfold room.range_from; simp [L.findBelow_eq, hB, he, L.findAbove_eq], above⟩

/-- `fit`'s place, if any, is on an `align` boundary at or above `from`
and `s`, with `len` bytes to `e`. -/
theorem fit_spec (s e «from» len align : Std.U64) (h : 0 < align.val) :
    ∃ r, room.fit s e «from» len align = ok r ∧
      ∀ x, r = some x → «from».val ≤ x.val ∧ s.val ≤ x.val ∧ x.val % align.val = 0 ∧
        x.val + len.val ≤ e.val := by
  obtain ⟨r, hr, hrp⟩ := align_up_spec (mx s «from») align h
  have hmx := mx_val s «from»
  have hlen := u64_lt len
  rcases r with _ | x
  · exact ⟨none, by unfold room.fit; simp [max_eq, hr], by simp⟩
  · obtain ⟨hx₁, hx₂⟩ := hrp x rfl
    obtain ⟨i, hi, hiv⟩ := sub_ok core.num.U64.MAX len (by rw [U64_MAX_val]; have := u64_lt len; omega)
    rw [U64_MAX_val] at hiv
    by_cases hle : x.val ≤ i.val
    · obtain ⟨j, hj, hjv⟩ := add_ok x len (by omega)
      by_cases hfit : j.val ≤ e.val
      · refine ⟨some x, by unfold room.fit; simp [max_eq, hr, hi, hle, hj, hfit], ?_⟩
        intro y hy
        simp at hy
        subst hy
        rw [hmx] at hx₁
        refine ⟨?_, ?_, hx₂, by omega⟩ <;> (split at hx₁ <;> omega)
      · exact ⟨none, by unfold room.fit; simp [max_eq, hr, hi, hle, hj, hfit], by simp⟩
    · exact ⟨none, by unfold room.fit; simp [max_eq, hr, hi, hle], by simp⟩

/-- A place of `len` bytes on an `align` boundary at or above `from`,
inside the free range `[s, e)` of `f`. -/
def FitIn (f : Nat → Option (Nat × Unit)) («from» len align a s e : Nat) : Prop :=
  «from» ≤ a ∧ a % align = 0 ∧ Holds f s e ∧ s ≤ a ∧ a + len ≤ e

theorem first_fit_loop_false (free : I) (len align cursor : Std.U64)
    (found : Option (Std.U64 × Std.U64 × Std.U64)) :
    room.first_fit_loop inst free len align cursor found false = ok found := by
  unfold room.first_fit_loop
  simp

theorem first_fit_loop_spec (L : Lawful inst) (free : I) (hap : Apart (L.abs free))
    (len align «from» : Std.U64) (halign : 0 < align.val) :
    ∀ (n : Nat) (cursor : Std.U64) (found : Option (Std.U64 × Std.U64 × Std.U64)),
    2 ^ 64 - cursor.val < n → «from».val ≤ cursor.val →
    (∀ a s e, found = some (a, s, e) →
      FitIn (L.abs free) «from».val len.val align.val a.val s.val e.val) →
    ∃ r, room.first_fit_loop inst free len align cursor found true = ok r ∧
      ∀ a s e, r = some (a, s, e) →
        FitIn (L.abs free) «from».val len.val align.val a.val s.val e.val := by
  intro n
  induction n with
  | zero => intro cursor found h; exact absurd h (Nat.not_lt_zero _)
  | succ n ih =>
    intro cursor found hn hfrom hfound
    obtain ⟨r, hr, hrp⟩ := range_from_spec L free hap cursor
    rcases r with _ | ⟨s, e⟩
    · refine ⟨found, ?_, hfound⟩
      unfold room.first_fit_loop
      simp [hr, first_fit_loop_false]
    · obtain ⟨hH, hce⟩ := hrp s e rfl
      obtain ⟨q, hq, hqp⟩ := fit_spec s e cursor len align halign
      rcases q with _ | x
      · obtain ⟨r', hr', hr'p⟩ := ih e found (by have := u64_lt e; omega) (by omega) hfound
        refine ⟨r', ?_, hr'p⟩
        rw [← hr']
        conv_lhs => unfold room.first_fit_loop
        simp [hr, hq]
      · obtain ⟨h₁, h₂, h₃, h₄⟩ := hqp x rfl
        refine ⟨some (x, s, e), ?_, ?_⟩
        · unfold room.first_fit_loop
          simp [hr, hq, first_fit_loop_false]
        · intro a s' e' h
          simp only [Option.some.injEq, Prod.mk.injEq] at h
          obtain ⟨ha, hs, he⟩ := h
          subst ha
          subst hs
          subst he
          exact ⟨by omega, h₃, hH, h₂, h₄⟩

/-- `first_fit`'s place, if any, is free: on an `align` boundary at or
above `from`, inside one free range. -/
theorem first_fit_spec (L : Lawful inst) (free : I) (hap : Apart (L.abs free))
    («from» len align : Std.U64) (halign : 0 < align.val) :
    ∃ r, room.first_fit inst free «from» len align = ok r ∧
      ∀ a s e, r = some (a, s, e) →
        FitIn (L.abs free) «from».val len.val align.val a.val s.val e.val := by
  obtain ⟨r, hr, hrp⟩ := first_fit_loop_spec L free hap len align «from» halign
    (2 ^ 64 - «from».val + 1) «from» none (by omega) (le_refl _) (by simp)
  exact ⟨r, by unfold room.first_fit; exact hr, hrp⟩

/-- A place `take` takes is free before, on an `align` boundary at or
above `floor`, and no longer free after; the free ranges stay apart. -/
theorem take_spec (L : Lawful inst) (free : I) (hap : Apart (L.abs free))
    (hint floor len align : Std.U64) (halign : 0 < align.val) :
    ∃ r free', room.take inst free hint floor len align = ok (r, free') ∧
      match r with
      | none => free' = free
      | some a =>
        floor.val ≤ a.val ∧ a.val % align.val = 0 ∧
        (∀ p, a.val ≤ p → p < a.val + len.val → Covered (L.abs free) p) ∧
        Apart (L.abs free') ∧
        ∀ p, Covered (L.abs free') p ↔
          Covered (L.abs free) p ∧ ¬ (a.val ≤ p ∧ p < a.val + len.val) := by
  have hmx := mx_val hint floor
  -- What the place found from `from` (at or above `floor`) gives.
  have taken : ∀ («from» a s e : Std.U64), floor.val ≤ «from».val →
      FitIn (L.abs free) «from».val len.val align.val a.val s.val e.val →
      ∃ (j : Std.U64) (free' : I), a + len = ok j ∧ room.note_taken inst free a j = ok free' ∧
        floor.val ≤ a.val ∧ a.val % align.val = 0 ∧
        (∀ p, a.val ≤ p → p < a.val + len.val → Covered (L.abs free) p) ∧
        Apart (L.abs free') ∧
        ∀ p, Covered (L.abs free') p ↔
          Covered (L.abs free) p ∧ ¬ (a.val ≤ p ∧ p < a.val + len.val) := by
    intro «from» a s e hf hfit
    obtain ⟨h₁, h₂, h₃, h₄, h₅⟩ := hfit
    obtain ⟨j, hj, hjv⟩ := add_ok a len (by have := u64_lt e; omega)
    obtain ⟨f', hf', hap', hcov'⟩ := note_taken_spec L free a j hap
    refine ⟨j, f', hj, hf', by omega, h₂, ?_, hap', ?_⟩
    · intro p hp₁ hp₂
      exact ⟨s.val, e.val, h₃, by omega, by omega⟩
    · intro p
      rw [hcov' p, hjv]
  obtain ⟨r₁, hr₁, hr₁p⟩ := first_fit_spec L free hap (mx hint floor) len align halign
  rcases r₁ with _ | ⟨a, s, e⟩
  · obtain ⟨r₂, hr₂, hr₂p⟩ := first_fit_spec L free hap floor len align halign
    rcases r₂ with _ | ⟨a, s, e⟩
    · refine ⟨none, free, ?_, rfl⟩
      unfold room.take
      simp [max_eq, hr₁, hr₂]
    · obtain ⟨j, f', hj, hf', h⟩ := taken floor a s e (le_refl _) (hr₂p a s e rfl)
      refine ⟨some a, f', ?_, h⟩
      unfold room.take
      simp [max_eq, hr₁, hr₂, hj, hf']
  · obtain ⟨j, f', hj, hf', h⟩ := taken (mx hint floor) a s e (by rw [hmx]; split <;> omega)
      (hr₁p a s e rfl)
    refine ⟨some a, f', ?_, h⟩
    unfold room.take
    simp [max_eq, hr₁, hj, hf']

/-- The free ranges lie outside the host's window. -/
def OutsideWindow (f : Nat → Option (Nat × Unit)) : Prop :=
  ∀ p, Covered f p → p < room.TOP.val ∨ room.HOST_END.val ≤ p

/-- A place taken from free ranges outside the host's window is outside it,
and so are the free ranges left. A later place, taken from what is left,
overlaps none taken before. -/
theorem take_outside_window (L : Lawful inst) (free : I) (hap : Apart (L.abs free))
    (hout : OutsideWindow (L.abs free)) (hint floor len align : Std.U64) (halign : 0 < align.val) :
    ∃ r free', room.take inst free hint floor len align = ok (r, free') ∧
      OutsideWindow (L.abs free') ∧ Apart (L.abs free') ∧
      match r with
      | none => True
      | some a =>
        (∀ p, a.val ≤ p → p < a.val + len.val → p < room.TOP.val ∨ room.HOST_END.val ≤ p) ∧
        ∀ p, a.val ≤ p → p < a.val + len.val → ¬ Covered (L.abs free') p := by
  obtain ⟨r, f', ht, hp⟩ := take_spec L free hap hint floor len align halign
  refine ⟨r, f', ht, ?_⟩
  rcases r with _ | a
  · simp only at hp
    subst hp
    exact ⟨hout, hap, trivial⟩
  · obtain ⟨-, -, hin, hap', hcov⟩ := hp
    refine ⟨fun p hc => hout p ((hcov p).mp hc).1, hap', ?_, ?_⟩
    · intro p h₁ h₂
      exact hout p (hin p h₁ h₂)
    · intro p h₁ h₂ hc
      exact ((hcov p).mp hc).2 ⟨h₁, h₂⟩

/-- The free ranges stay outside the host's window, whatever range is given
back: one reaching into it is refused (`note_free`'s check panics). -/
theorem note_free_outside_window (L : Lawful inst) (free : I) (hap : Apart (L.abs free))
    (hout : OutsideWindow (L.abs free)) (start «end» : Std.U64) :
    (start.val < «end».val ∧ start.val < room.HOST_END.val ∧ room.TOP.val < «end».val ∧
      room.note_free inst free start «end» = fail .assertionFailure) ∨
    ∃ free', room.note_free inst free start «end» = ok free' ∧ Apart (L.abs free') ∧
      OutsideWindow (L.abs free') := by
  rcases note_free_spec L free start «end» hap with hbad | ⟨f', hf', hap', hcov, hrange⟩
  · exact Or.inl hbad
  · refine Or.inr ⟨f', hf', hap', ?_⟩
    intro p hc
    rcases (hcov p).mp hc with h | ⟨h₁, h₂⟩
    · exact hout p h
    · exact hrange p h₁ h₂

/-! ## Letting a range go -/

/-- Page `p` is in the part `q`. -/
def InPart (q : Std.U64 × Std.U64) (p : Nat) : Prop := q.1.val ≤ p ∧ p < q.2.val

/-- `split_unmap`'s parts cover `[host, end)` and nothing else; those that
go back to the room are inside `[floor, ceiling)` and outside the host's
window, and the rest is not of the room. -/
theorem split_unmap_spec (host «end» floor ceiling : Std.U64) :
    ∃ u, room.split_unmap host «end» floor ceiling = ok u ∧ ∀ p,
      ((host.val ≤ p ∧ p < «end».val) ↔ ∃ q ∈ u.room.val ++ u.rest.val, InPart q p) ∧
      (∀ q ∈ u.room.val, InPart q p →
        floor.val ≤ p ∧ p < ceiling.val ∧ (p < room.TOP.val ∨ room.HOST_END.val ≤ p)) ∧
      (∀ q ∈ u.rest.val, InPart q p →
        ¬ (floor.val ≤ p ∧ p < ceiling.val ∧ (p < room.TOP.val ∨ room.HOST_END.val ≤ p))) := by
  have hz : (0#u64 : Std.U64).val = 0 := by decide
  have hT : room.TOP.val = 1103806595072 := by unfold room.TOP; decide
  have hH : room.HOST_END.val = 4398046527488 := by unfold room.HOST_END; decide
  obtain ⟨l₁, l₂, l₃⟩ := mx_facts host floor
  obtain ⟨h₁, h₂, h₃⟩ := mn_facts «end» ceiling
  obtain ⟨t₁, t₂, t₃⟩ := mn_facts (mn «end» ceiling) room.TOP
  obtain ⟨e₁, e₂, e₃⟩ := mx_facts (mx host floor) room.HOST_END
  rw [hT] at t₂ t₃
  rw [hH] at e₂ e₃
  unfold room.split_unmap
  simp only [max_eq, min_eq, bind_ok]
  generalize mx host floor = lo at *
  generalize mn «end» ceiling = hi at *
  generalize mn hi room.TOP = be at *
  generalize mx lo room.HOST_END = ast at *
  split_ifs <;> simp only [bind_ok, ok.injEq, exists_eq_left'] <;> (try split_ifs) <;>
    (try simp only [bind_ok, ok.injEq, exists_eq_left']) <;> (try split_ifs) <;>
    (try simp only [bind_ok, ok.injEq, exists_eq_left']) <;> (try split_ifs) <;>
    (try simp only [bind_ok, ok.injEq, exists_eq_left']) <;>
    (intro p
     simp only [Array.make_val, List.cons_append, List.nil_append, List.mem_cons,
       List.not_mem_nil, or_false, forall_eq_or_imp, forall_eq, exists_eq_or_imp, exists_eq_left,
       InPart, hT, hH, hz] at *
     try simp only [UScalar.lt_equiv, UScalar.le_equiv, gt_iff_lt, decide_eq_true_eq,
       Bool.and_eq_true, Bool.not_eq_true, decide_eq_false_iff_not, not_lt] at *
     try (refine ⟨?_, ?_, ?_⟩ <;> omega))
end fwe_addrspace

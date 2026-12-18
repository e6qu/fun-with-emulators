import Fwe.Pageprot.Funs
/-!
# A host page of four 4 KiB parts never allows what a part refuses

Of `crates/pageprot`, translated by Aeneas (`Funs.lean`, made by
`tools/gen-lean.sh`). Each function is first shown to compute a plain Lean
definition (`hostP`, `wr`, `mixedP`, `splitP`, `pageP`), and never to fail
(a step that fails in the translation is a panic of the Rust). Then:

- `page_prot_sound`: the host page's protection allows nothing that one
  of its parts' does not (an unmapped part allows nothing);
- `page_prot_uniform`: a page whose parts are mapped alike has their
  protection;
- `exclusive_mark_only_split`: the mark an exclusive store leaves changes
  the protection only of a page of read-only and writable parts;
- `exclusive_spec`: a page `exclusive` marks was readable on the host and
  is inaccessible once marked, so the host and fwe agree on it.
-/
open Aeneas Aeneas.Std Result
namespace fwe_pageprot

/-- The host's protection for a part, as a number: readable (1) where the
part can be read, written or run, and writable (2) too where it can be
written; nothing for an unmapped part. -/
def hostP : Option Std.U64 → Nat
  | none => 0
  | some p => (if p.val &&& 7 = 0 then 0 else 1) ||| (if p.val &&& 2 = 0 then 0 else 2)

/-- A part is writable on the host. -/
def wr (p : Option Std.U64) : Bool := decide (hostP p &&& 2 ≠ 0)

/-- Some part is mapped otherwise than the first. -/
def mixedP (x0 x1 x2 x3 : Option Std.U64) : Bool := !(decide (x1 = x0) && decide (x2 = x0) && decide (x3 = x0))

/-- The parts are of read-only and writable ones. -/
def splitP (x0 x1 x2 x3 : Option Std.U64) : Bool :=
  (wr x0 || wr x1 || wr x2 || wr x3) && !(wr x0 && wr x1 && wr x2 && wr x3)

/-- The host page's protection. -/
def pageP (x0 x1 x2 x3 : Option Std.U64) (e : Bool) : Nat :=
  if !mixedP x0 x1 x2 x3 then hostP x0
  else if e && splitP x0 x1 x2 x3 then 0
  else hostP x0 &&& hostP x1 &&& hostP x2 &&& hostP x3

/- Closes a goal of this file's specs: the scalars' values and the
constants unfolded, then Lean's and Aeneas's automation. -/
set_option hygiene false in
macro "pp_close" : tactic => `(tactic| first
  | (simp_all [hostP, wr, mixedP, splitP, pageP, lift, global_simps, UScalar.eq_equiv,
      UScalar.val_and, UScalar.val_or, bne_iff_ne, WP.spec_ok, bind_tc_ok]; done)
  | agrind
  | grind
  | (simp [*] at *; agrind)
  | (simp_all [hostP, wr, mixedP, splitP, pageP, global_simps]; tauto))

/-- A writable part is readable: bit 1 of the protections lies in 7. -/
theorem and_two_of_and_seven (x : Nat) (h : x &&& 7 = 0) : x &&& 2 = 0 := by
  have e : (2 : Nat) = 7 &&& 2 := by decide
  rw [e, ← Nat.land_assoc, h]
  simp

/-- A part's host protection is none, readable, or readable and writable. -/
theorem hostP_cases (p : Option Std.U64) : hostP p = 0 ∨ hostP p = 1 ∨ hostP p = 3 := by
  cases p with
  | none => simp [hostP]
  | some p =>
    simp only [hostP]
    by_cases h7 : p.val &&& 7 = 0
    · have h2 := and_two_of_and_seven p.val h7
      simp [h7, h2]
    · by_cases h2 : p.val &&& 2 = 0
      · simp [h7, h2]
      · simp [h7, h2]

@[step]
theorem host_prot_spec (p : Option Std.U64) : host_prot p ⦃ h => h.val = hostP p ⦄ := by
  unfold host_prot
  split
  · simp [hostP]
  · rename_i q
    by_cases c7 : q.val &&& 7 = 0
    · have c2 := and_two_of_and_seven q.val c7
      simp [lift, bind_ok, global_simps, hostP, c7, c2, UScalar.eq_equiv, UScalar.val_and,
        UScalar.val_or]
    · by_cases c2 : q.val &&& 2 = 0
      · simp [lift, bind_ok, global_simps, hostP, c7, c2, UScalar.eq_equiv, UScalar.val_and,
          UScalar.val_or]
      · simp [lift, bind_ok, global_simps, hostP, c7, c2, UScalar.eq_equiv, UScalar.val_and,
          UScalar.val_or]

@[step]
theorem writable_spec (p : Option Std.U64) : writable p ⦃ x1 => x1 = wr p ⦄ := by
  unfold writable
  apply WP.spec_bind (host_prot_spec p)
  intro i hi
  simp only [lift, bind_ok, WP.spec_ok, global_simps]
  rw [wr]
  by_cases hz : hostP p &&& 2 = 0
  · have hb : (i &&& 2#u32 != 0#u32) = false := by
      simp [UScalar.eq_equiv, UScalar.val_and, hi, hz]
    rw [hb]
    simp [hz]
  · have hb : (i &&& 2#u32 != 0#u32) = true := by
      simp [UScalar.eq_equiv, UScalar.val_and, hi, hz]
    rw [hb]
    simp [hz]

/-- A computation whose every end is `v`, and that neither fails (an
effect, of which failing is one) nor runs forever, is `ok v`. -/
theorem eq_ok_of_spec {α : Type} {m : Result α} {v : α} (h : m ⦃ x => x = v ⦄) : m = ok v := by
  cases m
  · rw [WP.spec_ok] at h
    rw [h]
  · exact absurd h (by rw [WP.spec_vis]; exact id)
  · exact absurd h (by rw [WP.spec_div]; exact id)

theorem writable_eq (p : Option Std.U64) : writable p = ok (wr p) :=
  eq_ok_of_spec (writable_spec p)

/-- The parts, each at its index. -/
theorem index_parts (parts : Std.Array (Option Std.U64) 4#usize) (x0 x1 x2 x3 : Option Std.U64)
    (h : parts.val = [x0, x1, x2, x3]) :
    Array.index_usize parts 0#usize = ok x0 ∧ Array.index_usize parts 1#usize = ok x1 ∧
      Array.index_usize parts 2#usize = ok x2 ∧ Array.index_usize parts 3#usize = ok x3 := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · apply eq_ok_of_spec
    apply WP.spec_mono (Array.index_usize_spec parts 0#usize (by scalar_tac))
    intro x hx
    simp [hx, h]
  · apply eq_ok_of_spec
    apply WP.spec_mono (Array.index_usize_spec parts 1#usize (by scalar_tac))
    intro x hx
    simp [hx, h]
  · apply eq_ok_of_spec
    apply WP.spec_mono (Array.index_usize_spec parts 2#usize (by scalar_tac))
    intro x hx
    simp [hx, h]
  · apply eq_ok_of_spec
    apply WP.spec_mono (Array.index_usize_spec parts 3#usize (by scalar_tac))
    intro x hx
    simp [hx, h]

@[step]
theorem same_spec (x0 x1 : Option Std.U64) : same x0 x1 ⦃ r => r = decide (x0 = x1) ⦄ := by
  unfold same
  cases x0
  · cases x1
    · simp
    · simp
  · cases x1
    · simp
    · simp

@[step]
theorem mixed_spec (parts : Std.Array (Option Std.U64) 4#usize) (x0 x1 x2 x3 : Option Std.U64)
    (h : parts.val = [x0, x1, x2, x3]) : mixed parts ⦃ r => r = mixedP x0 x1 x2 x3 ⦄ := by
  unfold mixed
  step*
  all_goals pp_close

@[step]
theorem split_spec (parts : Std.Array (Option Std.U64) 4#usize) (x0 x1 x2 x3 : Option Std.U64)
    (h : parts.val = [x0, x1, x2, x3]) : split parts ⦃ r => r = splitP x0 x1 x2 x3 ⦄ := by
  obtain ⟨i0, i1, i2, i3⟩ := index_parts parts x0 x1 x2 x3 h
  unfold split
  simp only [i0, i1, i2, i3, writable_eq, bind_ok]
  cases w0 : wr x0
  · cases w1 : wr x1
    · cases w2 : wr x2
      · cases w3 : wr x3
        · simp [splitP, w0, w1, w2, w3]
        · simp [splitP, w0, w1, w2, w3]
      · cases w3 : wr x3
        · simp [splitP, w0, w1, w2, w3]
        · simp [splitP, w0, w1, w2, w3]
    · cases w2 : wr x2
      · cases w3 : wr x3
        · simp [splitP, w0, w1, w2, w3]
        · simp [splitP, w0, w1, w2, w3]
      · cases w3 : wr x3
        · simp [splitP, w0, w1, w2, w3]
        · simp [splitP, w0, w1, w2, w3]
  · cases w1 : wr x1
    · cases w2 : wr x2
      · cases w3 : wr x3
        · simp [splitP, w0, w1, w2, w3]
        · simp [splitP, w0, w1, w2, w3]
      · cases w3 : wr x3
        · simp [splitP, w0, w1, w2, w3]
        · simp [splitP, w0, w1, w2, w3]
    · cases w2 : wr x2
      · cases w3 : wr x3
        · simp [splitP, w0, w1, w2, w3]
        · simp [splitP, w0, w1, w2, w3]
      · cases w3 : wr x3
        · simp [splitP, w0, w1, w2, w3]
        · simp [splitP, w0, w1, w2, w3]

@[step]
theorem page_prot_spec (parts : Std.Array (Option Std.U64) 4#usize) (x0 x1 x2 x3 : Option Std.U64)
    (h : parts.val = [x0, x1, x2, x3]) (e : Bool) :
    page_prot parts e ⦃ r => r.val = pageP x0 x1 x2 x3 e ⦄ := by
  unfold page_prot
  step*
  all_goals first
    | (simp_all [pageP, UScalar.val_and]; done)
    | (simp_all [pageP, UScalar.val_and, Nat.land_assoc]; done)
    | (simp_all [pageP]; agrind)

/-- What an `&&&` of host protections allows, each of them allows. -/
theorem land_within (x y : Nat) : (x &&& y) &&& y = x &&& y := by
  rw [Nat.land_assoc, Nat.and_self]

theorem pageP_sound (x0 x1 x2 x3 : Option Std.U64) (e : Bool) :
    pageP x0 x1 x2 x3 e &&& hostP x0 = pageP x0 x1 x2 x3 e ∧
    pageP x0 x1 x2 x3 e &&& hostP x1 = pageP x0 x1 x2 x3 e ∧
    pageP x0 x1 x2 x3 e &&& hostP x2 = pageP x0 x1 x2 x3 e ∧
    pageP x0 x1 x2 x3 e &&& hostP x3 = pageP x0 x1 x2 x3 e := by
  unfold pageP
  by_cases hm : mixedP x0 x1 x2 x3 = true
  · simp only [hm, Bool.not_true, Bool.false_eq_true, if_false]
    by_cases hs : (e && splitP x0 x1 x2 x3) = true
    · simp [hs]
    · simp only [hs, if_false, Bool.false_eq_true]
      rcases hostP_cases x0 with ha | ha | ha <;> rcases hostP_cases x1 with hb | hb | hb <;>
        rcases hostP_cases x2 with hc | hc | hc <;> rcases hostP_cases x3 with hd | hd | hd <;>
        simp only [ha, hb, hc, hd] <;> decide
  · have hm' : mixedP x0 x1 x2 x3 = false := by simpa using hm
    simp only [mixedP, Bool.not_eq_false', Bool.and_eq_true, decide_eq_true_eq] at hm'
    obtain ⟨⟨hb, hc⟩, hd⟩ := hm'
    subst hb hc hd
    simp [mixedP, Nat.and_self]

/-- The host page allows nothing that one of its parts' protection does
not: its protection, `&&&` any part's, is itself. -/
theorem page_prot_sound (parts : Std.Array (Option Std.U64) 4#usize) (x0 x1 x2 x3 : Option Std.U64)
    (h : parts.val = [x0, x1, x2, x3]) (e : Bool) :
    page_prot parts e ⦃ r => ∀ p ∈ [x0, x1, x2, x3], r.val &&& hostP p = r.val ⦄ := by
  have hs := page_prot_spec parts x0 x1 x2 x3 h e
  apply WP.spec_mono hs
  intro r hr
  rw [hr]
  have := pageP_sound x0 x1 x2 x3 e
  simp only [List.mem_cons, List.not_mem_nil, or_false]
  rintro p (rfl | rfl | rfl | rfl) <;> simp_all

/-- A page whose parts are mapped alike has their protection, marked or
not. -/
theorem page_prot_uniform (parts : Std.Array (Option Std.U64) 4#usize) (x0 : Option Std.U64)
    (h : parts.val = [x0, x0, x0, x0]) (e : Bool) :
    page_prot parts e ⦃ r => r.val = hostP x0 ⦄ := by
  have hs := page_prot_spec parts x0 x0 x0 x0 h e
  apply WP.spec_mono hs
  intro r hr
  simp [hr, pageP, mixedP]

/-- The mark an exclusive store leaves changes nothing for a page whose
parts are not read-only and writable. -/
theorem exclusive_mark_only_split (x0 x1 x2 x3 : Option Std.U64) (hs : splitP x0 x1 x2 x3 = false) :
    pageP x0 x1 x2 x3 true = pageP x0 x1 x2 x3 false := by
  simp [pageP, hs]

/-- Parts read-only and writable are not mapped alike. -/
theorem split_mixed (x0 x1 x2 x3 : Option Std.U64) (hs : splitP x0 x1 x2 x3 = true) :
    mixedP x0 x1 x2 x3 = true := by
  by_contra hn
  simp only [Bool.not_eq_true, mixedP, Bool.not_eq_false', Bool.and_eq_true,
    decide_eq_true_eq] at hn
  obtain ⟨⟨h1, h2⟩, h3⟩ := hn
  subst h1 h2 h3
  simp [splitP] at hs

/-- A page of read-only and writable parts, marked, is inaccessible. -/
theorem marked_none (x0 x1 x2 x3 : Option Std.U64) (hs : splitP x0 x1 x2 x3 = true) :
    pageP x0 x1 x2 x3 true = 0 := by
  simp [pageP, split_mixed x0 x1 x2 x3 hs, hs]

/-- A page `exclusive` marks is one of read-only and writable parts that
the host reads (fwe's view of it as it was) and that its protection makes
inaccessible once marked. -/
theorem exclusive_spec (parts : Std.Array (Option Std.U64) 4#usize) (x0 x1 x2 x3 : Option Std.U64)
    (h : parts.val = [x0, x1, x2, x3]) :
    exclusive parts ⦃ r => r = true → splitP x0 x1 x2 x3 = true ∧
      pageP x0 x1 x2 x3 false = 1 ∧ pageP x0 x1 x2 x3 true = 0 ⦄ := by
  have hs := split_spec parts x0 x1 x2 x3 h
  have hp := page_prot_spec parts x0 x1 x2 x3 h false
  unfold exclusive
  apply WP.spec_bind hs
  intro sp hsp
  split
  · apply WP.spec_bind hp
    intro q hq
    simp only [WP.spec_ok]
    intro hr
    have hsp' : splitP x0 x1 x2 x3 = true := by rw [← hsp]; assumption
    have hq1 : q = HOST_READ := by simpa using hr
    refine ⟨hsp', ?_, marked_none x0 x1 x2 x3 hsp'⟩
    rw [← hq, hq1]
    simp [global_simps]
  · simp

end fwe_pageprot

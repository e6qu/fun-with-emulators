import Fwe.Addrspace.PageTables
import Fwe.Addrspace.IndexModel
/-!
# A pool that keeps the pool's laws

`Pl`: a pool that hands out its range's pages in turn, past every table it
ever had out; `lawfulPool` keeps `LawfulPool`, so the page tables' proofs
assume nothing contradictory (`IndexModel.lean` does the same for the
index); and `pool_in_range`: it keeps to its range `[lo, hi)`
(`PoolInRange`), so the condition under which the page tables never
panic can hold too.
-/
open Aeneas Aeneas.Std Result
namespace fwe_addrspace
namespace model

/-! ## A pool -/

/-- A pool's state: its tables' descriptors, the tables it has out, and
the next page it hands out, past every table it ever had out. -/
structure Pl (lo : Nat) where
  mem : Nat → Nat → Std.U64
  used : Nat → Bool
  next : Nat
  hused : ∀ x, used x = true → x < next
  hnext : lo ≤ next ∧ next % 4096 = 0

variable {lo : Nat}

def alc (hi : Nat) (hhi : hi ≤ 2 ^ 64) (p : Pl lo) : Option pagetables.Ipa × Pl lo :=
  if h : p.next + 4096 ≤ hi then
    (some (u64 p.next (by omega)),
      ⟨p.mem, fun x => p.used x || decide (x = p.next), p.next + 4096,
        fun x hx => by
          simp only [Bool.or_eq_true, decide_eq_true_eq] at hx
          rcases hx with h' | h'
          · have := p.hused x h'
            omega
          · omega,
        by obtain ⟨h₁, h₂⟩ := p.hnext; exact ⟨by omega, by omega⟩⟩)
  else (none, p)

def wr (p : Pl lo) (t : pagetables.Ipa) (i d : Std.U64) : Pl lo :=
  { p with mem := fun t' i' => if t' = t.val ∧ i' = i.val then d else p.mem t' i' }

def clr (p : Pl lo) (t : pagetables.Ipa) : Pl lo :=
  { p with mem := fun t' i' => if t' = t.val then 0#u64 else p.mem t' i' }

def fre (p : Pl lo) (t : pagetables.Ipa) : Pl lo :=
  { p with
    used := fun x => p.used x && !decide (x = t.val)
    hused := fun x hx => p.hused x (by simp at hx; exact hx.1) }

/-- The pool. -/
def poolInst (hi : Nat) (hhi : hi ≤ 2 ^ 64) : pagetables.Pool (Pl lo) where
  alloc p := ok (alc hi hhi p)
  free p t := ok (fre p t)
  read p t i := ok (p.mem t.val i.val)
  write p t i d := ok (wr p t i d)
  clear p t := ok (clr p t)
  barrier p := ok p

/-- The pool keeps `LawfulPool`. -/
def lawfulPool (hi : Nat) (hhi : hi ≤ 2 ^ 64) : LawfulPool (poolInst (lo := lo) hi hhi) where
  mem p := p.mem
  used p x := p.used x = true
  rd_eq _ _ _ _ _ := rfl
  wr := wr
  wr_eq _ _ _ _ _ _ := rfl
  wr_mem _ _ _ _ := rfl
  wr_used _ _ _ _ := rfl
  clr := clr
  clr_eq _ _ _ := rfl
  clr_mem _ _ := rfl
  clr_used _ _ := rfl
  bar p := p
  bar_eq _ := rfl
  bar_mem _ := rfl
  bar_used _ := rfl
  alc := alc hi hhi
  alc_eq _ := rfl
  alc_mem p := by
    unfold alc
    split <;> rfl
  alc_some p t h := by
    by_cases hn : p.next + 4096 ≤ hi
    · rw [alc, dif_pos hn] at h ⊢
      cases h
      refine ⟨?_, ?_⟩
      · intro hu
        rw [u64_val] at hu
        have := p.hused _ hu
        omega
      · funext x
        simp [u64_val]
    · rw [alc, dif_neg hn] at h
      cases h
  alc_none p h := by
    by_cases hn : p.next + 4096 ≤ hi
    · rw [alc, dif_pos hn] at h
      cases h
    · rw [alc, dif_neg hn]
  fre := fre
  fre_eq _ _ _ := rfl
  fre_mem _ _ := rfl
  fre_used p t := by
    funext x
    simp [fre]

/-- The pool keeps to its range: the bounds' pool range `[lo, hi)`, with
which `alloc_table`'s check never panics. -/
theorem pool_in_range (hi : Nat) (hhi : hi ≤ 2 ^ 64) (b : pagetables.Bounds)
    (hs : b.pool_start.val = lo) (he : b.pool_end.val = hi) :
    PoolInRange (lawfulPool (lo := lo) hi hhi) b := by
  intro p N h
  change (alc hi hhi p).1 = some N at h
  by_cases hn : p.next + 4096 ≤ hi
  · rw [alc, dif_pos hn] at h
    cases h
    rw [u64_val, hs, he]
    obtain ⟨h₁, h₂⟩ := p.hnext
    exact ⟨h₂, h₁, by omega, by omega⟩
  · rw [alc, dif_neg hn] at h
    cases h

/-- A pool with nothing out, at the start of its range. -/
def fresh (hlo : lo % 4096 = 0) : Pl lo :=
  ⟨fun _ _ => 0#u64, fun _ => false, lo, fun _ h => (by cases h), ⟨le_refl _, hlo⟩⟩

end model
end fwe_addrspace

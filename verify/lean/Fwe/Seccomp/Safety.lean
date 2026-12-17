import Fwe.Seccomp.Funs
/-!
# A seccomp filter that `check` accepts runs safely

Of `crates/seccomp`, translated by Aeneas (`Funs.lean`, made by
`tools/gen-lean.sh`): `check` never fails, whatever filter it is given, and
`run` never fails on a filter `check` accepted (`accepted_filters_run`): no
index past `seccomp_data` or the scratch words, no division by zero, no
shift past the word, no jump that overflows. A step of the Rust that fails
in the translation is a panic of the Rust, so neither panics.

`InsnOk` is what `insn_ok` checks of one instruction (`insn_ok_spec`, both
ways), on which both rest.
-/
open Aeneas Aeneas.Std Result
namespace fwe_seccomp

/-- The codes `known` takes. -/
def knownCodes : List Nat :=
  [32, 128, 129, 6, 22, 4, 12, 20, 28, 36, 44, 52, 60, 84, 92, 68, 76, 164, 172, 100, 108,
   116, 124, 132, 0, 1, 7, 135, 96, 97, 2, 3, 5, 21, 29, 53, 61, 37, 45, 69, 77]

set_option maxHeartbeats 4000000 in
@[step]
theorem known_byte_spec (c : Std.U8) :
    known_byte c ⦃ b => b = decide (c.val ∈ knownCodes) ⦄ := by
  unfold known_byte
  split
  all_goals try (simp; decide)
  simp only [UScalar.eq_equiv, UScalar.val] at *
  simp at *
  intro hm
  simp only [knownCodes, List.mem_cons, List.not_mem_nil, or_false] at hm
  omega

@[step]
theorem known_spec (c : Std.U16) :
    known c ⦃ b => b = decide (c.val ∈ knownCodes) ⦄ := by
  unfold known
  step*
  have : 255 < c.val := by scalar_tac
  simp only [knownCodes, List.mem_cons, List.not_mem_nil, or_false]
  simp
  omega

/-- The conditional jumps' codes. -/
def condCodes : List Nat := [21, 29, 53, 61, 37, 45, 69, 77]

@[step]
theorem conditional_spec (c : Std.U16) :
    conditional c ⦃ b => b = decide (c.val ∈ condCodes) ⦄ := by
  unfold conditional
  split
  all_goals try (simp; decide)
  simp only [UScalar.eq_equiv, UScalar.val] at *
  simp at *
  intro hm
  simp only [condCodes, List.mem_cons, List.not_mem_nil, or_false] at hm
  omega

/-- What `insn_ok` accepts of instruction `ins` at `pc` of a filter of `n`:
a known code, then each operand's check. -/
def InsnOk (ins : Insn) (pc n : Nat) : Prop :=
  ins.code.val ∈ knownCodes ∧
  (ins.code.val = 52 → ins.k.val ≠ 0) ∧
  (ins.code.val = 100 ∨ ins.code.val = 116 → ins.k.val < 32) ∧
  (ins.code.val = 96 ∨ ins.code.val = 97 ∨ ins.code.val = 2 ∨ ins.code.val = 3 →
    ins.k.val < 16) ∧
  (ins.code.val = 5 → ins.k.val < n - pc - 1) ∧
  (ins.code.val ∈ condCodes → pc + ins.jt.val + 1 < n ∧ pc + ins.jf.val + 1 < n) ∧
  (ins.code.val = 32 → ins.k.val < 64 ∧ ins.k.val % 4 = 0)

/-- A `u32` fits a `usize`, whatever the platform's width. -/
@[simp] theorem u32_mod_numBits (x : Std.U32) : x.val % 2 ^ System.Platform.numBits = x.val := by
  apply Nat.mod_eq_of_lt
  have := x.hBounds
  rcases System.Platform.numBits_eq with h | h <;> simp [h] at * <;> omega

/-- A `u8` fits a `usize`. -/
@[simp] theorem u8_mod_numBits (x : Std.U8) : x.val % 2 ^ System.Platform.numBits = x.val := by
  apply Nat.mod_eq_of_lt
  have := x.hBounds
  rcases System.Platform.numBits_eq with h | h <;> simp [h] at * <;> omega

/-- The low two bits are the remainder by 4. -/
@[simp] theorem and_three (x : Nat) : x &&& 3 = x % 4 := by
  have := Nat.and_two_pow_sub_one_eq_mod x 2
  simpa using this

@[step]
theorem insn_ok_spec (ins : Insn) (pc n : Std.Usize) (h : pc.val < n.val) (hn : n.val ≤ 4096) :
    insn_ok ins pc n ⦃ b => (b = true ↔ InsnOk ins pc.val n.val) ⦄ := by
  unfold insn_ok
  step*
  all_goals simp only [global_simps, UScalar.eq_equiv, UScalar.val] at *
  all_goals simp_all [InsnOk, knownCodes, condCodes]
  omega

instance : Inhabited Insn := ⟨{ code := 0#u16, jt := 0#u8, jf := 0#u8, k := 0#u32 }⟩

/-- Every instruction of `insns` passes `insn_ok`'s checks. -/
def AllOk (insns : Slice Insn) : Prop :=
  ∀ j (_ : j < insns.length), InsnOk insns.val[j]! j insns.length

@[step]
theorem check_loop_spec (insns : Slice Insn) (n : Std.Usize) (hn : n.val = insns.length)
    (hmax : n.val ≤ 4096) (ok1 : Bool) (pc : Std.Usize) (hpc : pc.val ≤ n.val)
    (hinv : ok1 = true ↔ ∀ j (_ : j < pc.val), InsnOk insns.val[j]! j n.val) :
    check_loop insns n ok1 pc ⦃ r => (r = true ↔ AllOk insns) ⦄ := by
  unfold check_loop
  split
  · split
    · step*
      constructor
      · intro h2 j hj
        rcases Nat.lt_succ_iff_lt_or_eq.mp (by omega : j < pc.val + 1) with hlt | heq
        · exact hinv.mp ‹_› j hlt
        · subst heq
          have hi : (↑insns : List Insn)[pc.val]! = i := by
            have hb : pc.val < (↑insns : List Insn).length := by scalar_tac
            rw [getElem!_pos (↑insns : List Insn) pc.val hb, i_post]
          rw [hi]; exact ok2_post.mp h2
      · intro hall
        apply ok2_post.mpr
        have := hall pc.val (by omega)
        have hi : (↑insns : List Insn)[pc.val]! = i := by
          have hb : pc.val < (↑insns : List Insn).length := by scalar_tac
          rw [getElem!_pos (↑insns : List Insn) pc.val hb, i_post]
        rwa [hi] at this
    · simp only [WP.spec_ok]
      have : pc.val = n.val := by scalar_tac
      constructor
      · intro h1 j hj; rw [← hn]; exact (hinv.mp h1) j (by omega)
      · intro _; assumption
  · simp only [WP.spec_ok]
    constructor
    · intro h1; contradiction
    · intro hall; apply hinv.mpr; intro j hj; rw [hn]; exact hall j (by omega)
termination_by n.val - pc.val
decreasing_by scalar_decr_tac

/-- `loads_after_stores` never fails on a filter whose instructions pass
`insn_ok`: each mask it reads or writes is inside the 4096, each shift is
of fewer than 16 bits. -/
theorem loads_after_stores_loop_ok (insns : Slice Insn) (n : Std.Usize)
    (hn : n.val = insns.length) (hmax : n.val ≤ 4096) (hall : AllOk insns)
    (masks : Array Std.U16 4096#usize) (memvalid : Std.U16) (ok1 : Bool) (pc : Std.Usize) :
    loads_after_stores_loop insns n masks memvalid ok1 pc ⦃ _ => True ⦄ := by
  unfold loads_after_stores_loop
  split
  · split
    · have hpc := hall pc.val (by scalar_tac)
      unfold InsnOk at hpc
      step*
      have hb : pc.val < (↑insns : List Insn).length := by scalar_tac
      rw [getElem!_pos (↑insns : List Insn) pc.val hb, ← ins_post] at hpc
      simp only [global_simps] at *
      repeat' split
      all_goals step*
      split <;> step*
    · simp
  · simp
termination_by n.val - pc.val
decreasing_by all_goals scalar_tac

@[step]
theorem loads_after_stores_ok (insns : Slice Insn) (hmax : insns.length ≤ 4096)
    (hall : AllOk insns) :
    loads_after_stores insns ⦃ _ => True ⦄ := by
  unfold loads_after_stores
  apply loads_after_stores_loop_ok insns _ (by simp) (by simpa using hmax) hall

/-- `check` never fails, whatever it is given; and a filter it accepts has
1 to 4096 instructions, each passing `insn_ok`'s checks. -/
theorem check_spec (insns : Slice Insn) :
    check insns ⦃ b => b = true → 0 < insns.length ∧ insns.length ≤ 4096 ∧ AllOk insns ⦄ := by
  unfold check
  simp only [global_simps]
  step*

@[step]
theorem word_ok (d : Array Std.U8 64#usize) (at' : Std.Usize) (h : at'.val + 3 < 64) :
    word d at' ⦃ _ => True ⦄ := by
  unfold word
  step*

@[step]
theorem load_ok (c : Std.U16) (k : Std.U32) (d : Array Std.U8 64#usize)
    (mem : Array Std.U32 16#usize)
    (habs : c.val = 32 → k.val < 64 ∧ k.val % 4 = 0)
    (hmem : c.val = 96 ∨ c.val = 97 → k.val < 16) :
    load c k d mem ⦃ _ => True ⦄ := by
  unfold load
  simp only [global_simps]
  step*

@[step]
theorem alu_ok (c : Std.U16) (a src : Std.U32) (h : (c.val &&& 240) = 48 → src.val ≠ 0) :
    alu c a src ⦃ _ => True ⦄ := by
  unfold alu
  step*

@[step]
theorem jump_spec (ins : Insn) (a src : Std.U32) :
    jump ins a src ⦃ r =>
      ((ins.code.val &&& 240) = 0 → r.val = ins.k.val) ∧
      ((ins.code.val &&& 240) ≠ 0 → r.val = ins.jt.val ∨ r.val = ins.jf.val) ⦄ := by
  unfold jump
  step*
  repeat' split
  all_goals step*

/-- What each class of the known codes holds: of class 2 only `st`, of 3
only `stx`; of 5 only `ja`, with no operation (`BPF_JA`), and the
conditional jumps, with one. -/
theorem known_classes : ∀ c ∈ knownCodes,
    (c &&& 7 = 2 → c = 2) ∧ (c &&& 7 = 3 → c = 3) ∧
    (c &&& 7 = 5 → c &&& 240 = 0 → c = 5) ∧ (c &&& 7 = 5 → c &&& 240 ≠ 0 → c ∈ condCodes) := by
  decide

set_option maxHeartbeats 4000000 in
/-- One instruction that passes `insn_ok`'s checks, at `pc` of a filter of
`n`, never fails, and goes on no further than the filter's end. -/
@[step]
theorem exec_spec (ins : Insn) (d : Array Std.U8 64#usize) (a x : Std.U32)
    (mem : Array Std.U32 16#usize) (pc n : Nat) (hpc : pc < n) (hok : InsnOk ins pc n) :
    exec ins d a x mem ⦃ r _ _ _ =>
      match r with
      | .Skip s => pc + 1 + s.val ≤ n
      | .End _ => True ⦄ := by
  unfold exec
  unfold InsnOk at hok
  have hcls := known_classes _ hok.1
  simp only [global_simps] at *
  step*
  repeat' split
  all_goals step*
  all_goals
    have hc5 : ins.code.val &&& 7 = 5 := by
      have : «class».val = 5 := by simp_all
      simpa [class_post] using this
    by_cases hop : ins.code.val &&& 240 = 0
    · have h5 := hcls.2.2.1 hc5 hop
      have := hok.2.2.2.2.1 h5
      have := i1_post hop
      omega
    · have hc := hok.2.2.2.2.2.1 (hcls.2.2.2 hc5 hop)
      rcases i1_post1 hop with h | h <;> omega

/-- `run`'s loop never fails on a filter whose instructions pass
`insn_ok`'s checks. -/
theorem run_loop_ok (insns : Slice Insn) (d : Array Std.U8 64#usize)
    (hmax : insns.length ≤ 4096) (hall : AllOk insns)
    (a x : Std.U32) (mem : Array Std.U32 16#usize) (answer : Std.U32) (done1 : Bool)
    (pc : Std.Usize) :
    run_loop insns d a x mem answer done1 pc ⦃ _ => True ⦄ := by
  unfold run_loop
  cases done1
  · simp only [Bool.false_eq_true, ↓reduceIte]
    by_cases hlt : pc < insns.len
    · simp only [hlt, ↓reduceIte]
      have hb : pc.val < (↑insns : List Insn).length := by scalar_tac
      have hpc := hall pc.val (by scalar_tac)
      rw [getElem!_pos (↑insns : List Insn) pc.val hb] at hpc
      step*
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
  · simp only [↓reduceIte, WP.spec_ok]
termination_by insns.length - pc.val
decreasing_by all_goals scalar_tac

/-- `run` never fails on a filter `check` accepted: no index past the
data or the scratch words, no division by zero, no shift past the word,
no jump that overflows. -/
theorem run_ok (insns : Slice Insn) (d : Array Std.U8 64#usize)
    (hmax : insns.length ≤ 4096) (hall : AllOk insns) :
    run insns d ⦃ _ => True ⦄ := by
  unfold run
  apply run_loop_ok insns d hmax hall

/-- What fwe does with a filter (`crates/kernel/src/seccomp.rs`): runs it
only once `check` accepts it. Neither step fails. -/
theorem accepted_filters_run (insns : Slice Insn) (d : Array Std.U8 64#usize) :
    (do
      let b ← check insns
      if b then run insns d else ok RET_KILL_PROCESS) ⦃ _ => True ⦄ := by
  have := check_spec insns
  step*
  obtain ⟨_, hmax, hall⟩ := b_post (by assumption)
  exact run_ok insns d hmax hall

end fwe_seccomp

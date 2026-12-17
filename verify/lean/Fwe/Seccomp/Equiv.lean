import Fwe.Seccomp.Safety
import Fwe.Seccomp.Linux
/-!
# `check` accepts what Linux accepts

`check_eq_linux`: of every filter, `check` (`crates/seccomp`, translated by
Aeneas) answers what Linux's checks (`Linux.accepts`, in `Linux.lean`, as
Linux has them) answer, whatever ancillary loads Linux knows. It rests on:

- `insnOk_iff`: one instruction passes `insn_ok`'s checks exactly when it
  passes `bpf_check_classic`'s and `seccomp_check_filter`'s;
- `loads_after_stores_eq`: `loads_after_stores` is `check_load_and_stores`,
  its masks Linux's as numbers (`masksOf`), step by step.
-/
open Aeneas Aeneas.Std Result
namespace fwe_seccomp

/-- An instruction as Linux has it. -/
def toLinux (i : Insn) : Linux.SockFilter := ⟨i.code.val, i.jt.val, i.jf.val, i.k.val⟩

/-- A code both of Linux's lists take is one fwe knows. -/
theorem known_of_linux : ∀ c ∈ Linux.chkCodes, (c = 32 ∨ c ∈ Linux.seccompCodes) → c ∈ knownCodes := by
  decide

/-- Instruction `ins` at `pc` of a filter of `n` passes `insn_ok`'s checks
exactly when it passes `bpf_check_classic`'s and `seccomp_check_filter`'s,
whatever ancillary loads Linux knows. -/
theorem insnOk_iff (anc : Linux.SockFilter → Bool) (ins : Insn) (pc n : Nat) :
    InsnOk ins pc n ↔
      (Linux.classicInsnOk anc n pc (toLinux ins) = true ∧
        Linux.seccompInsnOk (toLinux ins) = true) := by
  by_cases hk : ins.code.val ∈ knownCodes
  · have hk' := hk
    simp only [knownCodes, List.mem_cons, List.not_mem_nil, or_false] at hk'
    rcases hk' with h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h <;>
      simp [InsnOk, Linux.classicInsnOk, Linux.seccompInsnOk, toLinux, h, Linux.chkCodeAllowed,
        Linux.chkCodes, Linux.condJump, Linux.condCodes, Linux.seccompCodes, knownCodes,
        condCodes, Linux.BPF_LD, Linux.BPF_LDX, Linux.BPF_ST, Linux.BPF_STX, Linux.BPF_ALU,
        Linux.BPF_JMP, Linux.BPF_RET, Linux.BPF_MISC, Linux.BPF_W, Linux.BPF_H, Linux.BPF_B,
        Linux.BPF_IMM, Linux.BPF_ABS, Linux.BPF_IND, Linux.BPF_MEM, Linux.BPF_LEN, Linux.BPF_MSH,
        Linux.BPF_ADD, Linux.BPF_SUB, Linux.BPF_MUL, Linux.BPF_DIV, Linux.BPF_OR, Linux.BPF_AND,
        Linux.BPF_LSH, Linux.BPF_RSH, Linux.BPF_NEG, Linux.BPF_MOD, Linux.BPF_XOR, Linux.BPF_JA,
        Linux.BPF_JEQ, Linux.BPF_JGT, Linux.BPF_JGE, Linux.BPF_JSET, Linux.BPF_K, Linux.BPF_X,
        Linux.BPF_A, Linux.BPF_TAX, Linux.BPF_TXA, Linux.BPF_MEMWORDS, Linux.SKF_AD_OFF,
        Linux.SECCOMP_DATA_LEN]
    -- The word load: one inside `seccomp_data` is below `SKF_AD_OFF`.
    intro _ _; right; omega
  · constructor
    · intro h; exact absurd h.1 hk
    · rintro ⟨hc, hs⟩
      exfalso
      apply hk
      have hc' : ins.code.val ∈ Linux.chkCodes := by
        simp only [Linux.classicInsnOk, Linux.chkCodeAllowed, Bool.and_eq_true, toLinux] at hc
        exact of_decide_eq_true hc.1
      apply known_of_linux _ hc'
      simp only [Linux.seccompInsnOk, toLinux] at hs
      by_cases h32 : ins.code.val = Linux.BPF_LD ||| Linux.BPF_W ||| Linux.BPF_ABS
      · left; simpa [Linux.BPF_LD, Linux.BPF_W, Linux.BPF_ABS] using h32
      · right; simp only [h32, ↓reduceIte] at hs; exact of_decide_eq_true hs

/-- The filter as Linux has it. -/
def linuxFilter (insns : Slice Insn) : List Linux.SockFilter := insns.val.map toLinux

/-- The loop with `ok1` false answers false at once. -/
@[step]
theorem loads_after_stores_loop_false (insns : Slice Insn) (n : Std.Usize)
    (masks : Array Std.U16 4096#usize) (memvalid : Std.U16) (pc : Std.Usize) :
    loads_after_stores_loop insns n masks memvalid false pc ⦃ r => r = false ⦄ := by
  unfold loads_after_stores_loop
  simp

/-- A `u16` literal's value. -/
@[simp] theorem u16_ofNat_val (x : Nat) (h : x ≤ UScalar.cMax .U16) : (U16.ofNat x h).val = x := by
  simp only [U16.ofNat, UScalar.ofNat]
  exact UScalar.ofNatCore_val_eq _

/-- The masks as Linux's: each of the 4096 the Rust's, all ones past them
(which Linux never reads: every index is below the filter's length). -/
def masksOf (masks : Array Std.U16 4096#usize) (i : Nat) : Nat :=
  if i < 4096 then (masks.val[i]!).val else 0xffff

/-- After a mask is set, the masks are Linux's with that one updated. -/
theorem masksOf_set (masks : Array Std.U16 4096#usize) (t : Std.Usize) (v : Std.U16)
    (ht : t.val < 4096) :
    masksOf (masks.set t v) = Function.update (masksOf masks) t.val v.val := by
  funext i
  unfold masksOf
  have hl : (↑masks : List Std.U16).length = 4096 := by simp
  by_cases hi : i = t.val
  · subst hi
    have h1 : t.val < (masks.set t v).val.length := by simp [Array.set_val_eq, hl, ht]
    simp only [ht, ↓reduceIte, Function.update_self]
    rw [getElem!_pos (masks.set t v).val t.val h1]
    simp [Array.set_val_eq]
  · rw [Function.update_of_ne hi]
    split
    · rename_i hi4
      have h1 : i < (masks.set t v).val.length := by simp [Array.set_val_eq, hl, hi4]
      have h2 : i < (↑masks : List Std.U16).length := by simp [hl, hi4]
      rw [getElem!_pos (masks.set t v).val i h1, getElem!_pos (↑masks : List Std.U16) i h2]
      simp [Array.set_val_eq, List.getElem_set_ne (Ne.symm hi)]
    · rfl

/-- A mask read from the Rust's array is Linux's. -/
theorem masksOf_get (a : Array Std.U16 4096#usize) (t : Nat) (h : t < (↑a : List Std.U16).length) :
    ((↑a : List Std.U16)[t]).val = masksOf a t := by
  have hl : (↑a : List Std.U16).length = 4096 := by simp
  unfold masksOf
  simp only [show t < 4096 by omega, ↓reduceIte]
  rw [getElem!_pos (↑a : List Std.U16) t h]

/-- Two masks read after an update agree where the update's index, value
and the index read agree. -/
theorem update_read_eq (m : Nat → Nat) (a b c a' b' c' d : Nat) (ha : a = a') (hb : b = b')
    (hc : c = c') : Function.update m a b c &&& d = Function.update m a' b' c' &&& d := by
  subst ha hb hc; rfl

/-- One bit of a `u16`'s set: what Linux's `memvalid |= (1 << k)` keeps
in its 16 bits. -/
theorem or_bit (a k : Nat) (ha : a < 65536) (hk : k < 16) :
    (a ||| 1 <<< k) &&& 65535 = a ||| 1 <<< k := by
  have : a ||| 1 <<< k < 2 ^ 16 := by
    apply Nat.or_lt_two_pow (by omega)
    rw [Nat.shiftLeft_eq, one_mul]
    exact Nat.pow_lt_pow_right (by norm_num) hk
  have h := Nat.and_two_pow_sub_one_of_lt_two_pow this
  norm_num at h
  exact h

/-- `or_bit` of a `u16`'s bits with others. -/
theorem or_bit_u16 (m : Std.U16) (b k : Nat) (hk : k < 16) :
    (m.val &&& b ||| 1 <<< k) &&& 65535 = m.val &&& b ||| 1 <<< k := by
  apply or_bit _ _ _ hk
  have := m.hBounds
  have := Nat.and_le_left (n := m.val) (m := b)
  simp at *
  omega

/-- `1 << k` fits a `u16` for `k` below 16. -/
theorem bit_mod (k : Nat) (hk : k < 16) : 1 <<< k % U16.size = 1 <<< k := by
  apply Nat.mod_eq_of_lt
  rw [Nat.shiftLeft_eq, one_mul]
  have : 2 ^ k < 2 ^ 16 := Nat.pow_lt_pow_right (by norm_num) hk
  have hs : U16.size = 2 ^ 16 := by simp [U16.size_def, U16.numBits]
  rw [hs]; exact this

set_option maxHeartbeats 20000000 in
/-- `loads_after_stores`'s loop computes `check_load_and_stores`'s, its
masks and `memvalid` those of Linux's as numbers, for a filter whose
instructions pass `insn_ok`'s checks. -/
theorem loads_after_stores_loop_eq (insns : Slice Insn) (n : Std.Usize)
    (hn : n.val = insns.length) (hmax : n.val ≤ 4096) (hall : AllOk insns)
    (masks : Array Std.U16 4096#usize) (memvalid : Std.U16) (pc : Std.Usize) :
    loads_after_stores_loop insns n masks memvalid true pc ⦃ r =>
      r = Linux.loadAndStores (linuxFilter insns) (masksOf masks) memvalid.val pc.val ⦄ := by
  unfold loads_after_stores_loop
  simp only [↓reduceIte]
  by_cases hlt : pc < n
  · simp only [hlt, ↓reduceIte]
    have hpc := hall pc.val (by scalar_tac)
    unfold InsnOk at hpc
    have hb : pc.val < (↑insns : List Insn).length := by scalar_tac
    rw [Linux.loadAndStores]
    have hpcl : pc.val < (linuxFilter insns).length := by simp [linuxFilter]; scalar_tac
    simp only [hpcl, ↓reduceDIte]
    have hL : (linuxFilter insns)[pc.val] = toLinux ((↑insns : List Insn)[pc.val]) := by
      simp [linuxFilter]
    rw [hL]
    step*
    rw [getElem!_pos (↑insns : List Insn) pc.val hb, ← ins_post] at hpc
    rw [← ins_post]
    have hmv : memvalid1.val = memvalid.val &&& masksOf masks pc.val := by
      have hpm : pc.val < (↑masks : List Std.U16).length := by scalar_tac
      have h4 : pc.val < 4096 := by scalar_tac
      rw [memvalid1_post, UScalar.val_and, i_post, masksOf]
      simp only [h4, ↓reduceIte]
      rw [getElem!_pos (↑masks : List Std.U16) pc.val hpm]
    simp only [global_simps] at *
    have hk := hpc.1
    simp only [knownCodes, List.mem_cons, List.not_mem_nil, or_false] at hk
    rcases hk with h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h
    all_goals simp only [h, condCodes, knownCodes, List.mem_cons, List.not_mem_nil, or_false] at hpc
    all_goals norm_num at hpc
    all_goals simp only [UScalar.eq_equiv, toLinux]
    all_goals simp only [h]
    all_goals simp [Linux.BPF_LD, Linux.BPF_LDX, Linux.BPF_ST, Linux.BPF_STX,
      Linux.BPF_JMP, Linux.BPF_MEM, Linux.BPF_JA, Linux.condJump, Linux.condCodes, Linux.BPF_JEQ,
      Linux.BPF_JGT, Linux.BPF_JGE, Linux.BPF_JSET, Linux.BPF_K, Linux.BPF_X]
    all_goals step*
    all_goals try (rw [x_post]; simp only [h, condCodes]; simp; step*)
    all_goals try scalar_tac
    all_goals subst_vars
    all_goals try simp (disch := scalar_tac) only [masksOf_set]
    all_goals try congr 1
    all_goals try (rw [or_bit_u16 memvalid _ _ (by assumption)]; simp_all [bit_mod])
    all_goals try (congr 1)
    all_goals try (congr 1)
    all_goals try scalar_tac
    all_goals try (rw [x_post, UScalar.val_and, masksOf_get, hmv]; congr 2; scalar_tac)
    all_goals try (simp_all [masksOf_get]; done)
    all_goals try (rw [x_post, UScalar.val_and, masksOf_get, masksOf_set _ _ _ (by scalar_tac), hmv]; apply update_read_eq)
    all_goals try scalar_tac
    all_goals try (simp_all [masksOf_get]; done)
    -- A load of a scratch word: one stored goes on, one not ends with false.
    all_goals
      have hx : x.val = (memvalid.val &&& masksOf masks pc.val) &&& 1 <<< (↑insns : List Insn)[pc.val].k.val := by
        simp_all [bit_mod]
      by_cases hz : x = 0#u16
      · have hc : (memvalid.val &&& masksOf masks pc.val) &&& 1 <<< (↑insns : List Insn)[pc.val].k.val = 0 := by
          rw [← hx, hz]; rfl
        simp only [hz, bne_self_eq_false, hc, ↓reduceIte]
        exact WP.spec_mono (loads_after_stores_loop_false _ _ _ _ _) (fun r hr => hr)
      · have hc : ¬ (memvalid.val &&& masksOf masks pc.val) &&& 1 <<< (↑insns : List Insn)[pc.val].k.val = 0 := by
          rw [← hx]; intro h0; exact hz (UScalar.eq_of_val_eq (by simpa using h0))
        have ht : (x != 0#u16) = true := by simpa using hz
        rw [ht]
        simp only [hc, ↓reduceIte]
        refine WP.spec_mono (loads_after_stores_loop_eq insns n hn hmax hall masks memvalid1 pc1) ?_
        intro r hr
        rw [hr, hmv, pc1_post]
  · simp only [hlt, ↓reduceIte, WP.spec_ok]
    rw [Linux.loadAndStores]
    have : ¬ pc.val < (linuxFilter insns).length := by
      simp [linuxFilter]; scalar_tac
    simp [this]
termination_by n.val - pc.val
decreasing_by all_goals scalar_tac

end fwe_seccomp

namespace fwe_seccomp

/-- `loads_after_stores` is `check_load_and_stores`. -/
theorem loads_after_stores_eq (insns : Slice Insn) (hmax : insns.length ≤ 4096)
    (hall : AllOk insns) :
    loads_after_stores insns ⦃ r => r = Linux.checkLoadAndStores (linuxFilter insns) ⦄ := by
  unfold loads_after_stores
  have h := loads_after_stores_loop_eq insns (Slice.len insns) (by simp) (by simpa using hmax) hall
    (Array.repeat 4096#usize 65535#u16) 0#u16 0#usize
  have hm : masksOf (Array.repeat 4096#usize 65535#u16) = fun _ => 0xffff := by
    funext i
    unfold masksOf
    split
    · rename_i hi
      rw [Array.repeat_val]
      have hl : i < (List.replicate (4096#usize).val (65535#u16)).length := by
        rw [List.length_replicate]; simpa using hi
      rw [getElem!_pos (List.replicate (4096#usize).val (65535#u16)) i hl, List.getElem_replicate]
      rfl
    · rfl
  rw [hm] at h
  exact WP.spec_mono h (fun r hr => by rw [hr]; rfl)

/-- Every instruction passes `insn_ok`'s checks exactly when every one
passes `bpf_check_classic`'s and `seccomp_check_filter`'s. -/
theorem allOk_iff (anc : Linux.SockFilter → Bool) (insns : Slice Insn) :
    AllOk insns ↔
      ((List.range (linuxFilter insns).length).all
          (fun pc => Linux.classicInsnOk anc (linuxFilter insns).length pc (linuxFilter insns)[pc]!)
          = true ∧
        Linux.seccompCheckFilter (linuxFilter insns) = true) := by
  have hlen : (linuxFilter insns).length = insns.length := by simp [linuxFilter]
  have hget : ∀ j (hj : j < insns.length),
      (linuxFilter insns)[j]! = toLinux ((↑insns : List Insn)[j]!) := by
    intro j hj
    have h1 : j < (linuxFilter insns).length := by rw [hlen]; exact hj
    have h2 : j < (↑insns : List Insn).length := by simpa using hj
    rw [getElem!_pos _ j h1, getElem!_pos (↑insns : List Insn) j h2]
    simp [linuxFilter]
  simp only [AllOk, Linux.seccompCheckFilter, List.all_eq_true, List.mem_range, hlen]
  constructor
  · intro h
    refine ⟨fun pc hpc => ?_, fun x hx => ?_⟩
    · rw [hget pc hpc]; exact ((insnOk_iff anc _ _ _).mp (h pc hpc)).1
    · obtain ⟨j, hj, rfl⟩ := List.getElem_of_mem hx
      have hj' : j < insns.length := by rw [← hlen]; exact hj
      rw [← getElem!_pos (linuxFilter insns) j hj, hget j hj']
      exact ((insnOk_iff anc _ _ _).mp (h j hj')).2
  · rintro ⟨hc, hs⟩ j hj
    apply (insnOk_iff anc _ _ _).mpr
    refine ⟨?_, ?_⟩
    · have := hc j hj; rwa [hget j hj] at this
    · have hj1 : j < (linuxFilter insns).length := by rw [hlen]; exact hj
      have := hs _ (List.getElem_mem hj1)
      rwa [← getElem!_pos (linuxFilter insns) j hj1, hget j hj] at this

/-- `check` accepts exactly the filters Linux installs as seccomp filters
(`Linux.accepts`), whatever ancillary loads Linux knows. -/
theorem check_eq_linux (anc : Linux.SockFilter → Bool) (insns : Slice Insn) :
    check insns ⦃ b => b = Linux.accepts anc (linuxFilter insns) ⦄ := by
  have hlen : (linuxFilter insns).length = insns.length := by simp [linuxFilter]
  unfold check
  simp only [global_simps]
  split
  · rename_i h0
    have : insns.length = 0 := by scalar_tac
    simp [Linux.accepts, hlen, this]
  · split
    · rename_i _ hbig
      have : insns.length > 4096 := by scalar_tac
      simp [Linux.accepts, hlen, this, Linux.BPF_MAXINSNS]
    · rename_i h0 hbig
      have hmax : insns.length ≤ 4096 := by scalar_tac
      apply WP.spec_bind (check_loop_spec insns _ (by simp) (by scalar_tac) true 0#usize
        (by simp) (by simp))
      intro ok1 hok1
      split
      · rename_i hok
        have hall := hok1.mp hok
        obtain ⟨hcls, hsec⟩ := (allOk_iff anc insns).mp hall
        have hpos : 0 < insns.length := by scalar_tac
        step as ⟨i, hi⟩
        step as ⟨i1, hi1⟩
        have hb : insns.length - 1 < (linuxFilter insns).length := by omega
        have hlast : (linuxFilter insns).getLast? = some (toLinux i1) := by
          rw [List.getLast?_eq_getElem?, hlen, List.getElem?_eq_getElem (by omega)]
          simp [linuxFilter, hi1, hi]
        have hacc : Linux.accepts anc (linuxFilter insns) =
            (decide (i1.code.val = 6 ∨ i1.code.val = 22) &&
              Linux.checkLoadAndStores (linuxFilter insns)) := by
          have h0' : ¬ (linuxFilter insns).length = 0 := by omega
          have h1' : ¬ (linuxFilter insns).length > Linux.BPF_MAXINSNS := by
            simp [Linux.BPF_MAXINSNS]; omega
          unfold Linux.accepts Linux.bpfCheckClassic
          rw [hcls, hsec, hlast]
          simp [h0', h1', toLinux, Linux.BPF_RET, Linux.BPF_K, Linux.BPF_A]
        split
        · split
          · rename_i hk ha
            simp only [WP.spec_ok, hacc]
            simp_all
          · rename_i hk ha
            refine WP.spec_mono (loads_after_stores_eq insns hmax hall) ?_
            intro r hr
            rw [hr, hacc]
            simp_all
        · rename_i hk
          refine WP.spec_mono (loads_after_stores_eq insns hmax hall) ?_
          intro r hr
          rw [hr, hacc]
          simp_all
      · rename_i hok
        have hn : ¬ AllOk insns := fun h => hok (hok1.mpr h)
        rw [allOk_iff anc insns] at hn
        simp only [WP.spec_ok]
        simp only [Linux.accepts, Linux.bpfCheckClassic]
        cases hc : (List.range (linuxFilter insns).length).all
            (fun pc => Linux.classicInsnOk anc (linuxFilter insns).length pc (linuxFilter insns)[pc]!)
        · simp
        · have hs : Linux.seccompCheckFilter (linuxFilter insns) = false := by
            cases h : Linux.seccompCheckFilter (linuxFilter insns)
            · rfl
            · exact absurd ⟨hc, h⟩ hn
          rw [hs]; simp

end fwe_seccomp

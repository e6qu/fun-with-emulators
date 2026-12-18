import Mathlib.Logic.Function.Basic
/-!
# Linux's checks of a seccomp filter

Linux installs a seccomp filter (`seccomp(SECCOMP_SET_MODE_FILTER)`,
`prctl(PR_SET_SECCOMP)`) only if it passes, in this order:

- `bpf_check_basics_ok` (`net/core/filter.c`): 1 to `BPF_MAXINSNS`
  instructions;
- `bpf_check_classic` (`net/core/filter.c`): each instruction's code in
  `chk_code_allowed`'s table and its operands checked by code, the last a
  return, and `check_load_and_stores`: no scratch word loaded on any path
  before a store to it;
- `seccomp_check_filter` (`kernel/seccomp.c`): each code on seccomp's own
  list, and each word load aligned and inside `struct seccomp_data`.

Each is written here as Linux v7.3 has it, over a filter of natural
numbers (`struct sock_filter`'s fields), each failure `-EINVAL` as `false`.
`bpf_check_classic` lets a load at `SKF_AD_OFF` or past it through only if
`bpf_anc_helper` knows it as an ancillary load: that is the parameter
`anc`, as seccomp refuses every such load whatever it is.
-/
namespace Linux

/-- `struct sock_filter`. -/
structure SockFilter where
  code : Nat
  jt : Nat
  jf : Nat
  k : Nat
  deriving Inhabited

-- `include/uapi/linux/bpf_common.h`, `include/uapi/linux/filter.h`.
def BPF_LD : Nat := 0x00
def BPF_LDX : Nat := 0x01
def BPF_ST : Nat := 0x02
def BPF_STX : Nat := 0x03
def BPF_ALU : Nat := 0x04
def BPF_JMP : Nat := 0x05
def BPF_RET : Nat := 0x06
def BPF_MISC : Nat := 0x07
def BPF_W : Nat := 0x00
def BPF_H : Nat := 0x08
def BPF_B : Nat := 0x10
def BPF_IMM : Nat := 0x00
def BPF_ABS : Nat := 0x20
def BPF_IND : Nat := 0x40
def BPF_MEM : Nat := 0x60
def BPF_LEN : Nat := 0x80
def BPF_MSH : Nat := 0xa0
def BPF_ADD : Nat := 0x00
def BPF_SUB : Nat := 0x10
def BPF_MUL : Nat := 0x20
def BPF_DIV : Nat := 0x30
def BPF_OR : Nat := 0x40
def BPF_AND : Nat := 0x50
def BPF_LSH : Nat := 0x60
def BPF_RSH : Nat := 0x70
def BPF_NEG : Nat := 0x80
def BPF_MOD : Nat := 0x90
def BPF_XOR : Nat := 0xa0
def BPF_JA : Nat := 0x00
def BPF_JEQ : Nat := 0x10
def BPF_JGT : Nat := 0x20
def BPF_JGE : Nat := 0x30
def BPF_JSET : Nat := 0x40
def BPF_K : Nat := 0x00
def BPF_X : Nat := 0x08
def BPF_A : Nat := 0x10
def BPF_TAX : Nat := 0x00
def BPF_TXA : Nat := 0x80
def BPF_MAXINSNS : Nat := 4096
def BPF_MEMWORDS : Nat := 16
def SKF_AD_OFF : Nat := 0xfffff000
/-- `sizeof(struct seccomp_data)`. -/
def SECCOMP_DATA_LEN : Nat := 64

/-- `chk_code_allowed`'s table: the codes `bpf_check_classic` takes. -/
def chkCodes : List Nat := [
    -- 32 bit ALU operations
    BPF_ALU ||| BPF_ADD ||| BPF_K, BPF_ALU ||| BPF_ADD ||| BPF_X,
    BPF_ALU ||| BPF_SUB ||| BPF_K, BPF_ALU ||| BPF_SUB ||| BPF_X,
    BPF_ALU ||| BPF_MUL ||| BPF_K, BPF_ALU ||| BPF_MUL ||| BPF_X,
    BPF_ALU ||| BPF_DIV ||| BPF_K, BPF_ALU ||| BPF_DIV ||| BPF_X,
    BPF_ALU ||| BPF_MOD ||| BPF_K, BPF_ALU ||| BPF_MOD ||| BPF_X,
    BPF_ALU ||| BPF_AND ||| BPF_K, BPF_ALU ||| BPF_AND ||| BPF_X,
    BPF_ALU ||| BPF_OR ||| BPF_K, BPF_ALU ||| BPF_OR ||| BPF_X,
    BPF_ALU ||| BPF_XOR ||| BPF_K, BPF_ALU ||| BPF_XOR ||| BPF_X,
    BPF_ALU ||| BPF_LSH ||| BPF_K, BPF_ALU ||| BPF_LSH ||| BPF_X,
    BPF_ALU ||| BPF_RSH ||| BPF_K, BPF_ALU ||| BPF_RSH ||| BPF_X,
    BPF_ALU ||| BPF_NEG,
    -- Load instructions
    BPF_LD ||| BPF_W ||| BPF_ABS, BPF_LD ||| BPF_H ||| BPF_ABS,
    BPF_LD ||| BPF_B ||| BPF_ABS, BPF_LD ||| BPF_W ||| BPF_LEN,
    BPF_LD ||| BPF_W ||| BPF_IND, BPF_LD ||| BPF_H ||| BPF_IND,
    BPF_LD ||| BPF_B ||| BPF_IND, BPF_LD ||| BPF_IMM,
    BPF_LD ||| BPF_MEM, BPF_LDX ||| BPF_W ||| BPF_LEN,
    BPF_LDX ||| BPF_B ||| BPF_MSH, BPF_LDX ||| BPF_IMM,
    BPF_LDX ||| BPF_MEM,
    -- Store instructions
    BPF_ST, BPF_STX,
    -- Misc instructions
    BPF_MISC ||| BPF_TAX, BPF_MISC ||| BPF_TXA,
    -- Return instructions
    BPF_RET ||| BPF_K, BPF_RET ||| BPF_A,
    -- Jump instructions
    BPF_JMP ||| BPF_JA,
    BPF_JMP ||| BPF_JEQ ||| BPF_K, BPF_JMP ||| BPF_JEQ ||| BPF_X,
    BPF_JMP ||| BPF_JGE ||| BPF_K, BPF_JMP ||| BPF_JGE ||| BPF_X,
    BPF_JMP ||| BPF_JGT ||| BPF_K, BPF_JMP ||| BPF_JGT ||| BPF_X,
    BPF_JMP ||| BPF_JSET ||| BPF_K, BPF_JMP ||| BPF_JSET ||| BPF_X]

/-- `chk_code_allowed`. -/
def chkCodeAllowed (code : Nat) : Bool := code ∈ chkCodes

/-- The conditional jumps `bpf_check_classic` and `check_load_and_stores`
name. -/
def condCodes : List Nat :=
  [BPF_JMP ||| BPF_JEQ ||| BPF_K, BPF_JMP ||| BPF_JEQ ||| BPF_X,
    BPF_JMP ||| BPF_JGE ||| BPF_K, BPF_JMP ||| BPF_JGE ||| BPF_X,
    BPF_JMP ||| BPF_JGT ||| BPF_K, BPF_JMP ||| BPF_JGT ||| BPF_X,
    BPF_JMP ||| BPF_JSET ||| BPF_K, BPF_JMP ||| BPF_JSET ||| BPF_X]

def condJump (code : Nat) : Bool := code ∈ condCodes

/-- `bpf_check_classic`'s check of instruction `f` at `pc` of a filter of
`flen`: its code allowed, then the operands its `switch` checks. -/
def classicInsnOk (anc : SockFilter → Bool) (flen pc : Nat) (f : SockFilter) : Bool :=
  chkCodeAllowed f.code &&
  (if f.code = BPF_ALU ||| BPF_DIV ||| BPF_K ∨ f.code = BPF_ALU ||| BPF_MOD ||| BPF_K then
    -- Check for division by zero
    f.k ≠ 0
  else if f.code = BPF_ALU ||| BPF_LSH ||| BPF_K ∨ f.code = BPF_ALU ||| BPF_RSH ||| BPF_K then
    f.k < 32
  else if f.code = BPF_LD ||| BPF_MEM ∨ f.code = BPF_LDX ||| BPF_MEM ∨ f.code = BPF_ST ∨
      f.code = BPF_STX then
    -- Check for invalid memory addresses
    f.k < BPF_MEMWORDS
  else if f.code = BPF_JMP ||| BPF_JA then
    f.k < flen - pc - 1
  else if condJump f.code then
    -- Both conditionals must be safe
    pc + f.jt + 1 < flen ∧ pc + f.jf + 1 < flen
  else if f.code = BPF_LD ||| BPF_W ||| BPF_ABS ∨ f.code = BPF_LD ||| BPF_H ||| BPF_ABS ∨
      f.code = BPF_LD ||| BPF_B ||| BPF_ABS then
    -- Ancillary operation unknown or unsupported
    anc f || f.k < SKF_AD_OFF
  else true)

/-- `check_load_and_stores` from instruction `pc` on, with `masks` the words
stored on every jump to each instruction, and `memvalid` those stored on
the way to this one: `false` at a load of a word not stored. -/
def loadAndStores (filter : List SockFilter) (masks : Nat → Nat) (memvalid : Nat)
    (pc : Nat) : Bool :=
  if h : pc < filter.length then
    let f := filter[pc]
    let memvalid := memvalid &&& masks pc
    if f.code = BPF_ST ∨ f.code = BPF_STX then
      loadAndStores filter masks ((memvalid ||| (1 <<< f.k)) &&& 0xffff) (pc + 1)
    else if f.code = BPF_LD ||| BPF_MEM ∨ f.code = BPF_LDX ||| BPF_MEM then
      if memvalid &&& (1 <<< f.k) = 0 then false
      else loadAndStores filter masks memvalid (pc + 1)
    else if f.code = BPF_JMP ||| BPF_JA then
      -- A jump must set masks on target
      let t := pc + 1 + f.k
      loadAndStores filter (Function.update masks t (masks t &&& memvalid)) 0xffff (pc + 1)
    else if condJump f.code then
      -- A jump must set masks on targets
      let t := pc + 1 + f.jt
      let masks := Function.update masks t (masks t &&& memvalid)
      let e := pc + 1 + f.jf
      let masks := Function.update masks e (masks e &&& memvalid)
      loadAndStores filter masks 0xffff (pc + 1)
    else loadAndStores filter masks memvalid (pc + 1)
  else true
termination_by filter.length - pc

/-- `check_load_and_stores`: every mask all ones (`memset` of 0xff), no
word stored at the start. -/
def checkLoadAndStores (filter : List SockFilter) : Bool :=
  loadAndStores filter (fun _ => 0xffff) 0 0

/-- `bpf_check_classic`. -/
def bpfCheckClassic (anc : SockFilter → Bool) (filter : List SockFilter) : Bool :=
  (List.range filter.length).all (fun pc => classicInsnOk anc filter.length pc filter[pc]!) &&
  -- Last instruction must be a RET code
  (match filter.getLast? with
    | some f => decide (f.code = BPF_RET ||| BPF_K ∨ f.code = BPF_RET ||| BPF_A)
    | none => false) &&
  checkLoadAndStores filter

/-- The codes `seccomp_check_filter` keeps as they are, or rewrites as
its own (its word load it checks itself). -/
def seccompCodes : List Nat :=
    [BPF_LD ||| BPF_W ||| BPF_LEN, BPF_LDX ||| BPF_W ||| BPF_LEN,
      -- Explicitly include allowed calls.
      BPF_RET ||| BPF_K, BPF_RET ||| BPF_A,
      BPF_ALU ||| BPF_ADD ||| BPF_K, BPF_ALU ||| BPF_ADD ||| BPF_X,
      BPF_ALU ||| BPF_SUB ||| BPF_K, BPF_ALU ||| BPF_SUB ||| BPF_X,
      BPF_ALU ||| BPF_MUL ||| BPF_K, BPF_ALU ||| BPF_MUL ||| BPF_X,
      BPF_ALU ||| BPF_DIV ||| BPF_K, BPF_ALU ||| BPF_DIV ||| BPF_X,
      BPF_ALU ||| BPF_AND ||| BPF_K, BPF_ALU ||| BPF_AND ||| BPF_X,
      BPF_ALU ||| BPF_OR ||| BPF_K, BPF_ALU ||| BPF_OR ||| BPF_X,
      BPF_ALU ||| BPF_XOR ||| BPF_K, BPF_ALU ||| BPF_XOR ||| BPF_X,
      BPF_ALU ||| BPF_LSH ||| BPF_K, BPF_ALU ||| BPF_LSH ||| BPF_X,
      BPF_ALU ||| BPF_RSH ||| BPF_K, BPF_ALU ||| BPF_RSH ||| BPF_X,
      BPF_ALU ||| BPF_NEG,
      BPF_LD ||| BPF_IMM, BPF_LDX ||| BPF_IMM,
      BPF_MISC ||| BPF_TAX, BPF_MISC ||| BPF_TXA,
      BPF_LD ||| BPF_MEM, BPF_LDX ||| BPF_MEM,
      BPF_ST, BPF_STX,
      BPF_JMP ||| BPF_JA,
      BPF_JMP ||| BPF_JEQ ||| BPF_K, BPF_JMP ||| BPF_JEQ ||| BPF_X,
      BPF_JMP ||| BPF_JGE ||| BPF_K, BPF_JMP ||| BPF_JGE ||| BPF_X,
      BPF_JMP ||| BPF_JGT ||| BPF_K, BPF_JMP ||| BPF_JGT ||| BPF_X,
      BPF_JMP ||| BPF_JSET ||| BPF_K, BPF_JMP ||| BPF_JSET ||| BPF_X]

/-- `seccomp_check_filter`'s check of one instruction. -/
def seccompInsnOk (f : SockFilter) : Bool :=
  if f.code = BPF_LD ||| BPF_W ||| BPF_ABS then
    -- 32-bit aligned and not out of bounds.
    f.k < SECCOMP_DATA_LEN ∧ f.k &&& 3 = 0
  else f.code ∈ seccompCodes

/-- `seccomp_check_filter`. -/
def seccompCheckFilter (filter : List SockFilter) : Bool :=
  filter.all seccompInsnOk

/-- Whether Linux installs `filter` as a seccomp filter. -/
def accepts (anc : SockFilter → Bool) (filter : List SockFilter) : Bool :=
  -- bpf_check_basics_ok
  !(filter.length = 0 ∨ filter.length > BPF_MAXINSNS) &&
  bpfCheckClassic anc filter && seccompCheckFilter filter

end Linux

# Specs, proofs and checks of fwe's code

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in BCP 14
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)
when, and only when, they appear in all capitals, as shown here.

This document is how fwe's formal specs, proofs and the checks that keep
them honest work, how each is tied to the code, and how to write or change
one. How to build, test and deliver work is in [AGENTS.md](AGENTS.md).

## What is checked, and how

| What | Tool | Where | Run by |
|---|---|---|---|
| Protocols between threads and processes (the signal limit's hold, the mailbox, the job stop (each thread's park, and a tracer's attach of one of its threads) and a `SIGKILL` of a stopped process, the shared futex table, the locks of shared memory, a `wait`'s wake, the descriptor table's hand-over and a call waiting for a descriptor handed over, a routed I/O signal's wake, an open waiting on a lease break, a tracer's request of a tracee that ends, `/proc`'s thread state, the hold-out around a fork, the file store's recovery from a holder killed partway, a process's end and the guest's `SIGKILL` that ends it, a creating open of a host file while other processes make and unlink its name, a translated block kept in step with code the program changes and flushes, a FIFO's hang-up an edge-triggered epoll set is told of while readers in other processes, one of them killed as it reads, take its data and make the host forget its end, and opens of the FIFO while fwe keeps that end marked, NT synchronization objects' waits and posts between processes, the kernel lock's writers' mutex, taken by a thread that finds it free and in turn past a bound, a prepared image kept by processes preparing the same code at once and mapped by others) | TLA+, TLC | [verify/tla](verify/tla) | `tools/check-tla.sh` |
| A run's steps of a spec are a behaviour of it (trace validation) | TLC | [verify/tla/trace](verify/tla/trace) | `tools/check-tla.sh traces DIR` |
| The shared-memory handshakes the specs take as atomic, under Arm's memory model | herd7 | [verify/litmus](verify/litmus) | `tools/check-litmus.sh` |
| Rust code kept to what Aeneas translates (`crates/seccomp`, `crates/pageprot`, `crates/addrspace`) | Lean, Charon, Aeneas | [verify/lean](verify/lean) | `tools/check-lean.sh` |
| The system-call gate's assembly | Lean, on a model of the instructions | [verify/lean/Fwe/Gate](verify/lean/Fwe/Gate), [verify/arm](verify/arm) | `tools/check-lean.sh` |
| The model of the instructions against the hardware | clang, Lean | [verify/arm](verify/arm) | `tools/check-lean.sh cosim` |
| Each `unsafe` block's class | a lint | every crate | `python3 tools/check-unsafe.py` |
| Lock-free code against every order of its threads' steps | loom | `crates/kernel/src/models.rs` | `RUSTFLAGS="--cfg loom" cargo test -p fwe-kernel --lib models` |

CI runs every one: the TLA+ specs, their traces' check and the litmus
tests in the `Model checks` job (the traces on macOS, in the `Test` job,
which runs the code they come from), the Lean proofs in `Proofs`, the
model against the hardware in `Test`, the lint in `Lint and unit tests`.

## Assumptions

A proof or a check is only as good as what it takes for granted. What fwe's
take is listed here, and the rules below keep anything else from coming
in.

- **What is proved MUST NOT be assumed.** A spec's property, a theorem's
  conclusion, MUST NOT be an axiom, a hypothesis or an invariant handed in
  under another name. A theorem takes what fwe's other code or the machine
  does as a hypothesis: a structure of named claims (the index's and the
  pool's laws, `Lawful`, `Valued`, `LawfulPool`, `EditLaw`; the gate's
  `Layout` and `Comes`), never an `axiom`.
- **A hypothesis MUST be shown to hold together.** Each law has a model in
  a `*Model.lean` file, a definition whose type is the law
  (`IndexModel.lean`, `PoolModel.lean`): laws that contradicted one another
  would make every theorem that takes them say nothing. fwe's own
  implementations are tested against the laws in their crates' unit tests
  (`the_index_keeps_the_laws_the_proofs_take`,
  `the_pool_keeps_the_laws_the_proofs_take`).
- **What the code checks is proved from its check, not assumed.** Where
  the Rust asserts a condition (a range inside the pool, a range outside
  the host's window), the theorem says: the call panics exactly when the
  condition fails, or it succeeds and keeps the invariant.
- **A spec MUST be shown able to fail.** Each TLA+ spec has a
  `NAME_CASE.fails.cfg` for every choice of the code's that its property
  rests on, set the other way, and TLC MUST find the property violated
  there; each litmus test has a `NAME_CASE.fails.litmus` with one ordering
  weakened, whose outcome herd7 MUST allow. Each action of a spec MUST
  take a step in some behaviour (TLC's coverage): a step that never does
  is a part of the protocol the check says nothing of.

What fwe's specs and proofs take on trust:

- Lean's kernel and its three axioms: propositional extensionality,
  `Classical.choice`, `Quot.sound`. No proof uses native evaluation
  (`native_decide`, `bv_decide`), which would add the compiler.
- Charon's and Aeneas's translation of the Rust into Lean, and the Rust
  compiler's of the same Rust into machine code.
- The model of the A64 instructions in [verify/arm](verify/arm/Arm/Model.lean):
  taken as the hardware's on the evidence of `cosim`, which runs every form
  it has on the machine from random registers and memory, and of the
  manual. Aligned accesses only; which bits of `FPCR` and `FPSR` a write
  keeps is the machine's, taken from what it was seen to keep.
- That Rust's atomics compile on arm64 to the instructions the litmus
  tests name (SeqCst: `LDAR`, `STLR` and the LSE read-modify-writes ending
  `AL`; Relaxed: `LDR`, `STR`), and that Apple's cores keep Arm's memory
  model (`aarch64.cat`), which herd7 checks the tests against.
- TLC's search, within each spec's bounds (its `.cfg`'s constants): a
  spec says nothing of more threads or slots than it is checked with.
- That a trace is what the code did: each step is written as the code
  takes it (`fwe_kernel::trace::spec_step`), the words it read and wrote
  with it.

## The checks that keep them honest

`tools/check-lean.sh` fails when:

- the translation Aeneas makes again (`tools/gen-lean.sh`), or the gate's
  instructions read again from `crates/native/src/gate.rs`
  (`tools/gen-gate.py`), differ from what is committed: the proofs are of
  the code as it is;
- a proof file (all but those a tool wrote, with the instructions' model)
  declares an `axiom` or an `opaque` constant, uses `implemented_by`,
  `extern`, `unsafe`, `native_decide`, `bv_decide`, `ofReduceBool`,
  `debug.skipKernelTC`, `sorry` or `admit` (`tools/lean-pins.py check`);
- a law has no model;
- a theorem uses `sorry` or rests on an axiom beyond Lean's own three;
- what the proofs state differs from
  [verify/lean/pinned.txt](verify/lean/pinned.txt): every theorem's
  statement and axioms, every definition and structure of a proof file,
  the model's included. A change to what is proved is a change of that
  file, which review sees; the check prints the difference and the file
  as it would now be;
- Lean's kernel, checking each built module again (`leanchecker`),
  refuses one.

`tools/check-tla.sh` fails when a spec's check finds an error, a
`.fails.cfg` finds none, an action is never taken, or a trace is no
behaviour of its spec. `tools/check-litmus.sh` fails when a test's
forbidden outcome is allowed, a canary's is forbidden, or a line of the
code a test stands for ([verify/litmus/anchors.txt](verify/litmus/anchors.txt))
is no longer there.

## Writing and changing them

### A TLA+ spec

1. `verify/tla/NAME.tla` models one protocol, each step one atomic
   operation of the code, its header naming the code's functions and
   saying what each constant chooses and which value is the code's.
2. `NAME.cfg` sets the constants as the code is, and its invariants;
   `NAME_CASE.fails.cfg` sets one choice the other way. `CHECK_DEADLOCK
   FALSE` where the protocol stops by design.
3. The code's comments that the spec is of SHOULD name it
   (`verify/tla/NAME.tla`), so a change to the code finds it.
4. A change to the code a spec models MUST change the spec with it, or
   say in the spec why it does not.

### A bug found

A bug found in a protocol between threads or processes (a race, a lost
wake, a hang, a step done twice, a lock held at an end) MUST come with
the spec that finds it, in the PR that fixes it: the spec of its protocol,
or a new one, takes the choice the code got wrong as a constant, and a
`NAME_CASE.fails.cfg` sets it as the code had it, where TLC MUST find the
property the bug broke violated. A spec checks what its protocol MUST
keep from happening as an invariant, and what MUST come to happen (a kill
ends the process, a waiter is woken) as a temporal property (`PROPERTIES`,
`P ~> Q`), under the fairness the code gives: `WF_vars` or `SF_vars` on
the steps nothing can keep from being taken, none on what the program
might never do. A bug in code Aeneas translates MUST come with a theorem
that rules it out; one in a shared-memory handshake, with a litmus test
that forbids it.

### A trace of a spec's steps

A spec whose steps are each one atomic operation of the code can be
checked against what the code did:

1. The code tells each step to the trace file:
   `crate::trace::spec_step("NAME", "step", &[("field", value), ...])`,
   async-signal-safe, written only when the run traces to a file
   (`--strace-file`). A step that reads and writes a word gives both
   (`old`, `new`), so the order of two threads' steps is pinned by what
   each saw.
2. `verify/tla/trace/NAMETrace.tla` extends the spec and `NAMELog`
   (`tools/spec-trace.py` makes it from the file: each thread's steps in
   its order) and maps each step to the spec's action; TLC looks for an
   order of the threads' steps that is a behaviour, which violates
   `NotDone` in its last state. `NAMETrace.cfg` binds the spec's
   constants to what the trace holds.
3. A test runs the code with `FWE_SPEC_TRACES` set, writing `NAME.trace`
   there, alone (no other process changes what the spec models
   meanwhile); CI runs it in its own step, then
   `tools/check-tla.sh traces DIR`. The shared futex table's is
   `the_shared_futex_table_takes_its_specs_steps`.

### A litmus test

`verify/litmus/NAME.litmus` writes a handshake in the instructions the
code's atomics compile to, with the outcome that breaks the protocol as
its `exists`; `NAME_CASE.fails.litmus` weakens one ordering. Each line of
the code it stands for goes in `anchors.txt` (`NAME|FILE|LINE`), exactly
as written there.

### A Lean proof of Rust code

1. The Rust is kept to what Charon and Aeneas translate (loops without an
   early return, no trait objects, no references into collections), in a
   crate of its own with no dependencies (`crates/seccomp`,
   `crates/pageprot`, `crates/addrspace`); `tools/gen-lean.sh` names the
   crates and translates them into `verify/lean/Fwe/NAME/{Types,Funs}.lean`,
   which are committed as made.
2. The proofs go in other files of `verify/lean/Fwe/NAME`, imported by
   `verify/lean/Fwe.lean`. What the code takes of code it does not see (a
   trait's implementation) is a law: a structure of claims a theorem takes
   as a hypothesis, with a model in a `*Model.lean` file and a unit test of
   fwe's implementation against it.
3. `verify/lean/pinned.txt` is updated with the change, from the file
   `tools/check-lean.sh` prints, and the change to it is reviewed as the
   change to what is proved.

### The instructions' model and the gate

The gate's proofs are on [verify/arm/Arm/Model.lean](verify/arm/Arm/Model.lean),
a package with no dependencies. A form of instruction the gate or a stub
takes that the model lacks MUST be added in four places together: the
model (`Insn`, `exec`), the assembler of `tools/arm_asm.py`, the cases of
`tools/arm-cosim.py`, and the theorems. A change to the gate's assembly
changes `verify/lean/Fwe/Gate/Code.lean` (`tools/gen-gate.py`), and the
proofs MUST hold of it. The stubs that call the gate are made as words
(`crates/native/src/rewrite.rs`); a unit test checks a system call's stub
is, word for word, its instructions' text as clang assembles it, each of
them a form the model has but the literal load, the call and the branch
back (`a_system_call_stub_is_the_assembly_it_names`).

### `unsafe` code

Each `unsafe` block's class, and the safe wrappers of plain host calls,
are conventions of [AGENTS.md](AGENTS.md#conventions), which
`tools/check-unsafe.py` checks. The classes say which of the checks above
reaches a block: the `asm` class's are the gate's and the rewriter's,
proved and tested here; the `shared` class's are the handshakes the specs
and litmus tests are of.

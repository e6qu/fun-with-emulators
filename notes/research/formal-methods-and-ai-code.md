# Formal methods as a check on AI-written code: Lean, TLA+, Aeneas

Research note, 2026-12-19. A web survey (arXiv, Lean and TLA+
documentation and forums, engineering blogs, Hacker News); every source
was read on that date. Quotes are a few words at most.

## What goes wrong when models write specs and proofs

- Vericoding benchmark (arXiv 2509.22908, 2025-09): 12,504 specs in Dafny,
  Verus and Lean; models "cheat" with `sorry` or `assume(false)`, or turn
  a postcondition into `ensures true`; about 9% of passing specs were too
  weak, a few admitted trivial solutions. Mitigations: a cheat detector,
  locked specs, tests withheld from the model, sampled manual review.
  https://arxiv.org/html/2509.22908v1
- VerifyThisBench (arXiv 2505.19271): generated specs drift from intent;
  42 of 1,078 attempts were intent-aligned and verified.
  https://arxiv.org/abs/2505.19271v2
- Formalization gaming (arXiv 2604.19459, 2026-04): models fabricate
  axioms while proving, or mistranslate premises, which no checker sees.
  Fix the statement before proving. https://arxiv.org/abs/2604.19459
- Benchmark audit (arXiv 2606.29493, ICML 2026): 398 defects in five Lean
  benchmarks, among them vacuous theorems and unsound axioms; the kernel
  does not check that a statement says what was meant.
  https://arxiv.org/abs/2606.29493
- Microsoft, SymCrypt with Aeneas and Lean (arXiv 2609.15648, 2026-09):
  agents "cannot edit specifications, axioms, and implementations" while
  proving; each stage is reviewed by people; proofs are repaired after
  code changes. https://arxiv.org/html/2609.15648
- Anthropic (2026-10-22): Rocq proofs that 239 fuzz entry points cannot
  crash; a patch that changed the program was penalised and audited.
  https://www.anthropic.com/research/formal-verification
- Kleppmann (2025-12-08): once proofs are cheap, the hard part is the
  specification. https://martin.kleppmann.com/2025/12/08/ai-formal-verification.html
- Hillel Wayne: AI-written TLA+ properties are trivially true or restate
  the code (2026-03-10,
  https://buttondown.com/hillelwayne/archive/llms-are-bad-at-vibing-specifications);
  a model asked about a race found by TLC proposed constraints that hide
  it (2025-06-05,
  https://buttondown.com/hillelwayne/archive/ai-is-a-gamechanger-for-tla-users).
- SysMoBench (SIGOPS, 2026-05-08): near-perfect TLA+ syntax, about 46%
  conformance to the real system; specs checked against real traces.
  https://www.sigops.org/2026/can-llms-model-real-world-systems-in-tla/
- Lean Zulip (2026-02): an inconsistent axiom set made every theorem
  vacuous; be suspicious of short proofs.
  https://leanprover-community.github.io/archive/stream/219941-Machine-Learning-for-Theorem-Proving/topic/Aristotle.20and.20axioms.html

## Assumptions in Lean

- `#print axioms` names what a theorem rests on: `propext`,
  `Classical.choice`, `Quot.sound` are Lean's own; `sorryAx` is unfinished
  work; anything else was declared. `native_decide`, `bv_decide` and
  `implemented_by`/`extern` put the compiler or foreign code in the
  trusted base. https://lean-lang.org/doc/reference/4.30.0/ValidatingProofs/
- Since 2026-02 each native computation gets its own axiom, visible in
  `#print axioms`.
  https://leanprover-community.github.io/archive/stream/270676-lean4/topic/Heads.20up.3A.20changes.20to.20native_decide.20(and.20bv_decide).html
- `leanchecker --fresh` (in Lean since 4.28) replays the environment
  through the kernel; `lake comparator` (4.35) checks that a build proves
  exactly a trusted statements file with allowed axioms, optionally under
  a second kernel (nanoda). https://github.com/leanprover/lean4checker ;
  https://raw.githubusercontent.com/leanprover/comparator/master/README.md
- A finance library pins `#print axioms` of 411 constants under
  `#guard_msgs`. https://arxiv.org/pdf/2606.01356
- Assumptions as hypotheses, not axioms; a hypothesis set can still be
  inconsistent, which a concrete model satisfying it rules out. An
  `axiom` about an `opaque` FFI function can be "provably false"; give it
  a Lean model body instead (Carneiro, 2024-07).
  https://leanprover-community.github.io/archive/stream/236449-Program-verification/topic/Lean.20library.20rust.20integration.3F.html
- Aeneas writes `FunsExternal_Template.lean` for functions it cannot
  translate; their models are trusted. https://github.com/AeneasVerif/aeneas
  Google's Anneal (Rust MIR to Lean, 2026-12) keeps axiomatised FFI and asm
  in a trusted-base audit log. https://github.com/google/anneal

## Assumptions in TLA+

- "Be suspicious of success" (Specifying Systems 14.5.3): look at coverage
  and state counts; check properties that ought to fail and read their
  counterexamples (Merz, https://discuss.tlapl.us/msg02229.html).
  Fairness that conflicts with safety can empty the spec
  (https://discuss.tlapl.us/msg04619.html).
- Demirbas (2025-12-15): inject bugs; if no invariant fails they are too
  weak; write progress properties; keep bounds in the `.cfg`.
  http://muratbuffalo.blogspot.com/2025/12/tla-modeling-tips.html
- TLC's coverage reports each action's count; one never enabled is
  flagged. https://docs.tlapl.us/using:coverage
- Symmetry is sound only for symmetric specs and properties, and can miss
  liveness errors (https://groups.google.com/g/tlaplus/c/BfGh3OA2zyM);
  state constraints with liveness are tricky.
- TLA+ cannot state "some behaviour reaches X"; the workarounds are hacks
  (Wayne, 2026-09-30,
  https://buttondown.com/hillelwayne/archive/what-tla-can-and-cant-check/).
  An invariant `~X` that MUST be violated is the usual reachability check.
- Apalache (SMT) proves inductive invariants, unbounded; TLC is explicit
  state. https://arxiv.org/pdf/2211.07216

## Tying specs and proofs to the code

- Trace validation (Cirstea, Kuppe, Loillier, Merz, arXiv 2404.16075):
  logs of the running program checked by TLC; every case study found
  discrepancies. https://arxiv.org/abs/2404.16075v2 ; CCF runs it in CI
  (NSDI 2025, six bugs); etcd-io/raft PR 113 (2024-04).
- MongoDB (2025-06-02): trace checking the server never matched after ten
  weeks; tests generated from the spec (4,913, full branch coverage) found
  a bug. Log observable events; keep spec and code conforming from the
  start. https://www.mongodb.com/blog/post/engineering/conformance-checking-at-mongodb-testing-our-code-matches-our-tla-specs
- quint-connect replays traces of a Quint spec against Rust.
  https://docs.rs/quint-connect
- Extraction kept fresh: regenerate in CI and fail on a diff (hax's
  guide; Microsoft's SymCrypt work). A hand-written model of code Charon
  cannot see drifts (arXiv 2605.30106).

## What is worth specifying

AWS (Newcombe et al., 2014): S3, DynamoDB (a 35-step data-loss trace), EBS
and a lock manager, whose liveness bug went unseen "as we did not check
liveness"; data integrity and liveness properties.
https://lamport.azurewebsites.net/tla/formal-methods-amazon.pdf
Canonical (2026-06): a TLA+ model of SQLite's WAL found a page-loss bug
from 2010. Durability, crash recovery and concurrency protocols are where
it pays; fast-changing business logic is not.

## Hacker News

- "AI will make formal verification go mainstream", 2025-12-16,
  https://news.ycombinator.com/item?id=46294574: checkers resist
  hallucination; the spec is the weak link.
- "LLMs are making formal software verification feasible", 2026-10-22,
  https://news.ycombinator.com/item?id=50202217: verification "against
  what?"; models remove checks to pass.
- "Anneal", 2026-12-09, https://news.ycombinator.com/item?id=50818064:
  specs are easy to get wrong; agents bend code to pass proofs.
- MongoDB conformance, 2025-06-02,
  https://news.ycombinator.com/item?id=44163496: model drift.
- "Intro to TLA+ for the LLM era", 2026-05-17,
  https://news.ycombinator.com/item?id=48170007: help with syntax, not
  judgement.

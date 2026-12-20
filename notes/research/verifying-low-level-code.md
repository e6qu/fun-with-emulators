# Verifying fwe's low-level code: assembly, memory ordering, rewriting

Research note, 2026-12-19. A web survey of how arm64 assembly, barriers,
binary rewriting and hypervisor code are verified, for fwe's syscall gate,
rewriter, JIT translation and VM backend. Every source read on that date.

## arm64 machine code and assembly

- Sail models of Armv8.5/9.3/9.4-A, translated from Arm's ASL
  (https://github.com/rems-project/sail-arm). Sail 0.20's Lean backend is
  "highly experimental" (https://ocaml.org/p/sail/0.20/CHANGELOG.html).
- sail-arm PR 33 (2026-10-11): the v9.4 model sliced to one proof's
  instructions, translated to Lean, BLAKE3's G function (14 instructions)
  proved "from any state, in under a second"; a backend binding bug (MOD as
  `Nat.div`) had made 1,931 of 2,000 results differ from hardware; a
  decoder slice took over 40 minutes to elaborate; UNKNOWN values fixed one
  way. https://github.com/rems-project/sail-arm/pull/33
- LNSym (AWS, Lean 4): symbolic simulator for Armv8 data-processing, SIMD,
  loads and stores; no system instructions; co-simulated against hardware
  (`make cosim`); 2026-11 total correctness of `sha512_block_armv8`.
  https://github.com/leanprover/LNSym ; `bv_decide` came from it (Lean
  4.12, https://lean-lang.org/blog/2024-10-3-lean-4120).
- s2n-bignum: arm64 and x86 assembly proved in HOL Light; AES-XTS on arm64
  (2026-03-20). https://github.com/jargh/s2n-bignum
- Islaris (PLDI 2022): Isla executes the Sail model symbolically, Iris in
  Coq proves the traces; part of pKVM's exception handler (47 lines,
  49 system registers) proved to return correctly; single-threaded.
  https://www.cl.cam.ac.uk/~jp622/islaris.pdf
- Vale and Komodo (Dafny/F*): x86 and ARMv7, no arm64.
  https://www.andrew.cmu.edu/user/bparno/papers/komodo.pdf
- seL4 assumes its assembly, TLB and caches
  (https://sel4.systems/Verification/assumptions.html); AArch64 binary
  verification is future work (Summit 2025).
- Assembly with a high-level language: DimSum (POPL 2023,
  https://plv.mpi-sws.org/dimsum/); SafeJIT (arXiv 2611.28436, 2026-11):
  Lean 4 and iris-lean, JIT output on Sail models, fetching unflushed code
  is stuck; Signal at machine-code level (arXiv 2612.26424, 2026-12).

A 30-100 instruction stub is within reach on a sliced Sail model in Lean,
as a Hoare triple: callee-saved registers, sp and flags restored, x18 and
TPIDR as intended, return address right, the Rust callee an opaque
AAPCS64 contract.

## Memory ordering, barriers, TLB maintenance

- herd7's `aarch64.cat` is Arm's authoritative model; litmus7 runs the same
  tests on hardware.
  https://learn.arm.com/learning-paths/servers-and-cloud-computing/memory_consistency/arm_mem_model/
- isla-axiomatic: litmus tests on the full Sail semantics.
  https://www.cl.cam.ac.uk/~bs630/rems-project/isla-axiomatic/manual.html
- Instruction fetch and cache maintenance (ESOP 2020,
  https://www.cl.cam.ac.uk/~pes20/iflat/): the semantics of `ic ivau`.
- Relaxed virtual memory (ESOP 2022,
  https://www.cl.cam.ac.uk/~pes20/RelaxedVM-Arm): break-before-make litmus
  tests from pKVM. ArchSem (POPL 2026): ISA plus concurrency models.
- From sequential consistency to Arm: VRM's conditions (SOSP 2021,
  https://www.cs.columbia.edu/~nieh/pubs/sosp2021_vrm.pdf); Miri-GenMC
  (Linux only, https://rust.googlesource.com/miri/+/HEAD/doc/genmc.md);
  loom treats SeqCst as AcqRel and skips load buffering
  (https://docs.rs/crate/loom/0.5.5/source/README.md); VSync (ASPLOS 2021).

## Binary rewriting and JITs

- Jitterbug (OSDI 2020): per-instruction JIT spec, 16 bugs in Linux BPF
  JITs including arm64.
  https://www.usenix.org/conference/osdi20/presentation/nelson
- Verified JITs in Coq: CoreJIT (POPL 2021), CompCert as a JIT (POPL
  2023), rBPF for ARM (CAV 2024).
- Risotto (ASPLOS 2023): QEMU's x86-to-Arm mappings proved for memory
  ordering.
- Examiner (ASPLOS 2022, https://arxiv.org/abs/2105.14273): instruction
  streams from ASL, 12 QEMU bugs; Arm-TV (OOPSLA 2025): 45 LLVM AArch64
  miscompilations.

For fwe's rewrite kinds (svc, mrs, ic/dc): prove each rewrite's stub has
the original instruction's architectural effect on a Sail slice; Kani on
the encoder and decoder; differential tests against the Sail emulator.

## Hypervisors and kernels

seL4 (Isabelle), CertiKOS (Coq), SeKVM (Coq, KVM on Arm, 400 lines of
assembly translated by hand; IEEE S&P 2021), VRM, Komodo, Hyperkernel,
Serval, Ironclad; pKVM's executable page-table spec checked at run time
(SOSP 2025, https://www.cl.cam.ac.uk/~pes20/Stuff/exec-spec-paper.pdf).

## Hacker News

- "The Sail ISA specification language", 2020-08-12,
  https://news.ycombinator.com/item?id=24117433
- "Three ways formally verified code can go wrong", 2025-10-12,
  https://news.ycombinator.com/item?id=45555727: proofs rest on hardware.
- "We have proof automation now", 2026-07-26,
  https://news.ycombinator.com/item?id=49062291: LNSym for assembly.
- Signal at machine-code level, 2026-12,
  https://news.ycombinator.com/item?id=50946331: fragile proofs.

## Ranked for fwe

1. Litmus tests (herd7, litmus7 on Apple hardware) for each shared-memory
   handshake: small; checks the TLA+ specs' sequential consistency.
2. Kani on the rewriter's encoder and decoder: small.
3. Differential tests of rewrite stubs against the Sail emulator: small to
   medium.
4. Lean proof of the syscall gate stub on a sliced Sail model: medium.
5. GenMC on the protocol code (Linux): medium.
6. Break-before-make and TLB-stub litmus tests for the VM backend: medium.
7. Verus or RefinedRust where Aeneas cannot go: large.
8. Linking the assembly proofs with the Aeneas proofs: research.

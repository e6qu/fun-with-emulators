# Closing the gaps unsafe Rust leaves

Research note, 2026-12-19. A web survey of tools and practice for
verifying, or shrinking, unsafe Rust, for fwe: FFI to libc, mach and
Hypervisor.framework, raw pointers into guest memory, mmap'd shared
memory with atomics, inline and global asm, signal handlers. Every source
read on that date. At the time of writing fwe has about 2,950 `unsafe {`
blocks (2,230 in the kernel crate); the most common are `std::mem::zeroed`
(192), `libc::close` (129), `libc::fcntl` (128) and `libc::fstat` (92).

## Tools

| Tool | Raw pointers | FFI | Atomics, threads | asm | Users |
|---|---|---|---|---|---|
| Kani (CBMC, bounded) | partial (no aliasing rules) | stubbed only | checked as sequential | no | Firecracker, s2n-quic, zerocopy, std |
| Verus (SMT, ghost permissions) | yes (`PointsTo`) | trusted specs | yes | no | Asterinas page tables, Atmosphere, AWS Nitro |
| VeriFast for Rust | yes | trusted | yes | no | std LinkedList, RawVec |
| RefinedRust (Rocq) | yes | no | limited | no | research |
| Creusot, Flux, Prusti | little or none | no | Creusot: SC atomics | no | Flux: Tock (TickTock) |
| Aeneas | no unsafe | no | no | no | fwe's pure core |
| Miri | yes, Tree Borrows | experimental | yes, weak memory | no | std CI |
| ASan, TSan | yes | yes | yes | yes | aarch64-apple-darwin and Linux |
| loom, shuttle | n/a | n/a | yes | n/a | S3 ShardStore |

Sources: Kani https://model-checking.github.io/kani/rust-feature-support.html
and ASE 2026 (arXiv 2607.01504); Firecracker's Kani results
https://model-checking.github.io/kani-verifier-blog/2023/08/31/using-kani-to-validate-security-boundaries-in-aws-firecracker.html;
std challenge (arXiv 2510.01072; Rust Foundation, 2026-09-01: 16,748
autoharnesses, no new memory-safety bugs, wrong `SAFETY` comments fixed);
Verus https://verus-lang.github.io/verus/guide/tcb.html, VerusBelt (PLDI
2026), Asterinas (2025-02-13), Atmosphere (SOSP 2025); RefinedRust (PLDI
2024, OOPSLA 2026); Miri (POPL 2026,
https://research.ralfj.de/papers/2026-popl-miri.pdf); Tree Borrows (PLDI
2025). Tas and Jacobs (arXiv 2603.28326): RefinedRust, Verus and
Gillian-Rust ignore Rust's aliasing rules; Miri is the only practical
checker of them. No tool models memory shared between processes; the std
atomics docs forbid partially overlapping accesses of different sizes.

## Contracts and SAFETY comments as checks

- `core::contracts` (`requires`, `ensures`), nightly, rust-lang/rust#128044;
  2026 goal: ownership assertions checked by Miri.
- Kani's `requires`/`ensures`, `proof_for_contract`, `stub_verified`.
  https://model-checking.github.io/kani/reference/experimental/contracts.html
- Safety tags, RFC 3842 (open): `#[safety::requires(valid_ptr, aligned,
  initialized)]`, discharged at call sites; 27 wrong tags found in std
  (arXiv 2504.21312). https://github.com/rust-lang/rfcs/pull/3842
- Unsafe fields, RFC 3458, nightly.
- Lints: 2024 edition `unsafe_op_in_unsafe_fn`, `static_mut_refs`; Clippy
  `undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block`,
  `unnecessary_safety_comment`, `missing_safety_doc`. Linux enabled these
  in 2024-09.

## Shrinking unsafe at no cost

- `zerocopy` derives instead of `transmute`; zerocopy checks itself with
  Kani. https://docs.rs/zerocopy
- rust-vmm `vm-memory` (`GuestMemory`, `Bytes`, `VolatileSlice`) for guest
  memory. https://docs.rs/vm-memory
- `rustix`: typed, I/O-safe POSIX calls; libc backend on macOS; no mach or
  Hypervisor.framework.
- Safe `#[target_feature]` (1.86) and safe `std::arch` intrinsics (1.87).
- When unsafe pays: "Safer at Any Speed" (OOPSLA 2021): 76.4% of
  benchmarks gained little or nothing from unchecked indexing; Readyset
  (2022-11-30): bounds checks negligible; the cost is real where a check
  blocks vectorization (ASE 2022). Iterators or a hoisted `assert!`
  usually give the same code.

## How others manage it

Asterinas: unsafe only in OSTD (14% of the code), KernMiri and Verus.
Tock: `forbid(unsafe_code)` in capsules, capabilities as unsafe traits.
Rust for Linux: `// SAFETY:` and `# Safety` required,
`unsafe_op_in_unsafe_fn` denied. Android (2025-11-13): about 4% unsafe,
0.2 vulnerabilities per million lines. Chromium and Fuchsia: unsafe
review groups, `cargo vet` for third-party crates.

## Hacker News

- "Verified Rust for low-level systems code", 2024-05-04,
  https://news.ycombinator.com/item?id=40259185
- "Developing provably correct Rust code with Verus", 2026-09,
  https://news.ycombinator.com/item?id=49700153: checks real code where
  TLA+ checks a design.
- "Unsafe Rust is harder than C", 2024-10-25,
  https://news.ycombinator.com/item?id=41944121
- "How much does Rust's bounds checking cost?", 2022-11-30,
  https://news.ycombinator.com/item?id=33805419

## A recipe

1. Tag every unsafe block by class in its `SAFETY` comment: replaceable,
   FFI, pointer or guest memory, shared-memory concurrency, asm, speed (a
   speed block names the benchmark that keeps it). One operation per block
   (`multiple_unsafe_ops_per_block`).
2. Remove the replaceable class: safe wrappers over FFI calls that take
   only integers and local buffers, safe zeroed constructors for plain C
   structs, zerocopy for byte views; benchmarks built before the change.
3. Gather pointer and FFI code into a few typed modules (guest memory,
   one per host API) whose wrappers state preconditions as Kani contracts
   mirrored by `debug_assert!`.
4. Per class: Kani for pointer logic with FFI stubbed; Verus only for a
   small critical module needing unbounded proof; Miri and the sanitizers
   for the rest; loom, shuttle and TLA+ for shared memory; differential
   tests (and at most a Sail proof of the gate) for asm.
5. CI: Kani and Miri on Linux; ASan, TSan and cargo-careful on macOS
   arm64; a lint that fails on an untagged block.

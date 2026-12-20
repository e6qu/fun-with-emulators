import Lake
open Lake DSL

-- The proofs of fwe's code (see README.md): Aeneas's library, at the
-- release whose `aeneas` and `charon` translate the Rust
-- (tools/check-lean.sh), and with it Mathlib.
require aeneas from git
  "https://github.com/AeneasVerif/aeneas.git" @ "ab0f2177190919e93e9ad19ede397c239ab229eb" / "backends/lean"

-- The model of the AArch64 instructions the system-call gate runs
-- (verify/arm), which Fwe/Gate's proofs are on.
require arm from ".." / "arm"

package fwe where
  leanOptions := #[⟨`autoImplicit, false⟩]

@[default_target] lean_lib Fwe {}

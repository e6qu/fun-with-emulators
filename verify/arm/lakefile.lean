import Lake
open Lake DSL

-- The model of the AArch64 instructions fwe's system-call gate runs
-- (Arm/Model.lean), with no dependencies, which the proofs of
-- verify/lean take; and `cosim`, which runs it on the cases
-- tools/arm-cosim.py ran on the hardware (a file it writes there).
package arm where
  leanOptions := #[⟨`autoImplicit, false⟩]

@[default_target] lean_lib Arm {}

lean_exe cosim where
  root := `Cosim

#!/bin/sh
# Translate the Rust crates proved in Lean (crates/seccomp, crates/pageprot,
# crates/addrspace) into Lean with Charon and Aeneas, into verify/lean/Fwe:
# tools/gen-lean.sh.
# The tools are the pinned Aeneas release, fetched into target/tools/aeneas
# and checked against its digest; Charon runs on the nightly Rust that
# release names.
# CI runs this and fails if the result differs from what is committed, so
# the proofs are of the code as it is.
set -eu
release="nightly-2026.12.17-ab0f217"
root=$(cd "$(dirname "$0")/.." && pwd)
tools=$root/target/tools/aeneas
case $(uname -s)-$(uname -m) in
Darwin-arm64) asset=aeneas-macos-aarch64.tar.gz
    digest=1326fcfc6b70751d48bbf33d32c55db142fe7d79d37078d4197ad674852ecd45 ;;
Linux-x86_64) asset=aeneas-linux-x86_64.tar.gz
    digest=1fdbe34716043b274498bd8d565b42394826fbc1f18450156039f16214e1b2e0 ;;
Linux-aarch64) asset=aeneas-linux-aarch64.tar.gz
    digest=643622835e542cfd364f5d5f193a425bcbf84a297e7fee606f671ae28e678066 ;;
*) echo "no Aeneas release for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac
if [ ! -x "$tools/$release/aeneas" ]; then
    mkdir -p "$tools/$release"
    curl -sSfLo "$tools/$asset" "https://github.com/AeneasVerif/aeneas/releases/download/$release/$asset"
    echo "$digest  $tools/$asset" | shasum -a 256 -c - > /dev/null
    tar xzf "$tools/$asset" -C "$tools/$release"
    rm "$tools/$asset"
fi
bin=$tools/$release
nightly=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$bin/rust-toolchain")
rustup toolchain install "$nightly" --profile minimal \
    --component rustc-dev,llvm-tools,rust-src,miri > /dev/null 2>&1
out=$root/target/aeneas
# The crates proved, each crates/NAME (package fwe-NAME).
crates="seccomp pageprot addrspace"
mkdir -p "$out"
for crate in $crates; do
    name=fwe_$crate
    module=$(echo "$crate" | awk '{print toupper(substr($0,1,1)) substr($0,2)}')
    (cd "$root/crates/$crate" && CARGO_TARGET_DIR=$out/cargo \
        "$bin/charon" cargo --preset aeneas --dest-file "$out/$name.llbc" > "$out/$name.charon.log" 2>&1) ||
        { cat "$out/$name.charon.log"; exit 1; }
    rm -rf "$out/lean"
    "$bin/aeneas" -backend lean -split-files -loops-to-rec -subdir "Fwe/$module" -namespace "$name" \
        -dest "$out/lean" "$out/$name.llbc" > "$out/$name.aeneas.log" 2>&1 ||
        { cat "$out/$name.aeneas.log"; exit 1; }
    if grep -q "Error" "$out/$name.aeneas.log"; then cat "$out/$name.aeneas.log"; exit 1; fi
    # What Aeneas has no model of, it leaves to a template of axioms: the
    # proofs MUST NOT rest on any.
    for t in "$out/lean/Fwe/$module"/*External_Template.lean; do
        if [ -e "$t" ]; then cat "$t"; echo "$t: functions or types with no model" >&2; exit 1; fi
    done
    mkdir -p "$root/verify/lean/Fwe/$module"
    cp "$out/lean/Fwe/$module/Types.lean" "$out/lean/Fwe/$module/Funs.lean" \
        "$root/verify/lean/Fwe/$module/"
done

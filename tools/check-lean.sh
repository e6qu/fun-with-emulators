#!/bin/sh
# Check the Lean proofs of verify/lean: tools/check-lean.sh. The Rust they
# are of is translated again (tools/gen-lean.sh), and the translation MUST
# be the one committed, as MUST the system-call gate's instructions
# (tools/gen-gate.py): the proofs are of the code as it is. The proofs'
# own files MUST take nothing on trust (no axiom, no unchecked code, a law
# only with a model: tools/lean-pins.py). Then the proofs are built, and
# MUST use no `sorry` and no axiom but Lean's own three (propositional
# extensionality, choice, quotient soundness); what they state MUST be what
# verify/lean/pinned.txt holds, and Lean's kernel checks the built modules
# again. Lean comes
# from the toolchain verify/lean/lean-toolchain names, through elan, which
# is installed (a pinned release, checked against its digest) where there
# is none; Mathlib's built files come from its cache.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
lean=$root/verify/lean
# `tools/check-lean.sh cosim` (on an arm64 Mac): the model of verify/arm
# against the hardware instead (tools/arm-cosim.py), below.
if [ "${1:-}" != cosim ]; then
    "$root/tools/gen-lean.sh"
    python3 "$root/tools/gen-gate.py"
fi
# (A file the translation makes that is not committed differs too.)
if [ "${1:-}" != cosim ] && [ -n "$(git -C "$root" status --porcelain -- verify/lean/Fwe)" ]; then
    git -C "$root" status --short -- verify/lean/Fwe
    git -C "$root" diff -- verify/lean/Fwe
    git -C "$root" ls-files --others --exclude-standard -- verify/lean/Fwe |
        while read -r f; do echo "--- $f (not committed)"; cat "$root/$f"; done
    echo "the translation differs from the committed one: run tools/gen-lean.sh" >&2
    exit 1
fi
if ! command -v lake > /dev/null 2>&1 && [ ! -x "$HOME/.elan/bin/lake" ]; then
    version=v4.5.0
    case $(uname -s)-$(uname -m) in
    Linux-x86_64) asset=elan-x86_64-unknown-linux-gnu.tar.gz
        digest=797beeb1244d07a6887942f85b32b5c03339c5a69adbb24ffa6ca747eb6bd5e4 ;;
    Linux-aarch64) asset=elan-aarch64-unknown-linux-gnu.tar.gz
        digest=bcbd317af7c5b6a14c55cbaa601045f4bd2513ec36ae38cc0764bd894e270695 ;;
    Darwin-arm64) asset=elan-aarch64-apple-darwin.tar.gz
        digest=168e74a381e01c4d6d322f04dc72ab08fec416cbfb3aaa7805f209231f61acf6 ;;
    *) echo "no elan release for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
    esac
    tmp=$(mktemp -d)
    curl -sSfLo "$tmp/$asset" "https://github.com/leanprover/elan/releases/download/$version/$asset"
    echo "$digest  $tmp/$asset" | shasum -a 256 -c - > /dev/null
    tar xzf "$tmp/$asset" -C "$tmp"
    "$tmp/elan-init" -y --default-toolchain none > /dev/null
    rm -rf "$tmp"
fi
PATH=$HOME/.elan/bin:$PATH
if [ "${1:-}" = cosim ]; then
    # Each form of instruction the model has, run on the hardware from
    # random registers and memory, and the model run from the same: it
    # MUST end as the hardware did (verify/arm/Cosim.lean).
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    python3 "$root/tools/arm-cosim.py" gen "$work"
    clang -O1 -o "$work/cosim" "$work/main.c" "$work/cases.S"
    "$work/cosim" > "$work/out.txt"
    python3 "$root/tools/arm-cosim.py" lean "$work"
    cd "$root/verify/arm"
    if ! out=$(lake build cosim 2>&1); then
        echo "$out"
        echo "the model and the cases could not be built" >&2
        exit 1
    fi
    exec lake exe cosim "$work/cases.data"
fi
python3 "$root/tools/lean-pins.py" check
cd "$lean"
lake exe cache get > /dev/null
out=$(lake build 2>&1) || { echo "$out"; exit 1; }
echo "$out" | tail -1
if echo "$out" | grep -q "declaration uses 'sorry'\|declaration uses \`sorry\`"; then
    echo "$out" | grep -B1 "sorry"
    echo "a proof uses sorry" >&2
    exit 1
fi
# What the proofs state and rest on (tools/lean-pins.py): every theorem's
# statement and axioms (Lean's own three only: a proof by native
# evaluation, `native_decide` or `bv_decide`, adds an axiom of its own that
# trusts Lean's compiler, and fails here), and every definition of the
# proofs' files, as verify/lean/pinned.txt has them.
query=$(mktemp "$lean/Fwe/PinsXXXXXX.lean")
trap 'rm -f "$query" "$query.out"' EXIT
python3 "$root/tools/lean-pins.py" query "$query" > /dev/null
if ! lake env lean "$query" > "$query.out" 2>&1; then
    cat "$query.out"
    echo "what the proofs state could not be read" >&2
    exit 1
fi
python3 "$root/tools/lean-pins.py" answers "$query.out"
# Lean's kernel checks every declaration of fwe's modules again, from the
# built files (leanchecker): what the build wrote is what was checked.
modules="$(cd "$lean" && find Fwe -name '*.lean' ! -name 'Pins*' | sed 's/\.lean$//; s|/|.|g' | sort) Arm.Model"
for m in $modules; do
    if ! out=$(lake env leanchecker "$m" 2>&1); then
        echo "$out"
        echo "Lean's kernel, checking built module $m again, refused it" >&2
        exit 1
    fi
done
echo "$(echo "$modules" | wc -l | tr -d ' ') modules checked again by Lean's kernel"

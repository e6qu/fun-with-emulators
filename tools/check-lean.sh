#!/bin/sh
# Check the Lean proofs of verify/lean: tools/check-lean.sh. The Rust they
# are of is translated again (tools/gen-lean.sh), and the translation MUST
# be the one committed: the proofs are of the code as it is. Then the proofs
# are built, and MUST use no `sorry` and no axiom but Lean's own three
# (propositional extensionality, choice, quotient soundness). Lean comes
# from the toolchain verify/lean/lean-toolchain names, through elan, which
# is installed (a pinned release, checked against its digest) where there
# is none; Mathlib's built files come from its cache.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
lean=$root/verify/lean
"$root/tools/gen-lean.sh"
# (A file the translation makes that is not committed differs too.)
if [ -n "$(git -C "$root" status --porcelain -- verify/lean/Fwe)" ]; then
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
cd "$lean"
lake exe cache get > /dev/null
out=$(lake build 2>&1) || { echo "$out"; exit 1; }
echo "$out" | tail -1
if echo "$out" | grep -q "declaration uses 'sorry'\|declaration uses \`sorry\`"; then
    echo "$out" | grep -B1 "sorry"
    echo "a proof uses sorry" >&2
    exit 1
fi
# Every theorem's axioms: Lean's own three, nothing assumed. The theorems
# of Fwe/NAME are in namespace fwe_name, as the crate's translation is.
check=$(mktemp "$lean/Fwe/AxiomsXXXXXX.lean")
trap 'rm -f "$check"' EXIT
count=0
echo "import Fwe" > "$check"
for dir in Fwe/*/; do
    ns=fwe_$(basename "$dir" | tr '[:upper:]' '[:lower:]')
    sed -n 's/^theorem \([A-Za-z_0-9]*\).*/\1/p' "$dir"*.lean > "$check.names"
    while read -r t; do
        echo "#print axioms $ns.$t" >> "$check"
        count=$((count + 1))
    done < "$check.names"
    rm "$check.names"
done
axioms=$(lake env lean "$check" 2>&1)
if echo "$axioms" | grep "depends on axioms" | grep -v "\[propext, Classical.choice, Quot.sound\]\|\[propext\]\|\[propext, Quot.sound\]\|\[Classical.choice, propext, Quot.sound\]" | grep -q .; then
    echo "$axioms"
    echo "a theorem rests on an axiom beyond Lean's own" >&2
    exit 1
fi
if echo "$axioms" | grep -q "error"; then
    echo "$axioms"
    exit 1
fi
echo "$count theorems, on Lean's own axioms"

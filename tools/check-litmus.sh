#!/bin/sh
# Check the litmus tests of verify/litmus with herd7 and Arm's memory model
# (aarch64.cat): tools/check-litmus.sh. Each NAME.litmus is a shared-memory
# handshake of fwe's code, in the instructions Rust's atomics compile to on
# arm64 (SeqCst: LDAR, STLR, and the LSE read-modify-writes ending AL;
# Relaxed: LDR, STR), whose outcome named by `exists` breaks the protocol:
# it MUST never happen, as the TLA+ specs of verify/tla, which take each
# step as atomic and in one order, take for granted. Each
# NAME_CASE.fails.litmus weakens one ordering, and its outcome MUST be
# allowed: the test tells the orderings apart. verify/litmus/anchors.txt
# names the lines of the code each test stands for, which MUST be there as
# written. herd7 is the pinned herdtools7 release, on the PATH.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
status=0
while IFS='|' read -r test file line; do
    case $test in '#'* | '') continue ;; esac
    if [ ! -f "verify/litmus/$test.litmus" ]; then
        echo "anchors.txt: no test $test"; status=1
    elif ! grep -qF -- "$line" "$file"; then
        echo "$test: $file no longer has: $line"; status=1
    fi
done < verify/litmus/anchors.txt
for t in verify/litmus/*.litmus; do
    name=$(sed -n '1s/^AArch64 //p' "$t")
    out=$(herd7 -model aarch64.cat "$t" 2>&1) || { echo "$out"; echo "$t: herd7 failed"; status=1; continue; }
    case $t in
    *.fails.litmus)
        if echo "$out" | grep -q "^Observation $name \(Sometimes\|Always\)"; then
            echo "$t: allowed, as it MUST be"
        else
            echo "$out"; echo "$t: forbidden where it MUST be allowed"; status=1
        fi ;;
    *)
        if echo "$out" | grep -q "^Observation $name Never"; then
            echo "$t: never, as it MUST be"
        else
            echo "$out"; echo "$t: the outcome that breaks the protocol is allowed"; status=1
        fi ;;
    esac
done
exit "$status"

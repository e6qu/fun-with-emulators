#!/bin/sh
# Model-check the TLA+ specs of verify/tla with TLC: tools/check-tla.sh
# (and `tools/check-tla.sh traces DIR`, below: runs' traces checked against
# them).
# Each NAME.cfg (or NAME_CASE.cfg) checks module NAME and MUST find no
# error; each NAME_CASE.fails.cfg sets a protocol the code no longer
# follows and MUST find its invariant or temporal property violated, which
# shows the spec tells the two apart. Each action of a spec checked with no error MUST take a
# step in some behaviour (TLC's coverage): one that never does is a part
# of the protocol the check says nothing of. TLC is the pinned
# tla2tools.jar, fetched into target/tools/tla and checked against its
# digest.
set -eu
version=v1.8.0
digest=31fe0a81bb10c68f42b1a3fbfb9b3134122e866bfe6191869291b4d41a55191c
root=$(cd "$(dirname "$0")/.." && pwd)
jar=$root/target/tools/tla/tla2tools-$version-$digest.jar
if [ ! -f "$jar" ]; then
    mkdir -p "$(dirname "$jar")"
    curl -sSfLo "$jar.part" "https://github.com/tlaplus/tlaplus/releases/download/$version/tla2tools.jar"
    mv "$jar.part" "$jar"
fi
echo "$digest  $jar" | shasum -a 256 -c - > /dev/null
meta=$(mktemp -d)
trap 'rm -rf "$meta"' EXIT
status=0
tlc() {
    java -XX:+UseParallelGC -cp "$jar" tlc2.TLC -noGenerateSpecTE -workers auto "$@" 2>&1
}
# `tools/check-tla.sh traces DIR`: each DIR/SPEC.trace, a run's trace of its
# steps of SPEC (`--strace-file`), MUST be a behaviour of verify/tla's
# SPEC.tla: verify/tla/trace/SPECTrace.tla takes each thread's steps, as
# tools/spec-trace.py lists them, as the spec's actions, and TLC finds an
# order of them that is one, which violates its `NotDone`.
if [ "${1:-}" = traces ]; then
    dir=$(cd "$2" && pwd)
    set -- "$dir"/*.trace
    [ -f "$1" ] || { echo "no trace in $dir" >&2; exit 1; }
    for trace in "$@"; do
        spec=$(basename "$trace" .trace)
        work=$meta/$spec
        mkdir -p "$work"
        cp "$root/verify/tla/$spec.tla" "$root/verify/tla/trace/${spec}Trace.tla" \
            "$root/verify/tla/trace/${spec}Trace.cfg" "$work/"
        python3 "$root/tools/spec-trace.py" "$trace" "$spec" > "$work/${spec}Log.tla"
        out=$(cd "$work" && tlc -config "${spec}Trace.cfg" -metadir "$work/meta" "${spec}Trace.tla") || true
        if echo "$out" | grep -q "Invariant NotDone is violated"; then
            echo "$trace: a behaviour of $spec.tla ($(sed -n 2p "$work/${spec}Log.tla"))"
        else
            echo "$out"
            cat "$work/${spec}Log.tla"
            echo "$trace: no order of its steps is a behaviour of $spec.tla" >&2
            status=1
        fi
    done
    exit "$status"
fi
cd "$root/verify/tla"
for cfg in *.cfg; do
    module=${cfg%%.*}
    module=${module%%_*}
    out=$(tlc -config "$cfg" -coverage 60 -metadir "$meta/${cfg%.cfg}" "$module.tla") && ok=1 || ok=0
    case $cfg in
    *.fails.cfg)
        # An invariant's ("Invariant X is violated") or a temporal
        # property's ("Temporal property X was violated").
        if echo "$out" | grep -q -E "is violated|(was|were) violated"; then
            echo "$cfg: violated, as it MUST be"
        else
            echo "$out"; echo "$cfg: no violation found where one MUST be"; status=1
        fi ;;
    *)
        # Every action takes a step somewhere: one that never does checks
        # nothing of the code it stands for (TLC's coverage, its last
        # report: each action's states found and steps taken).
        idle=$(echo "$out" | awk '/^The coverage statistics/ { n = 0; delete a }
            /^<[^ ]+ line .* of module [^ ]+>: [0-9]+:[0-9]+$/ { a[++n] = $0 }
            END { if (n == 0) print "no coverage report read";
                for (i = 1; i <= n; i++) { k = split(a[i], f, ":"); if (f[k] + 0 == 0) print a[i] } }')
        if [ "$ok" = 1 ] && echo "$out" | grep -q "No error has been found" && [ -z "$idle" ]; then
            echo "$cfg: $(echo "$out" | grep -o '[0-9]* distinct states found' | tail -1), every action taken"
        elif [ -n "$idle" ]; then
            echo "$out"; echo "$idle"; echo "$cfg: an action never taken, or coverage not read (above)"; status=1
        else
            echo "$out"; echo "$cfg: FAILED"; status=1
        fi ;;
    esac
done
exit "$status"

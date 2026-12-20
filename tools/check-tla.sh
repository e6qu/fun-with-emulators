#!/bin/sh
# Model-check the TLA+ specs of verify/tla with TLC: tools/check-tla.sh.
# Each NAME.cfg (or NAME_CASE.cfg) checks module NAME and MUST find no
# error; each NAME_CASE.fails.cfg sets a protocol the code no longer
# follows and MUST find its invariant violated, which shows the spec tells
# the two apart. Each action of a spec checked with no error MUST take a
# step in some behaviour (TLC's coverage): one that never does is a part
# of the protocol the check says nothing of. TLC is the pinned
# tla2tools.jar, fetched into target/tools/tla and checked against its
# digest.
set -eu
version=v1.8.0
digest=b6cd3c359d6b9f5ee8af6699fb8e0e87606cbbff644954fbe79fd8f4b68da6f7
root=$(cd "$(dirname "$0")/.." && pwd)
jar=$root/target/tools/tla/tla2tools-$version.jar
if [ ! -f "$jar" ]; then
    mkdir -p "$(dirname "$jar")"
    curl -sSfLo "$jar.part" "https://github.com/tlaplus/tlaplus/releases/download/$version/tla2tools.jar"
    mv "$jar.part" "$jar"
fi
echo "$digest  $jar" | shasum -a 256 -c - > /dev/null
meta=$(mktemp -d)
trap 'rm -rf "$meta"' EXIT
status=0
cd "$root/verify/tla"
for cfg in *.cfg; do
    module=${cfg%%.*}
    module=${module%%_*}
    out=$(java -XX:+UseParallelGC -cp "$jar" tlc2.TLC -noGenerateSpecTE -config "$cfg" -workers auto \
        -coverage 60 -metadir "$meta/${cfg%.cfg}" "$module.tla" 2>&1) && ok=1 || ok=0
    case $cfg in
    *.fails.cfg)
        if echo "$out" | grep -q "is violated"; then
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
            echo "$cfg: $(echo "$out" | grep -o '[0-9]* distinct states found'), every action taken"
        elif [ -n "$idle" ]; then
            echo "$out"; echo "$idle"; echo "$cfg: an action never taken, or coverage not read (above)"; status=1
        else
            echo "$out"; echo "$cfg: FAILED"; status=1
        fi ;;
    esac
done
exit "$status"

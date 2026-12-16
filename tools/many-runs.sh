#!/bin/sh
# Run end-to-end tests of crates/fwe/tests/guests.rs many times each, one
# run at a time, and say how many of each test's runs failed:
#
#     tools/many-runs.sh RUNS TEST...
#
# Each run's output is kept in target/tmp/many-runs/TEST-N.log, and a
# failed run's is shown. The tests are those whose outcome hangs most on
# timing, run so that a failure one run in ten shows with its rate. Exits
# 1 if any run failed.
set -u
runs=$1
shift
logs=target/tmp/many-runs
mkdir -p "$logs"
cargo test -p fwe --test guests --no-run 2>&1 | tail -1
status=0
for test in "$@"; do
    failed=0
    for i in $(seq "$runs"); do
        if ! cargo test -q -p fwe --test guests -- "$test" --exact --test-threads=1 --nocapture \
            > "$logs/$test-$i.log" 2>&1; then
            failed=$((failed + 1))
            echo "::group::$test, run $i of $runs, failed"
            cat "$logs/$test-$i.log"
            echo "::endgroup::"
        fi
    done
    echo "$test: $failed of $runs runs failed"
    [ "$failed" -eq 0 ] || status=1
done
exit "$status"

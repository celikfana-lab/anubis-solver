#!/bin/sh
# fuzz/run.sh - fuzz the library for a while, then check it for leaks.
#
#     ./fuzz/run.sh            # 90 s per target, then the leak counter
#     FUZZ_TIME=600 ./fuzz/run.sh
#
# Any crash or sanitizer report fails the run: the targets abort on a broken
# post-condition as well as on memory errors, so "the fuzzer found nothing" and
# "the parser returned something the solver cannot use" are both failures.
set -eu

cd "$(dirname "$0")/.."
OUT=build-fuzz
TIME=${FUZZ_TIME:-90}

[ -x "$OUT/fuzz_parse" ] || { echo "run fuzz/build.sh first" >&2; exit 1; }
[ -d fuzz/corpus/parse ] || python3 fuzz/gen_seeds.py

export ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:strict_string_checks=1"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"
# A leak in a long fuzz run is reported by the corpus-growing process; the
# leakcheck pass gets the clean measurement.
export ASAN_OPTIONS="$ASAN_OPTIONS:detect_stack_use_after_return=1"

status=0

for t in parse solve bits; do
    echo "== fuzz_$t (${TIME}s) =="
    "$OUT/fuzz_$t" fuzz/corpus/"$t" \
        -max_total_time="$TIME" \
        -timeout=10 \
        -rss_limit_mb=2048 \
        -print_final_stats=1 \
        -artifact_prefix="$OUT/artifact-$t-" || status=1
done

echo "== leakcheck =="
"$OUT/leakcheck" fuzz/corpus/parse/* fuzz/corpus/solve/* || status=1

exit $status

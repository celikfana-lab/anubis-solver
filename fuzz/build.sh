#!/bin/sh
# fuzz/build.sh - build the ASan/UBSan library and the libFuzzer targets.
#
#     ./fuzz/build.sh
#
# Output goes to build-fuzz/ and never touches the release ./libanubis_solver.so
# or build/: the instrumented library is a different artifact with a different
# ABI-cost profile, and `make` must keep producing the shipped one.
#
# The GPU backends are off. Nothing they dispatch to is reachable without a
# device, and leaving them in would drag in vendor headers just to prove that
# dlopen() returns NULL on a box with no libcuda.
set -eu

cd "$(dirname "$0")/.."
CC=${CC:-clang}
OUT=build-fuzz
# -fno-sanitize=function: UBSan's indirect-call check reads a type hash from
# the 8 bytes before the callee, and the HashX JIT pages contain raw machine
# code with nothing in front of them. Without this every hashx challenge looks
# like a wild read inside hashx_hash (it is the JIT call, not a bug in it).
SAN="-fsanitize=address,undefined,fuzzer-no-link -fno-sanitize=function \
     -fno-sanitize-recover=undefined -fno-omit-frame-pointer"

command -v "$CC" >/dev/null 2>&1 || { echo "fuzz: $CC not found" >&2; exit 1; }
"$CC" --version | grep -q clang || {
    echo "fuzz: $CC is not clang; the fuzzer and the sanitizer runtime come with it" >&2
    exit 1
}

mkdir -p "$OUT"

# Environment, not command line: the Makefile appends -DANUBIS_HAVE_FETCH and
# the SIMD flags with `+=`, and a command-line CFLAGS would silently drop them.
env CFLAGS="-O1 -g -fPIC -Wall -Wextra -std=gnu17 $SAN" \
    LDFLAGS="-shared -pthread -fsanitize=address,undefined" \
    make -j"$(nproc 2>/dev/null || echo 4)" CC="$CC" \
         LIB="$OUT/libanubis_solver.so" BUILD="$OUT/obj" \
         CUDA=0 VULKAN=0 OPENCL=0 L0=0 TPU=0 all

for t in parse solve bits; do
    # shellcheck disable=SC2086
    "$CC" -O1 -g $SAN -fsanitize=fuzzer \
        -Iinclude -Isrc/fetch -o "$OUT/fuzz_$t" "fuzz/fuzz_$t.c" \
        -L"$OUT" -lanubis_solver -Wl,-rpath,"$PWD/$OUT"
done

# shellcheck disable=SC2086
"$CC" -O1 -g $SAN -fsanitize=address,undefined \
    -Iinclude -Isrc/fetch -o "$OUT/leakcheck" fuzz/leakcheck.c \
    -L"$OUT" -lanubis_solver -Wl,-rpath,"$PWD/$OUT"

echo "fuzz: built $OUT/libanubis_solver.so, $OUT/fuzz_parse, $OUT/fuzz_solve," \
     "$OUT/fuzz_bits, $OUT/leakcheck"

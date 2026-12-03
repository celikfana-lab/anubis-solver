#!/usr/bin/env python3
"""Full-range PTX measurement: 2^32 nonces, so the clock settles.

The short `kaggle_bench_ptx.py` rows are launch/boost transients on a T4. This
drives the kernels directly for a whole u32 nonce range at difficulty 64, so a
hit is effectively impossible and the time is a fixed 4,294,967,296 hashes:

  SHA-256: anubis_ptx_solve() with prefix_len=0 and the SHA-256 IV, which makes
  the message just the 4-byte nonce.
  HashX:   anubis_ptx_hashx_solve_state() with use_jit=1 (or 0 for the
  interpreter, which is ~75 s for the same window).

No library fallback is involved: these are the loader entry points, so a
missing device reports -1 instead of quietly running the CPU.

    python3 src/nvidia/ptx/bench_ptx_high.py --reps 3 --out /tmp/high.json
"""

import argparse
import ctypes
import json
import os
import sys

IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]


def load(path):
    lib = ctypes.CDLL(path)
    lib.anubis_ptx_available.restype = ctypes.c_int
    lib.anubis_ptx_info.restype = ctypes.c_char_p
    lib.anubis_ptx_last_kernel_ms.restype = ctypes.c_double
    lib.anubis_ptx_solve.restype = ctypes.c_int
    lib.anubis_ptx_solve.argtypes = [
        ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32, ctypes.c_int,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
        ctypes.c_double, ctypes.POINTER(ctypes.c_uint32), ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_double)]
    lib.hashx_init.restype = ctypes.c_int
    lib.hashx_init.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                               ctypes.POINTER(ctypes.c_void_p),
                               ctypes.POINTER(ctypes.c_size_t)]
    lib.hashx_free.argtypes = [ctypes.c_void_p]
    lib.anubis_ptx_hashx_solve_state.restype = ctypes.c_int
    lib.anubis_ptx_hashx_solve_state.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_uint64,
        ctypes.c_double, ctypes.c_int, ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_char_p, ctypes.POINTER(ctypes.c_double)]
    return lib


def sha_rows(lib, reps, count_bits, count):
    mid = (ctypes.c_uint32 * 8)(*IV)
    rows = []
    for _ in range(reps):
        nonce = ctypes.c_uint32()
        out = ctypes.create_string_buffer(65)
        ms = ctypes.c_double()
        rc = lib.anubis_ptx_solve(mid, 0, 1, 1, 64, 1, count - 1, 0.0,
                                  ctypes.byref(nonce), out, ctypes.byref(ms))
        km = lib.anubis_ptx_last_kernel_ms()
        rows.append({
            "rc": rc,
            "wall_ms": ms.value,
            "kernel_ms": km,
            "wall_gh_s": count / (ms.value / 1000.0) / 1e9 if ms.value else 0.0,
            "kernel_gh_s": count / (km / 1000.0) / 1e9 if km else 0.0,
        })
        print("  sha256  2^%d: rc=%d wall %8.2f ms %6.2f GH/s  "
              "kernel %8.2f ms %6.2f GH/s" %
              (count_bits, rc, ms.value, rows[-1]["wall_gh_s"], km,
               rows[-1]["kernel_gh_s"]))
    return rows


def hashx_rows(lib, reps, count_bits, count, jit):
    seed = bytes(range(32))
    state = ctypes.c_void_p()
    size = ctypes.c_size_t()
    if lib.hashx_init(seed, len(seed), ctypes.byref(state),
                      ctypes.byref(size)) != 0:
        return []
    rows = []
    try:
        for _ in range(reps):
            nonce = ctypes.c_uint32()
            out = ctypes.create_string_buffer(65)
            ms = ctypes.c_double()
            rc = lib.anubis_ptx_hashx_solve_state(
                state, size, 64, count - 1, 0.0, 1 if jit else 0,
                ctypes.byref(nonce), out, ctypes.byref(ms))
            rows.append({
                "rc": rc,
                "ms": ms.value,
                "gh_s": count / (ms.value / 1000.0) / 1e9 if ms.value else 0.0,
            })
            print("  hashx %s 2^%d: rc=%d %8.2f ms %6.2f GH/s" %
                  ("jit" if jit else "interp", count_bits, rc, ms.value,
                   rows[-1]["gh_s"]))
    finally:
        lib.hashx_free(state)
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--library", default="./libanubis_solver.so")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--bits", type=int, default=32,
                    help="nonce bits to scan (default 32, the u32 limit)")
    ap.add_argument("--interp", action="store_true",
                    help="also run the HashX interpreter (slow)")
    ap.add_argument("--out", help="write the rows as JSON")
    args = ap.parse_args()

    os.environ.setdefault("ANUBIS_PTX_CHUNK", "16777216")
    os.environ.setdefault("ANUBIS_PTX_BLOCK", "512")

    lib = load(args.library)
    if not lib.anubis_ptx_available():
        info = lib.anubis_ptx_info()
        print("PTX unavailable: %s" % (info.decode() if info else "?"),
              file=sys.stderr)
        return 1
    count = 1 << args.bits
    print("device: %s" % lib.anubis_ptx_info().decode())
    print("scanning 2^%d = %d nonces per row" % (args.bits, count))

    out = {"bits": args.bits, "nonces": count, "reps": args.reps,
           "ptx_info": lib.anubis_ptx_info().decode(),
           "sha256": [], "hashx_jit": [], "hashx_interp": []}
    print("\n== SHA-256 ==")
    out["sha256"] = sha_rows(lib, args.reps, args.bits, count)
    print("\n== HashX JIT ==")
    out["hashx_jit"] = hashx_rows(lib, args.reps, args.bits, count, 1)
    if args.interp:
        print("\n== HashX interpreter ==")
        out["hashx_interp"] = hashx_rows(lib, args.reps, args.bits, count, 0)

    if args.out:
        with open(args.out, "w") as f:
            json.dump(out, f, indent=2)
        print("\nwrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

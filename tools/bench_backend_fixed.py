#!/usr/bin/env python3
"""Fixed-work benchmark for the GPU SHA-256 backends.

Unlike tools/bench_gpu.py (which times a search until a hit, so the answer
depends on where the hit lands), this scans a fixed number of nonces at a
difficulty where no hit is expected and reports pure hashing throughput.  The
chunk size is the same 4 Mi work-items the driver paths use by default.

    python3 tools/bench_backend_fixed.py
    python3 tools/bench_backend_fixed.py --backends i915,opencl,vulkan --reps 15

The internal backend entry points are called directly through ctypes with the
same parameters the core dispatch passes.  A non-exhausted return means a hit
happened inside the fixed range; it is reported and the result should be
treated as an outlier.
"""
from __future__ import annotations

import argparse
import ctypes
import os
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_library():
    lib = ctypes.CDLL(str(ROOT / "libanubis_solver.so"))
    u32p = ctypes.POINTER(ctypes.c_uint32)
    base = [u32p, ctypes.c_uint32, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            ctypes.c_int, ctypes.c_uint64, ctypes.c_double, u32p,
            ctypes.c_char_p, ctypes.POINTER(ctypes.c_double)]
    # i915/opencl take the leftover prefix pointer; L0/Vulkan take only its
    # length (their kernels require whole blocks, so prefix_len=0 here).
    for name, sig in (
        ("anubis_i915_solve", [u32p, ctypes.c_char_p] + base[1:]),
        ("anubis_opencl_solve", [u32p, ctypes.c_char_p] + base[1:]),
        ("anubis_l0_solve", [u32p] + base[1:]),
        ("anubis_vulkan_solve", [u32p] + base[1:]),
    ):
        fn = getattr(lib, name, None)
        if fn is None:
            continue
        fn.argtypes = sig
        fn.restype = ctypes.c_int
    return lib


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--backends", default="i915,opencl,vulkan")
    ap.add_argument("--reps", type=int, default=15)
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--chunk", type=int, default=1 << 22)
    args = ap.parse_args()

    lib = load_library()
    os.environ["ANUBIS_I915_CHUNK"] = str(args.chunk)
    os.environ["ANUBIS_OPENCL_CHUNK"] = str(args.chunk)
    os.environ["ANUBIS_L0_CHUNK"] = str(args.chunk)
    os.environ["ANUBIS_VULKAN_CHUNK"] = str(args.chunk)

    avail = {}
    for name in ("i915", "opencl", "l0", "vulkan"):
        fn = getattr(lib, f"anubis_{name}_available", None)
        avail[name] = bool(fn()) if fn is not None else False

    mid = (ctypes.c_uint32 * 8)(
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    )
    workloads = [
        ("sha256", 1, 32, 1),
        ("fast", 0, 10, 0),
    ]

    def call(backend, mode, difficulty, check_bits):
        fn = getattr(lib, f"anubis_{backend}_solve")
        has_prefix = backend in ("i915", "opencl")
        outn = ctypes.c_uint32(0)
        outhex = ctypes.create_string_buffer(65)
        outms = ctypes.c_double(0)
        if has_prefix:
            callargs = (mid, None, 0, mode, 1, difficulty, check_bits,
                        args.chunk - 1, 0.0, ctypes.byref(outn), outhex,
                        ctypes.byref(outms))
        else:
            callargs = (mid, 0, mode, 1, difficulty, check_bits,
                        args.chunk - 1, 0.0, ctypes.byref(outn), outhex,
                        ctypes.byref(outms))
        t0 = time.perf_counter()
        rc = fn(*callargs)
        dt = time.perf_counter() - t0
        return rc, args.chunk / dt / 1e6

    backends = [b.strip() for b in args.backends.split(",") if b.strip()]
    print("chunk=%d nonces, %d reps (first %d warm-up)" %
          (args.chunk, args.reps, args.warmup))
    for name in ("i915", "opencl", "l0", "vulkan"):
        if name in backends and not avail[name]:
            print(f"{name}: not available")
    print()
    print(f"{'workload':<10}" + "".join(f"{b:>12}" for b in backends))
    for label, mode, diff, cb in workloads:
        row = f"{label:<10}"
        for backend in backends:
            if not avail.get(backend, False):
                row += f"{'-':>12}"
                continue
            for _ in range(args.warmup):
                call(backend, mode, diff, cb)
            vals = []
            bad = 0
            for _ in range(args.reps):
                rc, rate = call(backend, mode, diff, cb)
                if rc != 1:
                    bad += 1
                vals.append(rate)
            med = statistics.median(vals)
            row += f"{med:>12.1f}"
            if bad:
                row += f" !{bad}"
        print(row)
    print("\nMH/s (median); !N marks runs that found a hit in the fixed range")
    return 0


if __name__ == "__main__":
    sys.exit(main())

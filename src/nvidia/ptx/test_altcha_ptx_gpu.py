#!/usr/bin/env python3
"""Run the Altcha SHA-384/SHA-512 PTX kernel on a real GPU.

Needs a machine with libcuda.so.1, a device and the built library. The
no-build equivalent (drives the checked-in kernel directly) is
altcha_gpu_selftest.py, which also runs this script when the .so exists.
It exercises the same C entry point the core dispatches to:

    anubis_ptx_altcha_solve(base, base_len, is384, cost, key_len, prefix,
                            prefix_len, prefix_nibble, start, count,
                            budget_ms, &counter, key_hex, &ms)

and compares every reported key with hashlib, then prints counters/s and
SHA compressions/s.

    python3 test_altcha_ptx_gpu.py [--cost 10] [--count 4096]
"""

import argparse
import ctypes
import hashlib
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
LIB = os.path.join(ROOT, "libanubis_solver.so")

FAILS = 0


def check(name, cond, detail=""):
    global FAILS
    if cond:
        print(f"  ok   {name}")
    else:
        FAILS += 1
        print(f"  FAIL {name}" + (f"  [{detail}]" if detail else ""))


def digest(alg_bits, base, counter, cost):
    name = f"sha{alg_bits}"
    d = hashlib.new(name, base + struct.pack(">I", counter)).digest()
    for _ in range(max(1, cost) - 1):
        d = hashlib.new(name, d).digest()
    return d


def load():
    lib = ctypes.CDLL(LIB)
    lib.anubis_ptx_altcha_available.restype = ctypes.c_int
    lib.anubis_ptx_altcha_solve.restype = ctypes.c_int
    lib.anubis_ptx_altcha_solve.argtypes = [
        ctypes.c_char_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32,
        ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_int,
        ctypes.c_uint64, ctypes.c_uint64, ctypes.c_double,
        ctypes.POINTER(ctypes.c_uint64), ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_double),
    ]
    return lib


def solve(lib, base, bits, cost, key_len, prefix, nibble, first, count,
          budget_ms=0.0):
    counter = ctypes.c_uint64(0)
    key = ctypes.create_string_buffer(129)
    ms = ctypes.c_double(0.0)
    pfx = b"" if prefix is None else prefix
    rc = lib.anubis_ptx_altcha_solve(
        base, len(base), 1 if bits == 384 else 0, cost, key_len, pfx,
        len(pfx), nibble, first, count, budget_ms,
        ctypes.byref(counter), key, ctypes.byref(ms),
    )
    return rc, int(counter.value), key.value.decode(), float(ms.value)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cost", type=int, default=10)
    ap.add_argument("--count", type=int, default=4096)
    args = ap.parse_args()

    if not os.path.exists(LIB):
        print(f"missing {LIB}; build with make first")
        return 1
    lib = load()
    if lib.anubis_ptx_altcha_available() != 1:
        print("no CUDA device / PTX backend here: skipped")
        return 0
    print("device: PTX backend available")

    base = b"altcha gpu self test salt||nonce"
    for bits in (384, 512):
        key_len = bits // 8
        want = [digest(bits, base, c, 2) for c in range(16)]
        prefix = want[9][:3]
        rc, counter, key, ms = solve(lib, base, bits, 2, key_len, prefix,
                                     16, 0, 16)
        check(f"SHA-{bits} hit", rc == 0 and counter == 9,
              f"rc={rc} counter={counter}")
        check(f"SHA-{bits} key", key == want[9][:key_len].hex(),
              f"{key} != {want[9][:key_len].hex()}")

        prefix = want[5][:2]
        nib = want[5][2] >> 4
        rc, counter, key, ms = solve(lib, base, bits, 2, key_len, prefix,
                                     nib, 0, 16)
        check(f"SHA-{bits} odd-nibble prefix",
              rc == 0 and counter == 5 and key == want[5][:key_len].hex(),
              f"rc={rc} counter={counter}")

    print("throughput")
    base = b"altcha benchmark"
    for bits in (384, 512):
        key_len = bits // 8
        # a prefix no counter in range produces, so the kernel scans all
        rc, _, _, ms = solve(lib, base, bits, args.cost, key_len,
                             b"\xff\xff\xff", 16, 0, args.count)
        if rc != 1:
            check(f"SHA-{bits} scan completes", False, f"rc={rc}")
            continue
        rate = args.count / (ms / 1000.0) if ms > 0 else 0.0
        print(f"  SHA-{bits} cost={args.cost}: {rate:,.0f} counters/s, "
              f"{rate * max(1, args.cost):,.0f} compressions/s "
              f"({ms:.1f} ms for {args.count})")

    print()
    if FAILS:
        print(f"{FAILS} check(s) failed")
        return 1
    print("all Altcha GPU checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

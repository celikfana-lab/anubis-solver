#!/usr/bin/env python3
"""Offline checks for altcha_sha512.ptx -- the Altcha SHA-384/SHA-512 kernel.

Runs the checked-in PTX in ptxsim (no GPU, no CUDA driver) and compares every
reported hit and key against hashlib, for both algorithms, several base
lengths around the 128-byte block and padding edges, and both an even-byte
prefix and an odd-length (nibble) one.

    python3 test_altcha_ptx.py

The real GPU run is `test_altcha_ptx_gpu.py` (needs libcuda) and the T4
numbers come from the Colab notebook.
"""

import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ptxsim

HERE = os.path.dirname(os.path.abspath(__file__))
KERNEL = os.path.join(HERE, "altcha_sha512.ptx")
KERNEL256 = os.path.join(HERE, "altcha_sha256.ptx")
RESULT_BYTES = 16 + 8 * 72          # count + pad, then 8 hits of 72 bytes
BASE_OFF = 0x1000
PREFIX_OFF = 0x2000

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
    msg = base + struct.pack(">I", counter)
    d = hashlib.new(name, msg).digest()
    for _ in range(max(1, cost) - 1):
        d = hashlib.new(name, d).digest()
    return d


def run(kernel, base, is384, cost, key_len, prefix, prefix_len, nibble,
        first, count):
    gm = bytearray(max(PREFIX_OFF + 64, RESULT_BYTES))
    gm[BASE_OFF:BASE_OFF + len(base)] = base
    gm[PREFIX_OFF:PREFIX_OFF + len(prefix)] = prefix
    params = {
        "base_ptr": ptxsim.GLOBAL_BASE + BASE_OFF,
        "base_len": len(base),
        "is384": 1 if is384 else 0,
        "cost": cost,
        "key_len": key_len,
        "prefix_ptr": ptxsim.GLOBAL_BASE + PREFIX_OFF,
        "prefix_len": prefix_len,
        "prefix_nibble": nibble,
        "base": first,
        "count": count,
        "results_ptr": ptxsim.GLOBAL_BASE,
    }
    for tid in range(count):
        kernel.run_thread(params, gm, count, 0, tid)
    got = struct.unpack_from("<I", gm, 0)[0]
    hits = []
    for i in range(min(got, 8)):
        off = 16 + i * 72
        counter = struct.unpack_from("<I", gm, off)[0]
        key = bytes(gm[off + 8:off + 8 + key_len])
        hits.append((counter, key))
    dumps = [bytes(gm[1024 + i * 64:1024 + i * 64 + key_len])
             for i in range(min(count, 16))]
    kdump = struct.unpack_from("<4Q", gm, 2048)
    return got, hits, dumps, kdump


def test_algorithm(kernel, alg_bits, base_len, cost):
    is384 = alg_bits == 384
    key_len = alg_bits // 8
    base = bytes((i * 37 + base_len) & 0xff for i in range(base_len))
    want = [digest(alg_bits, base, c, cost) for c in range(24)]

    # Even-length prefix: 3 bytes, first match at counter 7.
    prefix = want[7][:3]
    got, hits, dumps, _k = run(kernel, base, is384, cost, key_len, prefix, 3, 16, 0, 24)
    check(f"SHA-{alg_bits} base={base_len} cost={cost} digest dump",
          all(d == want[i][:key_len] for i, d in enumerate(dumps)),
          "digest dump differs from hashlib")
    ok = (got == 1 and hits and hits[0][0] == 7 and
          hits[0][1] == want[7][:key_len])
    check(f"SHA-{alg_bits} base={base_len} cost={cost} even prefix",
          ok, f"count={got} hits={hits[:1]}")

    # Odd-length prefix: 2 whole bytes + the high nibble of the third byte,
    # first match at counter 13.
    prefix_odd = want[13][:2]
    nib = want[13][2] >> 4
    got, hits, _, _k = run(kernel, base, is384, cost, key_len, prefix_odd, 2, nib,
                       0, 24)
    ok = (got == 1 and hits and hits[0][0] == 13 and
          hits[0][1] == want[13][:key_len])
    check(f"SHA-{alg_bits} base={base_len} cost={cost} odd prefix",
          ok, f"count={got} hits={hits[:1]}")

    # A prefix no counter in range produces.
    got, hits, _, _k = run(kernel, base, is384, cost, key_len, b"\xff\xff\xff", 3,
                       16, 0, 24)
    check(f"SHA-{alg_bits} base={base_len} cost={cost} no match",
          got == 0, f"count={got}")


def main():
    kernel = ptxsim.Kernel(KERNEL)
    kernel256 = ptxsim.Kernel(KERNEL256)
    print("kernels:", len(kernel.const), "and", len(kernel256.const),
          "constant bytes,", kernel.local_size, "/", kernel256.local_size,
          "local bytes")

    # K[0..3] as each kernel reads them. A const-addressing mistake reads zero.
    got, hits, _d, kdump = run(kernel, b"k", False, 1, 64, b"\xff\xff", 2,
                               16, 0, 1)
    check("SHA-512 const table K[0..3]",
          tuple(kdump) == (0x428a2f98d728ae22, 0x7137449123ef65cd,
                           0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc),
          str([hex(x) for x in kdump]))
    got, hits, _d, kdump = run(kernel256, b"k", False, 1, 32, b"\xff\xff", 2,
                               16, 0, 1)
    check("SHA-256 const table K[0..3]",
          kdump[:2] == (0x71374491428a2f98, 0xe9b5dba5b5c0fbcf),
          str([hex(x) for x in kdump]))

    # Decode both digests for a fixed message first: a wrong compression
    # would make every later check fail for an unhelpful reason.
    base = b"altcha self test base"
    for kern, alg_bits in ((kernel256, 256), (kernel, 384), (kernel, 512)):
        want = digest(alg_bits, base, 0, 1)
        got, hits, _, _k = run(kern, base, alg_bits == 384, 1,
                               alg_bits // 8, want[:4], 4, 16, 0, 1)
        check(f"SHA-{alg_bits} single counter digest",
              got == 1 and hits[0][1] == want[:alg_bits // 8],
              f"count={got}")

    print("block and padding edges")
    for alg_bits in (256, 384, 512):
        kern = kernel256 if alg_bits == 256 else kernel
        for base_len in (0, 16, 100, 111, 112, 200, 240, 300, 380, 500):
            for cost in (1, 2, 3):
                test_algorithm(kern, alg_bits, base_len, cost)

    print("counter range")
    base = b"counter range"
    want = [digest(512, base, c, 1) for c in range(40)]
    prefix = want[33][:2]
    got, hits, _, _k = run(kernel, base, False, 1, 64, prefix, 2, 16, 20, 20)
    check("counters start at base", got == 1 and hits[0][0] == 33,
          f"count={got} hits={hits[:1]}")

    print()
    if FAILS:
        print(f"{FAILS} check(s) failed")
        return 1
    print("all Altcha PTX checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

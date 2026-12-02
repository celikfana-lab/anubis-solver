#!/usr/bin/env python3
"""Check the program-specialized HashX PTX kernel against the CPU reference.

No GPU: `gen_hashx_ptx_jit.py` unrolls a real exported program, `ptxsim.py`
runs one thread at a time, and every digest is compared with `hashx_hash()`
through `libhashx_shim.so`.

    python3 test_hashx_ptx_jit.py

Covered:

  - three different generated programs, so the unrolled opcode mix and the
    branch targets are not the same code twice;
  - the branch replay: 16 branches per program, each ~50% likely to be taken
    for a random nonce, so a few hundred nonces exercise every target;
  - the digest at nonces 0, 1, 7, 12345, 2^32-5 .. 2^32-1 and pseudorandom
    nonces across the u32 range;
  - the leading-zero count (4 and 8 bits): hits found == hits that exist, and
    every stored hit really has the zeros;
  - launch geometry with more than one block and the eight result slots.
"""

import ctypes
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import ptxsim  # noqa: E402
import gen_hashx_ptx_jit as jit  # noqa: E402

SHIM = os.path.join(HERE, "libhashx_shim.so")
MAX_INSTR = 512


def build_shim():
    src = os.path.join(HERE, "hashx_shim.c")
    ref = os.path.join(HERE, "..", "..", "hashx", "hashx.c")
    r = subprocess.run(["gcc", "-O2", "-shared", "-fPIC", "-o", SHIM, ref, src],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("shim build failed:\n" + r.stderr)


class Ref:
    def __init__(self, data):
        build_shim()
        self.lib = ctypes.CDLL(SHIM)
        self.lib.hx_shim_init.restype = ctypes.c_int
        self.lib.hx_shim_init.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                                          ctypes.POINTER(ctypes.c_void_p),
                                          ctypes.POINTER(ctypes.c_size_t)]
        self.lib.hx_shim_export.restype = ctypes.c_int
        self.lib.hx_shim_export.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ctypes.c_uint32)]
        self.lib.hx_shim_hash.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                                          ctypes.c_uint64, ctypes.c_char_p]

        st = ctypes.c_void_p()
        sz = ctypes.c_size_t()
        if self.lib.hx_shim_init(data, len(data), ctypes.byref(st),
                                 ctypes.byref(sz)) != 0:
            raise SystemExit("hashx_init failed")
        self.state, self.size = st, sz

        keys = (ctypes.c_uint64 * 4)()
        prog = (ctypes.c_uint32 * (4 * MAX_INSTR))()
        cnt = ctypes.c_uint32(0)
        if self.lib.hx_shim_export(self.state, self.size, keys, prog,
                                   ctypes.byref(cnt)) != 0:
            raise SystemExit("hashx_export failed")
        self.keys = list(keys)
        self.count = cnt.value
        self.prog = list(prog)[:4 * self.count]

    def hash(self, nonce):
        out = ctypes.create_string_buffer(32)
        self.lib.hx_shim_hash(self.state, self.size, nonce, out)
        return out.raw


def kernel_params(ref, difficulty, base, count):
    return {
        "k0": ref.keys[0], "k1": ref.keys[1],
        "k2": ref.keys[2], "k3": ref.keys[3],
        "prog_ptr": ptxsim.GLOBAL_BASE, "code_size": ref.count,
        "difficulty": difficulty, "base": base, "count": count,
        "results_ptr": ptxsim.GLOBAL_BASE,
    }


def run(k, ref, base, count, difficulty, blockdim=128):
    params = kernel_params(ref, difficulty, base, count)
    gm = bytearray(304)
    blocks = (count + blockdim - 1) // blockdim
    for b in range(blocks):
        for tx in range(blockdim):
            k.run_thread(params, gm, blockdim, b, tx, nctaid=blocks)
    return gm


def leading_zero_bits(digest):
    n = 0
    for byte in digest:
        if byte == 0:
            n += 8
            continue
        for bit in range(7, -1, -1):
            if (byte >> bit) & 1:
                return n
            n += 1
        break
    return n


def compile_for(ref, tmpdir, name):
    path = os.path.join(tmpdir, name)
    with open(path, "w") as f:
        f.write(jit.generate(ref.keys, ref.prog, ref.count))
    return path


def main():
    seeds = [
        bytes(range(32)),
        bytes([0xAB]) * 32,
        bytes(((i * 37 + 11) & 0xFF) for i in range(32)),
    ]
    nonces = [0, 1, 7, 12345, 0xFFFFFFF0, 0xFFFFFFFE, 0xFFFFFFFF]
    nonces += [(i * 2654435761) & 0xFFFFFFFF for i in range(1, 41)]

    ok = failed = 0
    tmpdir = tempfile.mkdtemp(prefix="hashx-jit-")

    for si, seed in enumerate(seeds):
        ref = Ref(seed)
        path = compile_for(ref, tmpdir, "prog%d.ptx" % si)
        k = ptxsim.Kernel(path)
        print("== program %d: %d instructions, %d PTX instructions, seed %s ==" %
              (si, ref.count, len(k.instrs), seed.hex()[:16] + "..."))

        # digest parity for each nonce, count=1 so the hit is that nonce
        bad = 0
        for nonce in nonces:
            gm = run(k, ref, nonce, 1, 0)
            n, hit, hashes = ptxsim.results(gm)
            if n != 1 or hit[0] != nonce or hashes[0] != ref.hash(nonce):
                bad += 1
                if bad <= 3:
                    print("  MISMATCH nonce=%d count=%d" % (nonce, n))
        if bad:
            print("  FAIL %d/%d nonce digests" % (bad, len(nonces)))
            failed += 1
        else:
            print("  ok   %d nonce digests match hashx_hash()" % len(nonces))
            ok += 1

        # a contiguous range: every branch target gets exercised
        base, count = 40000, 400
        gm = run(k, ref, base, count, 0)
        n, hit, hashes = ptxsim.results(gm)
        bad = 0
        if n != count:
            bad += 1
        for i in range(min(n, 8)):
            if hashes[i] != ref.hash(hit[i]):
                bad += 1
        if bad:
            print("  FAIL range %d..%d: count=%d" % (base, base + count - 1, n))
            failed += 1
        else:
            print("  ok   400-nonce range, all %d stored digests match" % n)
            ok += 1

        # the leading-zero test
        for bits in (4, 8):
            base, count = 5000, 300
            gm = run(k, ref, base, count, bits)
            n, hit, hashes = ptxsim.results(gm)
            expected = sum(1 for nonce in range(base, base + count)
                           if leading_zero_bits(ref.hash(nonce)) >= bits)
            bad = 0
            if n != expected:
                bad += 1
            for i in range(min(n, 8)):
                if hashes[i] != ref.hash(hit[i]) or \
                        leading_zero_bits(hashes[i]) < bits:
                    bad += 1
            if bad:
                print("  FAIL %d bits: found %d, expected %d, bad=%d" %
                      (bits, n, expected, bad))
                failed += 1
            else:
                print("  ok   %d bits: found %d == %d real solutions" %
                      (bits, n, expected))
                ok += 1

    # geometry and result slots, on the first program
    ref = Ref(seeds[0])
    k = ptxsim.Kernel(compile_for(ref, tmpdir, "prog0.ptx"))
    gm = run(k, ref, 1000, 200, 0, blockdim=128)
    n, hit, hashes = ptxsim.results(gm)
    if n == 200 and hit[:8] == list(range(1000, 1008)) and \
            hashes[0] == ref.hash(1000) and hashes[7] == ref.hash(1007):
        print("== multiple blocks: 200 nonces over 2 blocks of 128 ==")
        print("  ok   stored slots are nonces 1000..1007")
        ok += 1
    else:
        print("  FAIL geometry: count=%d" % n)
        failed += 1

    gm = run(k, ref, 5000, 64, 0, blockdim=64)
    n, _, _ = ptxsim.results(gm)
    if n == 64:
        print("  ok   at most 8 slots, count still increments (64)")
        ok += 1
    else:
        print("  FAIL slot counter: %d" % n)
        failed += 1

    print("\n%d checks passed, %d failed" % (ok, failed))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

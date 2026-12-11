#!/usr/bin/env python3
"""Altcha SHA-256/384/512 PTX self-test, straight from a clone.

Drives the checked-in kernel (src/nvidia/ptx/altcha_sha512.ptx) through the
CUDA driver API with ctypes, the same ABI ptx_loader.c uses, and compares
every digest with hashlib. No build, no notebook, no repo state on the side:

    git clone -b altcha-sha512 --depth 1 \\
        https://github.com/celikfana-lab/anubis-solver.git
    python3 anubis-solver/src/nvidia/ptx/altcha_gpu_selftest.py

What it checks, in order (and why):

  * K[0..3] as each kernel reads them. A const-addressing mistake reads them
    as zero -- that is exactly how this kernel once produced wrong digests on
    a T4 while the offline simulator was green.
  * SHA-256/384/512 x cost 1/2 x short/120-byte base: 12 digest comparisons of
    16 counters each. cost=1 isolates the compression, cost=2 adds the chaining,
    the long base crosses a 128-byte block edge.
  * hit path: a 3-byte prefix and an odd 5-nibble prefix must find their
    counter and return the right key.
  * throughput at cost 1/10/100/1000.

It also checks the C loader if libanubis_solver.so is next to the repo root
(build with `make`), so the same run covers `anubis_ptx_altcha_solve`.

Exit codes: 0 all checks passed (or no CUDA device), 1 a check failed.
"""

import ctypes
import hashlib
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PTX_PATH = {256: os.path.join(HERE, "altcha_sha256.ptx"),
            384: os.path.join(HERE, "altcha_sha512.ptx"),
            512: os.path.join(HERE, "altcha_sha512.ptx")}

# Device buffer: results at 0, digest dump at 0x400, K dump at 0x800,
# salt||nonce at 0x1000, prefix at 0x2000.
RESULT_BYTES = 592
DUMP_OFF = 1024
K_OFF = 2048
BASE_OFF = 0x1000
PREFIX_OFF = 0x2000
READ_BYTES = K_OFF + 32
K64 = {384: (0x428a2f98d728ae22, 0x7137449123ef65cd,
             0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc),
       512: (0x428a2f98d728ae22, 0x7137449123ef65cd,
             0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc)}
K32 = (0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5)

FAILS = 0


def check(name, cond, detail=""):
    global FAILS
    if cond:
        print(f"  ok   {name}")
    else:
        FAILS += 1
        print(f"  FAIL {name}" + (f"  [{detail}]" if detail else ""))


def cuda():
    cu = ctypes.CDLL("libcuda.so.1")

    def fn(name, restype, *argtypes):
        f = getattr(cu, name)
        f.restype = restype
        f.argtypes = list(argtypes)
        return f

    fns = {
        "cuInit": fn("cuInit", ctypes.c_int, ctypes.c_uint),
        "cuDeviceGet": fn("cuDeviceGet", ctypes.c_int,
                          ctypes.POINTER(ctypes.c_int), ctypes.c_int),
        "cuDeviceGetName": fn("cuDeviceGetName", ctypes.c_int,
                              ctypes.c_char_p, ctypes.c_int, ctypes.c_int),
        "cuDevicePrimaryCtxRetain": fn(
            "cuDevicePrimaryCtxRetain", ctypes.c_int,
            ctypes.POINTER(ctypes.c_void_p), ctypes.c_int),
        "cuCtxSetCurrent": fn("cuCtxSetCurrent", ctypes.c_int,
                              ctypes.c_void_p),
        "cuModuleLoadData": fn("cuModuleLoadData", ctypes.c_int,
                               ctypes.POINTER(ctypes.c_void_p),
                               ctypes.c_void_p),
        "cuModuleLoadDataEx": fn("cuModuleLoadDataEx", ctypes.c_int,
                                 ctypes.POINTER(ctypes.c_void_p),
                                 ctypes.c_void_p, ctypes.c_uint,
                                 ctypes.POINTER(ctypes.c_int),
                                 ctypes.POINTER(ctypes.c_void_p)),
        "cuModuleGetFunction": fn("cuModuleGetFunction", ctypes.c_int,
                                  ctypes.POINTER(ctypes.c_void_p),
                                  ctypes.c_void_p, ctypes.c_char_p),
        "cuMemAlloc_v2": fn("cuMemAlloc_v2", ctypes.c_int,
                            ctypes.POINTER(ctypes.c_uint64), ctypes.c_size_t),
        "cuMemcpyHtoD_v2": fn("cuMemcpyHtoD_v2", ctypes.c_int,
                              ctypes.c_uint64, ctypes.c_void_p,
                              ctypes.c_size_t),
        "cuMemcpyDtoH_v2": fn("cuMemcpyDtoH_v2", ctypes.c_int,
                              ctypes.c_void_p, ctypes.c_uint64,
                              ctypes.c_size_t),
        "cuMemsetD8_v2": fn("cuMemsetD8_v2", ctypes.c_int, ctypes.c_uint64,
                            ctypes.c_ubyte, ctypes.c_size_t),
        "cuLaunchKernel": fn("cuLaunchKernel", ctypes.c_int, ctypes.c_void_p,
                             ctypes.c_uint, ctypes.c_uint, ctypes.c_uint,
                             ctypes.c_uint, ctypes.c_uint, ctypes.c_uint,
                             ctypes.c_uint, ctypes.c_void_p,
                             ctypes.POINTER(ctypes.c_void_p),
                             ctypes.c_void_p),
        "cuCtxSynchronize": fn("cuCtxSynchronize", ctypes.c_int),
    }
    return fns


class Gpu:
    def __init__(self, algorithm):
        self.cu = cuda()
        cu = self.cu
        assert cu["cuInit"](0) == 0, "cuInit failed"
        dev = ctypes.c_int(0)
        assert cu["cuDeviceGet"](ctypes.byref(dev), 0) == 0
        name = ctypes.create_string_buffer(64)
        cu["cuDeviceGetName"](name, 64, dev)
        self.name = name.value.decode()
        ctx = ctypes.c_void_p()
        assert cu["cuDevicePrimaryCtxRetain"](ctypes.byref(ctx), dev) == 0
        cu["cuCtxSetCurrent"](ctx)

        self.algorithm = algorithm
        self.ptx_path = PTX_PATH[algorithm]
        ptx = open(self.ptx_path, "rb").read() + b"\0"
        mod = ctypes.c_void_p()
        rc = cu["cuModuleLoadData"](ctypes.byref(mod), ptx)
        if rc != 0:
            log = ctypes.create_string_buffer(16384)
            opts = (ctypes.c_int * 2)(2, 3)      # CU_JIT_ERROR_LOG_BUFFER(_SIZE)
            vals = (ctypes.c_void_p * 2)(ctypes.cast(log, ctypes.c_void_p),
                                         ctypes.c_void_p(16384))
            rc2 = cu["cuModuleLoadDataEx"](ctypes.byref(mod), ptx, 2, opts,
                                           vals)
            raise RuntimeError(f"module load failed ({rc}/{rc2}):\n"
                               f"{log.value.decode()}")
        fn = ctypes.c_void_p()
        assert cu["cuModuleGetFunction"](ctypes.byref(fn), mod,
                                         b"altcha_kernel") == 0
        self.fn = fn
        self.buf = ctypes.c_uint64(0)
        assert cu["cuMemAlloc_v2"](ctypes.byref(self.buf), 0x3000) == 0

    def launch(self, base, cost, key_len, prefix, nibble, first,
               count, block=256):
        cu = self.cu
        host = bytearray(0x3000)
        host[BASE_OFF:BASE_OFF + len(base)] = base
        host[PREFIX_OFF:PREFIX_OFF + len(prefix)] = prefix
        src = ctypes.create_string_buffer(bytes(host), len(host))
        assert cu["cuMemcpyHtoD_v2"](self.buf.value,
                                     ctypes.cast(src, ctypes.c_void_p),
                                     len(host)) == 0
        base_ptr = ctypes.c_uint64(self.buf.value + BASE_OFF)
        blen = ctypes.c_uint32(len(base))
        fan = ctypes.c_uint32(1 if self.algorithm == 384 else 0)
        cost_c = ctypes.c_uint32(cost)
        klen = ctypes.c_uint32(key_len)
        pref_ptr = ctypes.c_uint64(self.buf.value + PREFIX_OFF)
        plen = ctypes.c_uint32(len(prefix))
        nib = ctypes.c_uint32(nibble)
        db = ctypes.c_uint32(first)
        dn = ctypes.c_uint32(count)
        res = ctypes.c_uint64(self.buf.value)
        # Keep the argument objects alive until the launch returns.
        argvals = (base_ptr, blen, fan, cost_c, klen, pref_ptr, plen, nib,
                   db, dn, res)
        params = (ctypes.c_void_p * len(argvals))(
            *[ctypes.addressof(x) for x in argvals])

        assert cu["cuMemsetD8_v2"](self.buf.value, 0, RESULT_BYTES) == 0
        t0 = time.perf_counter()
        blocks = (count + block - 1) // block
        assert cu["cuLaunchKernel"](self.fn, blocks, 1, 1, block, 1, 1, 0,
                                    None, params, None) == 0
        assert cu["cuCtxSynchronize"]() == 0
        ms = (time.perf_counter() - t0) * 1000.0

        out = ctypes.create_string_buffer(READ_BYTES)
        assert cu["cuMemcpyDtoH_v2"](ctypes.cast(out, ctypes.c_void_p),
                                     self.buf.value, READ_BYTES) == 0
        raw = out.raw
        hits = struct.unpack_from("<I", raw, 0)[0]
        found = []
        for i in range(min(hits, 8)):
            off = 16 + i * 72
            counter = struct.unpack_from("<I", raw, off)[0]
            found.append((counter, raw[off + 8:off + 8 + key_len]))
        dumps = [raw[DUMP_OFF + i * 64:DUMP_OFF + i * 64 + key_len]
                 for i in range(min(count, 16))]
        kdump = struct.unpack_from("<4Q", raw, K_OFF)
        return found, ms, dumps, kdump


def digest(bits, base, counter, cost):
    d = hashlib.new(f"sha{bits}", base + struct.pack(">I", counter)).digest()
    for _ in range(max(1, cost) - 1):
        d = hashlib.new(f"sha{bits}", d).digest()
    return d


def main():
    print("Altcha GPU self-test: SHA-256 / SHA-384 / SHA-512")
    for name, path in PTX_PATH.items():
        if not os.path.exists(path):
            print(f"missing {path}")
            return 1
    try:
        cuda()
    except OSError as exc:
        print("no CUDA driver:", exc)
        return 0

    failed = 0
    for alg in (256, 384, 512):
        print(f"\n== SHA-{alg} ==")
        ptx_bytes = open(PTX_PATH[alg], "rb").read()
        print("kernel:", os.path.basename(PTX_PATH[alg]),
              len(ptx_bytes), "bytes, sha256",
              hashlib.sha256(ptx_bytes).hexdigest()[:16])
        try:
            gpu = Gpu(alg)
        except AssertionError:
            print("no usable CUDA device")
            return 0
        print("device:", gpu.name)

        _, _, _, kd = gpu.launch(b"k", 1, alg // 8, b"\xff\xff", 16, 0, 1)
        if alg == 256:
            expect = (0x71374491428a2f98, 0xe9b5dba5b5c0fbcf)
            ok = kd[:2] == expect
        else:
            ok = kd == K64[alg]
        check(f"SHA-{alg} K[0..3] read through const", ok,
              str([hex(x) for x in kd]))
        if not ok:
            failed += 1
            print("  (a cvta.const base reads these as zero; use mov)")
            continue

        print(f"  digest matrix")
        short = b"altcha gpu selftest salt||nonce"
        long = b"x" * 120
        klen = alg // 8
        for cost in (1, 2):
            for label, base in (("short", short), ("long", long)):
                want = [digest(alg, base, c, cost) for c in range(16)]
                found, _, dumps, _ = gpu.launch(
                    base, cost, klen, want[9][:3], 16, 0, 16)
                bad = [i for i, d in enumerate(dumps) if d != want[i][:klen]]
                tag = f"cost={cost} {label}({len(base)}B)"
                if bad:
                    failed += 1
                    i = bad[0]
                    print(f"  FAIL {tag} counter {i}:")
                    print(f"       kernel {dumps[i].hex()}")
                    print(f"       python {want[i][:klen].hex()}")
                else:
                    print(f"  ok   {tag}")
                if found != [(9, want[9][:klen])]:
                    failed += 1
                    print(f"  FAIL {tag} hit: expected counter 9, got "
                          f"{[(c, k.hex()[:16]) for c, k in found]}")

        want = [digest(alg, short, c, 2) for c in range(16)]
        found, _, _, _ = gpu.launch(short, 2, klen, want[5][:2],
                                    want[5][2] >> 4, 0, 16)
        check("hit path, odd 5-nibble prefix",
              found == [(5, want[5][:klen])],
              str([(c, k.hex()[:16]) for c, k in found]))

        print(f"  throughput")
        base = b"altcha benchmark"
        print(f"    {'cost':>5} {'counters/s':>12} {'compressions/s':>15} "
              f"{'ms':>8}")
        for cost, count in ((1, 1 << 16), (10, 1 << 15), (100, 1 << 13),
                            (1000, 1 << 11)):
            found, ms, _, _ = gpu.launch(base, cost, klen, b"\xff\xff\xff",
                                         16, 0, count)
            if found:
                failed += 1
                print(f"    unexpected hit at cost={cost}: {found[:1]}")
                continue
            cps = count / (ms / 1000.0)
            print(f"    {cost:>5} {cps:>12,.0f} {cps * max(1, cost):>15,.0f}"
                  f" {ms:>8.1f}")

    lib = os.path.join(HERE, "..", "..", "..", "libanubis_solver.so")
    if os.path.exists(lib):
        print("\nC loader (libanubis_solver.so present)")
        rc = os.system(f"{sys.executable} "
                       f"{os.path.join(HERE, 'test_altcha_ptx_gpu.py')} "
                       f"--cost 10 --count 4096")
        if rc != 0:
            check("C loader test", False, f"exit {rc >> 8}")
    else:
        print("\nC loader: skipped (no libanubis_solver.so; run make first)")

    failed += FAILS
    print()
    if failed:
        print(f"{failed} check(s) failed")
        return 1
    print("all Altcha GPU checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

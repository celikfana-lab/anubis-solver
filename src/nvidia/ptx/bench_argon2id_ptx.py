#!/usr/bin/env python3
"""Load the Argon2id kernel as PTX and compare it with the CUDA runtime.

Argon2id is memory-hard: m=19456 KiB, t=2, p=1, so every candidate nonce owns
19 MiB and the kernel is bound by global-memory latency/bandwidth, not by the
instruction set. This script answers the only question PTX can answer here:
does the driver-JITed PTX execute at the same rate as the CUDA runtime build of
the same kernel?

It emits PTX from `../cuda/cuda_argon2.cu` with `nvcc -ptx`, loads it through
the driver API (`cuModuleLoadData`), allocates the same 19 MiB per lane, and
runs the kernel with the same grid (one 64-thread block per nonce). Then it
builds the CUDA runtime backend and runs that too, plus a CPU reference.

    python3 bench_argon2id_ptx.py --arch sm_75 [--lanes 128] [--hashes 512]

Requires nvcc (to emit PTX), gcc, and argon2-cffi for the CPU check. Colab's
T4 image has all three after `pip install argon2-cffi`.
"""

import argparse
import ctypes
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CUDA_SRC = os.path.normpath(os.path.join(HERE, "..", "cuda", "cuda_argon2.cu"))
A2_M = 19456
A2_T = 2
A2_RESULTS = 304                      # u32 count; u32 pad[3]; u32 nonces[8]; u32 hashes[8][8]


class A2Res(ctypes.Structure):
    _fields_ = [("count", ctypes.c_uint32),
                ("pad", ctypes.c_uint32 * 3),
                ("nonces", ctypes.c_uint32 * 8),
                ("hashes", (ctypes.c_uint32 * 8) * 8)]


class Driver:
    """The handful of CUDA driver calls this experiment needs."""

    def __init__(self):
        self.lib = ctypes.CDLL("libcuda.so.1")
        self.dev = ctypes.c_int()
        self.ctx = ctypes.c_void_p()
        self.mod = ctypes.c_void_p()
        self.fn = ctypes.c_void_p()
        self._proto()
        self._ck(self.lib.cuInit(0), "cuInit")
        self._ck(self.lib.cuDeviceGet(ctypes.byref(self.dev), 0), "cuDeviceGet")
        self._ck(self.lib.cuDevicePrimaryCtxRetain(
            ctypes.byref(self.ctx), self.dev), "cuDevicePrimaryCtxRetain")
        self._ck(self.lib.cuCtxSetCurrent(self.ctx), "cuCtxSetCurrent")

    def _proto(self):
        L = self.lib
        L.cuInit.argtypes = [ctypes.c_uint]
        L.cuDeviceGet.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_int]
        L.cuDevicePrimaryCtxRetain.argtypes = [ctypes.POINTER(ctypes.c_void_p),
                                               ctypes.c_int]
        L.cuDevicePrimaryCtxRelease.argtypes = [ctypes.c_int]
        L.cuCtxSetCurrent.argtypes = [ctypes.c_void_p]
        L.cuCtxSynchronize.argtypes = []
        L.cuModuleLoadData.argtypes = [ctypes.POINTER(ctypes.c_void_p),
                                       ctypes.c_char_p]
        L.cuModuleGetFunction.argtypes = [ctypes.POINTER(ctypes.c_void_p),
                                          ctypes.c_void_p, ctypes.c_char_p]
        L.cuMemAlloc_v2.argtypes = [ctypes.POINTER(ctypes.c_uint64),
                                    ctypes.c_size_t]
        L.cuMemFree_v2.argtypes = [ctypes.c_uint64]
        L.cuMemcpyHtoD_v2.argtypes = [ctypes.c_uint64, ctypes.c_void_p,
                                      ctypes.c_size_t]
        L.cuMemcpyDtoH_v2.argtypes = [ctypes.c_void_p, ctypes.c_uint64,
                                      ctypes.c_size_t]
        L.cuMemsetD8_v2.argtypes = [ctypes.c_uint64, ctypes.c_ubyte,
                                    ctypes.c_size_t]
        L.cuLaunchKernel.argtypes = [
            ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint,
            ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint,
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p)]
        for name in ("cuCtxSynchronize", "cuMemAlloc_v2", "cuMemFree_v2"):
            getattr(L, name).restype = ctypes.c_int
        for name in ("cuMemcpyHtoD_v2", "cuMemcpyDtoH_v2", "cuMemsetD8_v2",
                     "cuLaunchKernel"):
            getattr(L, name).restype = ctypes.c_int
        L.cuDevicePrimaryCtxRelease.restype = ctypes.c_int

    @staticmethod
    def _ck(ret, what):
        if ret != 0:
            raise RuntimeError("%s failed: CUresult %d" % (what, ret))

    def load(self, ptx, entry="argon2id_kernel"):
        t0 = time.perf_counter()
        self._ck(self.lib.cuModuleLoadData(ctypes.byref(self.mod),
                                           ptx.encode() if isinstance(ptx, str)
                                           else ptx), "cuModuleLoadData")
        jit_ms = (time.perf_counter() - t0) * 1000.0
        self._ck(self.lib.cuModuleGetFunction(ctypes.byref(self.fn), self.mod,
                                              entry.encode()),
                 "cuModuleGetFunction(%s)" % entry)
        return jit_ms

    def alloc(self, size):
        p = ctypes.c_uint64()
        self._ck(self.lib.cuMemAlloc_v2(ctypes.byref(p), size), "cuMemAlloc")
        return p.value

    def free(self, p):
        if p:
            self.lib.cuMemFree_v2(p)

    def close(self):
        self.lib.cuDevicePrimaryCtxRelease(self.dev)


def build_ptx(arch, out):
    r = subprocess.run(["nvcc", "-ptx", "-arch=" + arch, "-o", out, CUDA_SRC],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("nvcc -ptx failed:\n" + r.stdout + r.stderr)
    text = open(out).read()
    # PTX writes ".visible .entry argon2id_kernel(" with the parameter list
    # attached, so stop at the identifier rather than taking the rest of token.
    m = re.search(r"\.visible\s+\.entry\s+([A-Za-z_][A-Za-z0-9_$]*)", text)
    entry = m.group(1) if m else "argon2id_kernel"
    return text, entry


def build_cuda(arch, out):
    if shutil.which("nvcc") is None:
        return None, "nvcc not on PATH"
    r = subprocess.run(["nvcc", "-O3", "-arch=" + arch, "-shared",
                        "-Xcompiler", "-fPIC", "-o", out, CUDA_SRC,
                        "-lpthread"], capture_output=True, text=True)
    if r.returncode != 0:
        return None, (r.stdout + r.stderr)[-1500:]
    return out, "built"


class Runner:
    def __init__(self, drv, fn, challenge, use_le, lanes):
        self.d = drv
        self.fn = fn
        self.challenge = challenge
        self.use_le = use_le
        self.lanes = lanes
        self.d_ch = drv.alloc(4096)
        drv.lib.cuMemcpyHtoD_v2(self.d_ch, ctypes.c_char_p(challenge),
                               len(challenge))
        self.d_res = drv.alloc(A2_RESULTS)
        self.mem_per_lane = (A2_M + 3) * 128 * 8
        self.d_mem = drv.alloc(self.mem_per_lane * lanes)

    def launch(self, base, count, difficulty):
        d = self.d
        d.lib.cuMemsetD8_v2(self.d_res, 0, A2_RESULTS)
        a_ch = ctypes.c_void_p(self.d_ch)
        a_clen = ctypes.c_uint32(len(self.challenge))
        a_le = ctypes.c_uint32(self.use_le)
        a_diff = ctypes.c_uint32(difficulty)
        a_base = ctypes.c_uint32(base & 0xFFFFFFFF)
        a_count = ctypes.c_uint32(count)
        a_mem = ctypes.c_void_p(self.d_mem)
        a_res = ctypes.c_void_p(self.d_res)
        args = (ctypes.c_void_p * 8)()
        for i, v in enumerate((a_ch, a_clen, a_le, a_diff, a_base, a_count,
                               a_mem, a_res)):
            args[i] = ctypes.cast(ctypes.byref(v), ctypes.c_void_p)
        d._ck(d.lib.cuLaunchKernel(self.fn, count, 1, 1, 64, 1, 1, 0, None,
                                   args, None), "cuLaunchKernel")
        d._ck(d.lib.cuCtxSynchronize(), "cuCtxSynchronize")

    def digest(self, nonce, difficulty=0):
        self.launch(nonce, 1, difficulty)
        r = A2Res()
        self.d.lib.cuMemcpyDtoH_v2(ctypes.byref(r), self.d_res, A2_RESULTS)
        if r.count == 0:
            return None, None
        words = [int(r.hashes[0][i]) for i in range(8)]
        return int(r.nonces[0]), b"".join(w.to_bytes(4, "big") for w in words)

    def rate(self, total, difficulty=32):
        t0 = time.perf_counter()
        done = 0
        while done < total:
            n = min(self.lanes, total - done)
            self.launch(done, n, difficulty)
            done += n
        dt = time.perf_counter() - t0
        return total / dt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", default="sm_75")
    ap.add_argument("--lanes", type=int, default=128)
    ap.add_argument("--hashes", type=int, default=512)
    ap.add_argument("--ptx", default=os.path.join(HERE, "argon2id_cuda.ptx"))
    args = ap.parse_args()

    challenge = bytes.fromhex("ab" * 64)
    use_le = 1

    print("== emit PTX from cuda_argon2.cu ==")
    ptx, entry = build_ptx(args.arch, args.ptx)
    print("  %s: %d bytes, entry %s" % (args.ptx, len(ptx), entry))

    drv = Driver()
    jit_ms = drv.load(ptx, entry)
    print("  driver JIT: %.0f ms" % jit_ms)
    runner = Runner(drv, drv.fn, challenge, use_le, args.lanes)
    print("  %d lanes x %.1f MiB = %.2f GiB" %
          (args.lanes, (A2_M + 3) * 128 * 8 / 2**20,
           args.lanes * (A2_M + 3) * 128 * 8 / 2**30))

    out = {"arch": args.arch, "lanes": args.lanes, "entry": entry,
           "driver_jit_ms": jit_ms, "correctness": []}

    try:
        import argon2.low_level as ll
    except Exception as exc:  # noqa: BLE001
        ll = None
        print("  argon2-cffi not installed (%s); skipping the CPU digest check" % exc)

    failed = 0
    print("\n== correctness: difficulty 0, PTX digest vs argon2-cffi ==")
    for nonce in (0, 1, 7, 123456):
        got, digest = runner.digest(nonce)
        ok = got == nonce and digest is not None
        if ok and ll is not None:
            salt = nonce.to_bytes(8, "little" if use_le else "big")
            ref = ll.hash_secret_raw(challenge, salt, A2_T, A2_M, 1, 32,
                                     ll.Type.ID)
            ok = digest == ref
        print("  nonce=%-7d %s" % (nonce, "ok" if ok else "MISMATCH"))
        out["correctness"].append({"nonce": nonce, "ok": ok})
        if not ok:
            failed += 1

    print("\n== PTX throughput ==")
    reps = []
    for _ in range(3):
        hps = runner.rate(args.hashes)
        reps.append(hps)
        print("  %.2f H/s" % hps)
    ptx_hps = max(reps)
    out["ptx_hps"] = ptx_hps
    out["ptx_reps"] = reps

    # free the 2.5 GiB before the CUDA runtime backend allocates its own
    drv.free(runner.d_mem)
    drv.free(runner.d_res)
    drv.free(runner.d_ch)
    drv.close()

    cuda_so, cuda_log = build_cuda(args.arch, os.path.join(HERE, "libcuda_argon2.so"))
    if cuda_so:
        print("\n== CUDA runtime backend ==")
        cl = ctypes.CDLL(cuda_so)
        cl.anubis_cuda_argon2_solve.restype = ctypes.c_int
        cl.anubis_cuda_argon2_solve.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int,
            ctypes.c_uint64, ctypes.c_double, ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_char_p, ctypes.POINTER(ctypes.c_double)]
        reps = []
        for _ in range(3):
            nonce = ctypes.c_uint32(0)
            hexout = ctypes.create_string_buffer(65)
            ms = ctypes.c_double(0.0)
            t0 = time.perf_counter()
            rc = cl.anubis_cuda_argon2_solve(challenge, len(challenge), use_le,
                                             32, args.hashes - 1, 0.0,
                                             ctypes.byref(nonce), hexout,
                                             ctypes.byref(ms))
            dt = time.perf_counter() - t0
            if rc not in (0, 1):
                print("  CUDA backend failed rc=%d" % rc)
                break
            reps.append(args.hashes / dt)
            print("  %.2f H/s (rc=%d)" % (reps[-1], rc))
        if reps:
            out["cuda_hps"] = max(reps)
            out["cuda_reps"] = reps
            out["ptx_vs_cuda"] = out["ptx_hps"] / out["cuda_hps"]
    else:
        print("\n== CUDA runtime backend skipped: %s ==" % cuda_log)
        out["cuda_skip"] = cuda_log

    if ll is not None:
        print("\n== CPU reference (argon2-cffi, one process) ==")
        t0 = time.perf_counter()
        n = 16
        for i in range(n):
            salt = i.to_bytes(8, "little")
            ll.hash_secret_raw(challenge, salt, A2_T, A2_M, 1, 32,
                               ll.Type.ID)
        cpu_hps = n / (time.perf_counter() - t0)
        out["cpu_hps"] = cpu_hps
        print("  %.1f H/s" % cpu_hps)
        out["ptx_vs_cpu"] = out["ptx_hps"] / cpu_hps

    out["failures"] = failed
    print("\nPTX %.1f H/s" % out["ptx_hps"])
    if out.get("cuda_hps"):
        print("PTX / CUDA: %.3fx" % out["ptx_vs_cuda"])
    if out.get("cpu_hps"):
        print("PTX / CPU:  %.1fx" % out["ptx_vs_cpu"])
    if failed:
        print("\n%d CORRECTNESS CHECK(S) FAILED" % failed)
    else:
        print("\nALL ARGON2ID PTX CHECKS PASSED")

    with open(os.path.join(HERE, "argon2id_ptx_result.json"), "w") as f:
        json.dump(out, f, indent=1)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

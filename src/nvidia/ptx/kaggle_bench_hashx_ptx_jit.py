#!/usr/bin/env python3
"""HashX in PTX, interpreted vs program-specialized, against the CUDA kernel.

    python3 kaggle_bench_hashx_ptx_jit.py [sm_75]

Builds:
  - hashx_interp.cubin   the generic interpreter (gen_hashx_ptx.py)
  - hashx_jit.ptx        this challenge's program, unrolled (gen_hashx_ptx_jit.py)
  - libanubis_ptx_loader.so
  - libhashx_shim.so     the CPU reference
  - libcuda_hashx.so     cuda_hashx.cu, when nvcc is available

Every JIT digest is compared with hashx_hash(); a 12- and 16-bit search must
return the *first* real solution, same as the CPU search. Then all three GPU
implementations scan a fixed range at a difficulty no digest can meet, so the
MH/s figure is nonces / wall time with nothing hidden.

Writes result.json next to this file.
"""

import ctypes
import json
import os
import shutil
import subprocess
import sys
import time

import ptx_bench_common as common
import gen_hashx_ptx_jit as jitgen

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_NONCE = 0xFFFFFFFF


class Shm:
    def __init__(self, so, seed):
        self.lib = ctypes.CDLL(so)
        self.lib.hx_shim_init.restype = ctypes.c_int
        self.lib.hx_shim_init.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                                          ctypes.POINTER(ctypes.c_void_p),
                                          ctypes.POINTER(ctypes.c_size_t)]
        self.lib.hx_shim_export.restype = ctypes.c_int
        self.lib.hx_shim_export.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32)]
        self.lib.hx_shim_hash.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                                           ctypes.c_uint64, ctypes.c_char_p]
        self.lib.hx_shim_scan.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                                           ctypes.c_uint32, ctypes.c_char_p]

        st = ctypes.c_void_p()
        sz = ctypes.c_size_t()
        if self.lib.hx_shim_init(seed, len(seed), ctypes.byref(st),
                                 ctypes.byref(sz)) != 0:
            raise SystemExit("hashx_init rejected the seed")
        self.state, self.size = st, sz
        keys = (ctypes.c_uint64 * 4)()
        prog = (ctypes.c_uint32 * (4 * 512))()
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


def cpu_rate(shim, samples=200000):
    out = ctypes.create_string_buffer(32)
    t = time.perf_counter()
    shim.lib.hx_shim_scan(shim.state, shim.size, samples, out)
    return samples / (time.perf_counter() - t) / 1e6


def build_cuda_hashx(here, arch):
    """Compile cuda_hashx.cu + hashx.c into libcuda_hashx.so, if nvcc exists.

    Returns (path, log) or (None, reason). The .cu file only needs
    hashx_export() from the C reference, so hashx.c is compiled by gcc and the
    object is linked in; that keeps nvcc from compiling the C file as C++.
    """
    if shutil.which("nvcc") is None:
        return None, "nvcc not on PATH"
    ref = os.path.normpath(os.path.join(here, "..", "..", "hashx", "hashx.c"))
    obj = os.path.join(here, "hashx_cuda_ref.o")
    out = os.path.join(here, "libcuda_hashx.so")
    r = subprocess.run(["gcc", "-O2", "-c", "-fPIC", ref, "-o", obj],
                       capture_output=True, text=True)
    if r.returncode != 0:
        return None, "gcc hashx.c failed: " + r.stderr[-800:]
    r = subprocess.run(["nvcc", "-O3", "-arch=" + arch, "-shared",
                        "-Xcompiler", "-fPIC", "-o", out,
                        os.path.join(here, "..", "cuda", "cuda_hashx.cu"),
                        obj, "-lpthread"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        return None, "nvcc failed: " + (r.stdout + r.stderr)[-1200:]
    return out, "built"


def main():
    arch = sys.argv[1] if len(sys.argv) > 1 else "sm_75"

    common.build_cubins(HERE, arch, "2")
    loader = common.build_loader(HERE)
    shim_so = common.build_hashx_shim(HERE)
    cuda_so, cuda_log = build_cuda_hashx(HERE, arch)
    print("cuda backend:", cuda_log)

    os.environ["ANUBIS_PTX_DIR"] = os.path.join(HERE, "cubin")
    # one launch per device per 16M nonces, so the scan is not launch-bound
    os.environ.setdefault("ANUBIS_PTX_CHUNK", str(1 << 24))
    os.environ.setdefault("ANUBIS_CUDA_HASHX_CHUNK", str(1 << 26))

    lib = ctypes.CDLL(loader)
    lib.anubis_ptx_hashx_available.restype = ctypes.c_int
    lib.anubis_ptx_hashx_info.restype = ctypes.c_char_p
    lib.anubis_ptx_hashx_jit_info.restype = ctypes.c_char_p
    lib.anubis_ptx_hashx_set_program.restype = ctypes.c_int
    lib.anubis_ptx_hashx_set_program.argtypes = [
        ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_uint32]
    lib.anubis_ptx_hashx_load_ptx.restype = ctypes.c_int
    lib.anubis_ptx_hashx_load_ptx.argtypes = [ctypes.c_char_p]
    lib.anubis_ptx_hashx_solve.restype = ctypes.c_int
    lib.anubis_ptx_hashx_solve.argtypes = [
        ctypes.c_int, ctypes.c_uint64, ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint32), ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_double)]

    if not lib.anubis_ptx_hashx_available():
        raise SystemExit("no usable CUDA device / hashx_interp.cubin")
    print("device:", lib.anubis_ptx_hashx_info().decode())

    seed = bytes(range(32))
    shim = Shm(shim_so, seed)
    keys = (ctypes.c_uint64 * 4)(*shim.keys)
    prog = (ctypes.c_uint32 * len(shim.prog))(*shim.prog)
    if lib.anubis_ptx_hashx_set_program(keys, prog, shim.count) != 0:
        raise SystemExit("anubis_ptx_hashx_set_program failed")
    print("program: %d instructions, seed %s" % (shim.count, seed.hex()))

    def solve(difficulty, start=0, max_nonce=MAX_NONCE):
        nonce = ctypes.c_uint32(0)
        out = ctypes.create_string_buffer(65)
        ms = ctypes.c_double(0.0)
        rc = lib.anubis_ptx_hashx_solve(difficulty, start, max_nonce,
                                        ctypes.byref(nonce), out,
                                        ctypes.byref(ms))
        return rc, nonce.value, out.value.decode(), ms.value

    result = {
        "arch": arch,
        "seed_hex": seed.hex(),
        "instructions": shim.count,
        "info": lib.anubis_ptx_hashx_info().decode(),
        "correctness": [],
        "bench": {},
    }

    total = 1 << 28

    def scan(label):
        reps = []
        for _ in range(3):
            rc, _, _, ms = solve(64, 0, total - 1)
            if rc != 1:
                raise SystemExit("%s expected exhaustion, rc=%d" % (label, rc))
            reps.append(ms)
        best = min(reps)
        mhps = total / (best / 1000.0) / 1e6
        print("  %-12s %8.2f ms  %9.2f MH/s  (reps %s)" %
              (label, best, mhps, ", ".join("%.2f" % x for x in reps)))
        result["bench"][label] = {"scanned": total, "ms": reps,
                                  "best_ms": best, "mhps": mhps}
        return mhps

    print("\n== interpreter PTX (hashx_interp.cubin) ==")
    interp = scan("ptx_interp")

    print("\n== program-specialized PTX (driver-JITed) ==")
    ptx_text = jitgen.generate(shim.keys, shim.prog, shim.count)
    result["jit_ptx_bytes"] = len(ptx_text)
    t0 = time.perf_counter()
    rc = lib.anubis_ptx_hashx_load_ptx(ptx_text.encode())
    jit_ms = (time.perf_counter() - t0) * 1000.0
    if rc != 0:
        raise SystemExit("anubis_ptx_hashx_load_ptx failed")
    result["jit_compile_ms"] = jit_ms
    print("  driver JIT of %d bytes PTX: %.0f ms" % (len(ptx_text), jit_ms))
    print("  loader:", lib.anubis_ptx_hashx_jit_info().decode())

    failed = 0
    print("\n== correctness: difficulty 0, the digest must match the CPU ==")
    for nonce in (0, 1, 7, 123456, MAX_NONCE):
        rc, got, hexdig, ms = solve(0, nonce, nonce)
        exp = shim.hash(got).hex()
        ok = rc == 0 and got == nonce and hexdig == exp
        print("  nonce=%-10d %s" % (got, "ok" if ok else "MISMATCH"))
        result["correctness"].append({"nonce": got, "ok": ok,
                                      "digest": hexdig})
        if not ok:
            failed += 1

    print("\n== correctness: real searches ==")
    for bits in (12, 16):
        rc, got, hexdig, ms = solve(bits)
        digest = bytes.fromhex(hexdig)
        earlier = [n for n in range(got) if
                   leading_zero_bits(shim.hash(n)) >= bits]
        ok = (rc == 0 and digest == shim.hash(got) and
              leading_zero_bits(digest) >= bits and not earlier)
        print("  %2d bits: nonce=%-10d %s" % (bits, got, "ok" if ok else "FAIL"))
        result["correctness"].append({"nonce": got, "bits": bits, "ok": ok})
        if not ok:
            failed += 1

    print("\n== program-specialized PTX throughput ==")
    jit_mhps = scan("ptx_jit")

    cuda_mhps = None
    if cuda_so:
        print("\n== CUDA interpreter (cuda_hashx.cu) ==")
        cl = ctypes.CDLL(cuda_so)
        cl.anubis_cuda_hashx_info.restype = ctypes.c_char_p
        cl.anubis_cuda_hashx_solve.restype = ctypes.c_int
        cl.anubis_cuda_hashx_solve.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_uint64,
            ctypes.c_double, ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_char_p, ctypes.POINTER(ctypes.c_double)]
        print("  device:", cl.anubis_cuda_hashx_info().decode())
        try:
            reps = []
            for _ in range(3):
                nonce = ctypes.c_uint32(0)
                out = ctypes.create_string_buffer(65)
                ms = ctypes.c_double(0.0)
                t0 = time.perf_counter()
                rc = cl.anubis_cuda_hashx_solve(shim.state, shim.size, 64,
                                                total - 1, 0.0,
                                                ctypes.byref(nonce), out,
                                                ctypes.byref(ms))
                wall_ms = (time.perf_counter() - t0) * 1000.0
                if rc != 1:
                    raise RuntimeError("expected exhaustion, rc=%d" % rc)
                reps.append(ms.value if ms.value > 0 else wall_ms)
            best = min(reps)
            cuda_mhps = total / (best / 1000.0) / 1e6
            print("  %-12s %8.2f ms  %9.2f MH/s  (reps %s)" %
                  ("cuda", best, cuda_mhps,
                   ", ".join("%.2f" % x for x in reps)))
            result["bench"]["cuda_interp"] = {"scanned": total, "ms": reps,
                                              "best_ms": best, "mhps": cuda_mhps}
        except Exception as exc:  # noqa: BLE001 - keep the PTX numbers
            print("  CUDA baseline failed: %s" % exc)
            result["cuda_skip"] = str(exc)
    else:
        print("\n== CUDA interpreter skipped: %s ==" % cuda_log)
        result["cuda_skip"] = cuda_log

    cpu_mhps = cpu_rate(shim)
    result["cpu_mhps"] = cpu_mhps
    result["speedup"] = {
        "jit_vs_interp": jit_mhps / interp if interp else 0.0,
        "jit_vs_cuda": (jit_mhps / cuda_mhps) if cuda_mhps else None,
        "jit_vs_cpu": jit_mhps / cpu_mhps if cpu_mhps else 0.0,
        "interp_vs_cpu": interp / cpu_mhps if cpu_mhps else 0.0,
    }
    print("\nCPU reference (one thread): %.2f MH/s" % cpu_mhps)
    print("PTX JIT / PTX interp: %.2fx" % result["speedup"]["jit_vs_interp"])
    if cuda_mhps:
        print("PTX JIT / CUDA:       %.2fx" % result["speedup"]["jit_vs_cuda"])
    print("PTX JIT / CPU:        %.2fx" % result["speedup"]["jit_vs_cpu"])

    result["failures"] = failed
    if failed:
        print("\n%d CORRECTNESS CHECK(S) FAILED" % failed)
    else:
        print("\nALL HASHX JIT CHECKS PASSED")

    with open(os.path.join(HERE, "result.json"), "w") as f:
        json.dump(result, f, indent=1)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

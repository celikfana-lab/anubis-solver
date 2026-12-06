#!/usr/bin/env python3
"""Rough throughput of the four Vulkan kernels, for before/after comparison.

    python3 tools/spvasm/bench_kernels.py LABEL

Prints one row per kernel.  Run it once with the raw-assembly headers, then
swap in the old .spv.h files, rebuild, and run again with a different label.
"""

from __future__ import annotations

import ctypes
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_parity as T  # noqa: E402

lib = T.lib
label = sys.argv[1] if len(sys.argv) > 1 else "current"


def sha256_rate() -> float:
    lib.anubis_vulkan_bench_mode.restype = ctypes.c_int
    lib.anubis_vulkan_bench_mode.argtypes = [ctypes.c_uint64, ctypes.c_int,
                                             ctypes.c_uint32,
                                             ctypes.POINTER(ctypes.c_double)]
    n = 1 << 24
    ms = ctypes.c_double()
    rc = lib.anubis_vulkan_bench_mode(n, 0, 64, ctypes.byref(ms))
    return (n / (ms.value / 1000.0)) if rc == 0 and ms.value else 0.0


def meatrider_rate() -> float:
    lib.meatrider_ctx_init.restype = ctypes.c_int
    lib.meatrider_ctx_init.argtypes = [ctypes.POINTER(T.MRCTX),
                                       ctypes.POINTER(ctypes.c_ubyte),
                                       ctypes.c_int]
    lib.anubis_vulkan_meatrider_solve.restype = ctypes.c_int
    lib.anubis_vulkan_meatrider_solve.argtypes = [
        ctypes.POINTER(T.MRCTX), ctypes.c_uint32, ctypes.c_uint32,
        ctypes.c_double, ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_ubyte)]
    rd = (ctypes.c_ubyte * 32)(*bytes((i * 7 + 3) & 0xFF for i in range(32)))
    ctx = T.MRCTX()
    lib.meatrider_ctx_init(ctypes.byref(ctx), rd, 255)
    n = 1 << 24
    nonce = ctypes.c_uint32()
    dig = (ctypes.c_ubyte * 32)()
    t0 = time.perf_counter()
    rc = lib.anubis_vulkan_meatrider_solve(ctypes.byref(ctx), 0, n, 60000.0,
                                           ctypes.byref(nonce), dig)
    dt = time.perf_counter() - t0
    return (n / dt) if rc == 1 else 0.0


def hashx_rate() -> float:
    lib.hashx_init.restype = ctypes.c_int
    lib.hashx_init.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                               ctypes.POINTER(ctypes.c_void_p),
                               ctypes.POINTER(ctypes.c_size_t)]
    lib.anubis_vulkan_hashx_solve.restype = ctypes.c_int
    lib.anubis_vulkan_hashx_solve.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_uint64,
        ctypes.c_double, ctypes.POINTER(ctypes.c_uint32), ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_double)]
    st = ctypes.c_void_p()
    sz = ctypes.c_size_t()
    seed = b"raw-spirv-asm-bench"
    lib.hashx_init(seed, len(seed), ctypes.byref(st), ctypes.byref(sz))
    n = 1 << 24
    nonce = ctypes.c_uint32()
    hx = ctypes.create_string_buffer(65)
    t0 = time.perf_counter()
    rc = lib.anubis_vulkan_hashx_solve(st, sz, 255, n - 1, 60000.0,
                                       ctypes.byref(nonce), hx, None)
    dt = time.perf_counter() - t0
    return (n / dt) if rc == 1 else 0.0


def argon2_rate() -> float:
    lib.anubis_vulkan_argon2_solve.restype = ctypes.c_int
    lib.anubis_vulkan_argon2_solve.argtypes = [
        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int,
        ctypes.c_uint64, ctypes.c_double, ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_char_p, ctypes.POINTER(ctypes.c_double)]
    raw = bytes.fromhex("ab" * 64)
    n = 64
    nonce = ctypes.c_uint32()
    hx = ctypes.create_string_buffer(65)
    t0 = time.perf_counter()
    rc = lib.anubis_vulkan_argon2_solve(raw, len(raw), 1, 255, n - 1, 60000.0,
                                       ctypes.byref(nonce), hx, None)
    dt = time.perf_counter() - t0
    return (n / dt) if rc == 1 else 0.0


print(f"# {label}")
for name, fn in (("sha256", sha256_rate), ("meatrider", meatrider_rate),
                 ("hashx", hashx_rate), ("argon2id", argon2_rate)):
    try:
        rate = fn()
    except Exception as exc:  # noqa: BLE001
        print(f"{name}: error {exc!r}")
        continue
    print(f"{name:10s} {rate:12.0f} hash/s")

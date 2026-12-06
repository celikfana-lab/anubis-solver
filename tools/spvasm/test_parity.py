#!/usr/bin/env python3
"""Parity checks for the raw-SPIR-V Vulkan kernels against the CPU paths."""
from __future__ import annotations

import ctypes
import hashlib
import os
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
LIB = str(ROOT / "libanubis_solver.so")
lib = ctypes.CDLL(LIB)

c_u32 = ctypes.c_uint32
c_u64 = ctypes.c_uint64
u32p = ctypes.POINTER(c_u32)


def hex64(bs: bytes) -> str:
    return bs.hex()


# ---------------------------------------------------------------- sha256 ----
K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]
IV256 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
         0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]


def _r(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def sha256_compress(h, block):
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = _r(w[i - 15], 7) ^ _r(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _r(w[i - 2], 17) ^ _r(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)
    a, b, c, d, e, f, g, hh = h
    for i in range(64):
        s1 = _r(e, 6) ^ _r(e, 11) ^ _r(e, 25)
        ch = (e & f) ^ ((~e) & g)
        t1 = (hh + s1 + ch + K256[i] + w[i]) & 0xFFFFFFFF
        s0 = _r(a, 2) ^ _r(a, 13) ^ _r(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (s0 + maj) & 0xFFFFFFFF
        hh, g, f, e, d, c, b, a = g, f, e, (d + t1) & 0xFFFFFFFF, c, b, a, (t1 + t2) & 0xFFFFFFFF
    return [(x + y) & 0xFFFFFFFF for x, y in zip(h, [a, b, c, d, e, f, g, hh])]


def midstate(prefix: bytes):
    h = list(IV256)
    for off in range(0, len(prefix), 64):
        h = sha256_compress(h, prefix[off:off + 64])
    return h


def test_sha256() -> bool:
    lib.anubis_vulkan_available.restype = ctypes.c_int
    if not lib.anubis_vulkan_available():
        print("sha256: vulkan unavailable")
        return False
    lib.anubis_vulkan_solve.restype = ctypes.c_int
    lib.anubis_vulkan_solve.argtypes = [
        u32p, c_u32, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        c_u64, ctypes.c_double, u32p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_double)]

    ok = True
    prefix = bytes(range(64))
    mid = (c_u32 * 8)(*midstate(prefix))
    for mode, use_le, diff, check_bits, cap in (
            (0, 0, 2, 0, 5000), (1, 0, 10, 1, 200000), (1, 1, 10, 1, 200000)):
        nonce = c_u32(0)
        hx = ctypes.create_string_buffer(65)
        ms = ctypes.c_double(0.0)
        rc = lib.anubis_vulkan_solve(mid, 64, mode, use_le, diff, check_bits,
                                     cap, 30000.0, ctypes.byref(nonce), hx,
                                     ctypes.byref(ms))
        if rc != 0:
            print(f"sha256 mode{mode} le{use_le}: rc={rc}")
            ok = False
            continue
        n = nonce.value
        tail = (str(n).encode() if mode == 0 else
                n.to_bytes(4, "little" if use_le else "big"))
        want = hashlib.sha256(prefix + tail).digest()
        got = bytes.fromhex(hx.value.decode())
        bits = diff * 4 if check_bits == 0 else diff
        lead = int.from_bytes(want, "big") >> (256 - bits) if bits else 0
        good = got == want and lead == 0
        print(f"sha256 mode{mode} le{use_le} d{diff}: nonce={n} "
              f"{'ok' if good else 'MISMATCH'}")
        ok &= good
    return ok


# -------------------------------------------------------------- meatrider ----
class MRCTX(ctypes.Structure):
    _fields_ = [
        ("first", ctypes.c_ubyte * 64),
        ("mid", c_u32 * 8),
        ("bits", c_u32),
        ("difficulty", ctypes.c_int),
        ("tail", ctypes.c_ubyte * 12),
        ("tail_block", ctypes.c_ubyte * 64),
    ]


def test_meatrider() -> bool:
    lib.anubis_vulkan_meatrider_available.restype = ctypes.c_int
    if not lib.anubis_vulkan_meatrider_available():
        print("meatrider: vulkan unavailable")
        return False
    lib.meatrider_ctx_init.restype = ctypes.c_int
    lib.meatrider_ctx_init.argtypes = [ctypes.POINTER(MRCTX),
                                       ctypes.POINTER(ctypes.c_ubyte),
                                       ctypes.c_int]
    lib.meatrider_hash.restype = None
    lib.meatrider_hash.argtypes = [ctypes.POINTER(MRCTX), c_u32,
                                   ctypes.POINTER(ctypes.c_ubyte)]
    lib.anubis_vulkan_meatrider_solve.restype = ctypes.c_int
    lib.anubis_vulkan_meatrider_solve.argtypes = [
        ctypes.POINTER(MRCTX), c_u32, c_u32, ctypes.c_double, u32p,
        ctypes.POINTER(ctypes.c_ubyte)]

    ok = True
    for diff in (8, 14):
        rd = (ctypes.c_ubyte * 32)(*bytes((i * 7 + 3) & 0xFF for i in range(32)))
        ctx = MRCTX()
        if lib.meatrider_ctx_init(ctypes.byref(ctx), rd, diff) != 0:
            print("meatrider: ctx_init failed")
            return False
        nonce = c_u32(0)
        dig = (ctypes.c_ubyte * 32)()
        rc = lib.anubis_vulkan_meatrider_solve(ctypes.byref(ctx), 0, 500000,
                                               60000.0, ctypes.byref(nonce), dig)
        if rc != 0:
            print(f"meatrider d{diff}: rc={rc}")
            ok = False
            continue
        want = (ctypes.c_ubyte * 32)()
        lib.meatrider_hash(ctypes.byref(ctx), nonce.value, want)
        good = bytes(dig) == bytes(want) and ctx.bits % 1 == 0
        print(f"meatrider d{diff}: nonce={nonce.value} "
              f"{'ok' if good else 'MISMATCH'}")
        ok &= good
    return ok


# ------------------------------------------------------------------ hashx ----
def test_hashx() -> bool:
    lib.anubis_vulkan_hashx_available.restype = ctypes.c_int
    if not lib.anubis_vulkan_hashx_available():
        print("hashx: vulkan unavailable")
        return False
    lib.hashx_init.restype = ctypes.c_int
    lib.hashx_init.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                               ctypes.POINTER(ctypes.c_void_p),
                               ctypes.POINTER(ctypes.c_size_t)]
    lib.hashx_hash.restype = None
    lib.hashx_hash.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulonglong,
                               ctypes.POINTER(ctypes.c_ubyte)]
    lib.hashx_free.restype = None
    lib.hashx_free.argtypes = [ctypes.c_void_p]
    lib.anubis_vulkan_hashx_digest.restype = ctypes.c_int
    lib.anubis_vulkan_hashx_digest.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, c_u32,
        ctypes.POINTER(ctypes.c_ubyte)]

    ok = True
    for seed in (b"raw-spirv-asm-test-0", bytes(range(32))):
        state = ctypes.c_void_p()
        size = ctypes.c_size_t()
        if lib.hashx_init(seed, len(seed), ctypes.byref(state),
                          ctypes.byref(size)) != 0:
            print("hashx: init failed")
            return False
        for nonce in (0, 1, 12345, 0xFFFFFFF0):
            want = (ctypes.c_ubyte * 32)()
            got = (ctypes.c_ubyte * 32)()
            lib.hashx_hash(state, size, nonce, want)
            rc = lib.anubis_vulkan_hashx_digest(state, size, nonce, got)
            good = rc == 0 and bytes(got) == bytes(want)
            print(f"hashx seed={seed[:8]!r} nonce={nonce}: "
                  f"{'ok' if good else 'MISMATCH'}")
            ok &= good
        lib.hashx_free(state)
    return ok


# ---------------------------------------------------------------- argon2 ----
def test_argon2() -> bool:
    lib.anubis_vulkan_argon2_available.restype = ctypes.c_int
    if not lib.anubis_vulkan_argon2_available():
        print("argon2: vulkan unavailable")
        return False
    lib.anubis_vulkan_argon2_digest.restype = ctypes.c_int
    lib.anubis_vulkan_argon2_digest.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                                                ctypes.c_int, c_u32,
                                                ctypes.POINTER(ctypes.c_ubyte)]
    lib.anubis_verify_argon2id.restype = ctypes.c_int
    lib.anubis_verify_argon2id.argtypes = [ctypes.c_char_p, c_u32, ctypes.c_int,
                                           ctypes.c_char_p]

    ok = True
    for ch_hex, use_le in (("ab" * 64, 1), ("0123" * 32, 0)):
        raw = bytes.fromhex(ch_hex)
        for nonce in (0, 1, 777):
            out = (ctypes.c_ubyte * 32)()
            rc = lib.anubis_vulkan_argon2_digest(raw, len(raw), use_le, nonce, out)
            ref = ctypes.create_string_buffer(65)
            vrc = lib.anubis_verify_argon2id(ch_hex.encode(), nonce, 0, ref)
            good = rc == 0 and vrc == 0 and bytes(out).hex() == ref.value.decode()
            print(f"argon2 ch={ch_hex[:6]} le={use_le} nonce={nonce}: "
                  f"{'ok' if good else 'MISMATCH'}"
                  + ("" if good else f" vk={bytes(out).hex()} cpu={ref.value.decode()}"))
            ok &= good
    return ok


def main() -> int:
    print("devices:", end=" ")
    os.environ.setdefault("ANUBIS_VULKAN_ALLOW_CPU", "1")
    tests = [("sha256", test_sha256), ("meatrider", test_meatrider),
             ("hashx", test_hashx), ("argon2", test_argon2)]
    result = {}
    for name, fn in tests:
        print(f"\n--- {name} ---")
        try:
            result[name] = fn()
        except Exception as exc:  # noqa: BLE001
            print(f"{name}: EXCEPTION {exc!r}")
            result[name] = False
    print("\nresults:", result)
    return 0 if all(result.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())

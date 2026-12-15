#!/usr/bin/env python3
"""Rough hash-rate check for the raw CPython 3.15 bytecode tier."""
from __future__ import annotations

import pathlib
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import anubis315 as a  # noqa: E402


def rate(label, fn, n, per_call=1):
    t0 = time.perf_counter()
    for i in range(n):
        fn(i)
    dt = time.perf_counter() - t0
    total = n * per_call
    print(f"{label:<12} {total / dt:12.1f} hashes/s  ({dt / total * 1e3:8.3f} ms/hash)")


def main() -> int:
    data = bytes(64)
    chal = b"0123456789abcdef0123456789abcdef"
    rd = bytes(range(32))
    hx = bytes.fromhex(
        "6a1f8c2e4d0b9a7f3c5e2d1b0a9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d")
    st = a._hashx_init(hx)
    rate("sha256", lambda i: a.sha256_hash(data, i), 200)
    rate("sha256-64x", lambda i: a.sha256_solve(data, 32, i * 64, 64), 200, 64)
    rate("fast", lambda i: a.fast_hash(chal, i), 200)
    rate("meatrider", lambda i: a.meatrider_hash(rd, 8, i), 200)
    rate("hashx", lambda i: a._hashx_hash_state(st, i), 500)
    print("argon2id    one hash takes ~20 s in pure bytecode; see check.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

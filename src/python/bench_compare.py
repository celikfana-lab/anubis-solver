#!/usr/bin/env python3
"""Compare the raw-3.15-bytecode tier with normal Python source versions.

  pysrc/anubis_pure.py  readable loop-based Python (scalar words)
  pysrc/anubis_text.py  the same optimized source the bytecode was assembled from,
                        compiled by CPython's own compiler

Rates are hashes/s; bc/pure and bc/text are how many times faster the raw
bytecode is than that Python version (>1 means bytecode faster).
"""
from __future__ import annotations

import pathlib
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "pysrc"))

import anubis315 as bc       # noqa: E402
import anubis_pure as pure   # noqa: E402
import anubis_text as text   # noqa: E402

DATA = bytes(64)
CHAL = b"0123456789abcdef0123456789abcdef"
RD = bytes(range(32))
HX = bytes.fromhex(
    "6a1f8c2e4d0b9a7f3c5e2d1b0a9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d")
ARS = bytes(range(32))


def timed(fn, n):
    t0 = time.perf_counter()
    for i in range(n):
        fn(i)
    return time.perf_counter() - t0


def timed_best(fn, n, reps=3):
    best = None
    for _ in range(reps):
        dt = timed(fn, n)
        if best is None or dt < best:
            best = dt
    return best


def row(label, bc_fn, tx_fn, pure_fn, calls, per_call):
    # interleave repetitions so CPU frequency drift hits all three alike
    tb = tt = tp = None
    for _ in range(3):
        db = timed(bc_fn, calls)
        dt = timed(tx_fn, calls)
        dp = timed(pure_fn, calls)
        tb = db if tb is None else min(tb, db)
        tt = dt if tt is None else min(tt, dt)
        tp = dp if tp is None else min(tp, dp)
    total = calls * per_call
    rb, rt, rp = total / tb, total / tt, total / tp
    print(f"{label:<20} {rb:11.1f} {rt:11.1f} {rp:11.1f} "
          f"{rb / rp:7.2f}x {rb / rt:7.2f}x")


def main() -> int:
    print(f"{'workload':<20} {'bytecode':>11} {'text-py':>11} {'pure-py':>11} "
          f"{'bc/pure':>8} {'bc/text':>8}")
    print("-" * 82)
    row("sha256_hash", lambda i: bc.sha256_hash(DATA, i),
        lambda i: text.sha256_hash(DATA, i),
        lambda i: pure.sha256_hash(DATA, i), 500, 1)
    row("sha256_solve (64-lane)", lambda i: bc.sha256_solve(DATA, 32, 0, 4096),
        lambda i: text.sha256_solve(DATA, 32, 0, 4096),
        lambda i: pure.sha256_solve(DATA, 32, 0, 4096), 1, 4096)
    row("fast_hash", lambda i: bc.fast_hash(CHAL, i),
        lambda i: text.fast_hash(CHAL, i),
        lambda i: pure.fast_hash(CHAL, i), 500, 1)
    row("meatrider_hash", lambda i: bc.meatrider_hash(RD, 8, i),
        lambda i: text.meatrider_hash(RD, 8, i),
        lambda i: pure.meatrider_hash(RD, 8, i), 300, 1)
    st_b = bc._hashx_init(HX)
    st_t = text._hashx_init(HX)
    st_p = pure._hashx_init(HX)
    row("hashx_hash", lambda i: bc._hashx_hash_state(st_b, i),
        lambda i: text._hashx_hash_state(st_t, i),
        lambda i: pure._hashx_hash_state(st_p, i), 500, 1)
    # Argon2id: one hash each (about 20 s per Python/bytecode hash)
    tb = timed(lambda i: bc.argon2id_hash(ARS, 12345), 1)
    tt = timed(lambda i: text.argon2id_hash(ARS, 12345), 1)
    tp = timed(lambda i: pure.argon2id_hash(ARS, 12345), 1)
    print("-" * 82)
    print(f"{'argon2id one hash':<20} {1/tb:11.4f} {1/tt:11.4f} {1/tp:11.4f} "
          f"{tp / tb:7.2f}x {tt / tb:7.2f}x   (H/s; {tb:.1f}s / {tt:.1f}s / {tp:.1f}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

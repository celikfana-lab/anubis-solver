#!/usr/bin/env python3
"""Benchmark anubis_crowdsec_pow() on the host (CPU/GPU fallback path).

    tools/bench_cpu.py
    tools/bench_cpu.py --salt deadbeef... --diff 20 --threads 16 --repeat 7

The card path is skipped automatically when /dev/anubis_pci is absent.  The
nonce is base36; its integer value is the number of candidates the sequential
search walked, which is what the Mcand/s column divides by.
"""
import argparse
import ctypes
import statistics
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
LIB = ROOT / "libanubis_solver.so"


def b36_to_int(s: str) -> int:
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    n = 0
    for c in s:
        n = n * 36 + digits.index(c)
    return n


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--salt", default="deadbeefcafebabe0011223344556677")
    ap.add_argument("--diff", type=int, default=12)
    ap.add_argument("--threads", type=int, default=1)
    ap.add_argument("--repeat", type=int, default=7)
    args = ap.parse_args()

    lib = ctypes.CDLL(str(LIB))
    lib.anubis_crowdsec_pow.argtypes = [
        ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_double,
        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_double),
    ]
    lib.anubis_crowdsec_pow.restype = ctypes.c_int

    times, nonce, rc = [], "", 0
    for _ in range(args.repeat):
        out = ctypes.create_string_buffer(64)
        hexb = ctypes.create_string_buffer(65)
        ms = ctypes.c_double(0)
        t0 = time.perf_counter()
        rc = lib.anubis_crowdsec_pow(args.salt.encode(), args.diff,
                                     args.threads, 0, out, 64, hexb,
                                     ctypes.byref(ms))
        times.append((time.perf_counter() - t0) * 1000.0)
        nonce = out.value.decode()

    cand = b36_to_int(nonce)
    med = statistics.median(times)
    print(f"salt={args.salt} diff={args.diff} threads={args.threads} "
          f"nonce={nonce} candidates={cand} rc={rc}")
    print(f"wall median={med:.3f} ms  {cand / (med / 1000.0) / 1e6:.2f} Mcand/s")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Build an hwfarm job descriptor from an Anubis challenge.

The hardware hashes `bytes(challenge) || bytes(zero-padded decimal nonce)`, so
the host splits that message into (midstate, tail block) and hands over the tail
with the nonce bytes zeroed.

Examples:
    python3 tools/mkjob.py --challenge deadbeefcafe --digits 8 --difficulty 4
    python3 tools/mkjob.py --challenge deadbeefcafe --digits 8 --difficulty 4 \
        --verify 00000042
"""
import argparse
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_vectors import IV, compress  # noqa: E402

JOBW = 896


def descriptor(challenge: str, digits: int):
    """Return (midstate, tail_template, offset, digits)."""
    ch = challenge.encode()
    total = len(ch) + digits
    if total % 64 > 55:
        raise SystemExit(
            f"tail would need {total % 64} data bytes in its last block; the "
            f"padding needs <= 55. Change --digits or pass a challenge whose "
            f"length shifts the remainder."
        )
    pad = b"\x80" + b"\x00" * ((55 - total) % 64) + (total * 8).to_bytes(8, "big")
    full = ch + b"0" * digits + pad
    nblocks = len(full) // 64

    h = IV
    for i in range(nblocks - 1):
        h = compress(h, full[64 * i:64 * i + 64])
    tail = full[64 * (nblocks - 1):]

    mid = int.from_bytes(b"".join(int(x).to_bytes(4, "big") for x in h), "big")
    off = len(ch) - 64 * (nblocks - 1)
    if off + digits > 64:
        raise SystemExit("nonce field crosses the block boundary")

    # zero the nonce field: hardware ORs the ASCII digits in
    t = int.from_bytes(tail, "big")
    mask = 0
    for i in range(digits):
        mask |= 0xFF << (8 * (63 - (off + i)))
    t &= ~mask & ((1 << 512) - 1)
    return mid, t, off, digits


def pack(job_id, mid, tail, diff, off, digits, bcd_base, max_iters):
    v = 0
    v |= job_id
    v |= mid << 32
    v |= tail << 288
    v |= diff << 800
    v |= off << 807
    v |= digits << 813
    v |= bcd_base << 817
    v |= max_iters << 849
    assert v < (1 << JOBW)
    return v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--challenge", required=True, help="randomData string (usually hex)")
    ap.add_argument("--digits", type=int, default=8, choices=range(1, 9))
    ap.add_argument("--difficulty", type=int, default=4, help="leading zero nibbles")
    ap.add_argument("--job-id", type=int, default=0)
    ap.add_argument("--nonce-start", default="0", help="decimal nonce base")
    ap.add_argument("--max-iters", type=lambda s: int(s, 0), default=1 << 26)
    ap.add_argument("--lanes", type=int, default=4, help="lanes per core")
    ap.add_argument("--verify", metavar="NONCE", help="check a decimal nonce against the rule")
    a = ap.parse_args()

    if a.difficulty > 64:
        raise SystemExit("difficulty must be <= 64 nibbles")

    mid, tail, off, digits = descriptor(a.challenge, a.digits)

    if a.verify is not None:
        s = a.verify
        if not s.isdigit() or len(s) != digits:
            raise SystemExit(f"--verify needs exactly {digits} decimal digits")
        d = hashlib.sha256(a.challenge.encode() + s.encode()).hexdigest()
        z = len(d) - len(d.lstrip("0"))
        ok = z >= a.difficulty
        print(f"nonce   {s}")
        print(f"digest  {d}")
        print(f"leading {z} zero nibbles, need {a.difficulty}: {'ACCEPT' if ok else 'REJECT'}")
        return 0 if ok else 1

    try:
        base = int(f"{int(a.nonce_start):08d}", 16)  # packed BCD
    except ValueError:
        raise SystemExit("--nonce-start must be a decimal integer")

    desc = pack(a.job_id, mid, tail, a.difficulty, off, digits, base, a.max_iters)

    print(f"# challenge      {a.challenge}")
    print(f"# length         {len(a.challenge)} bytes, nonce {digits} digits")
    print(f"# nonce offset   {off}  (tail block)")
    print(f"# difficulty     {a.difficulty} nibbles")
    print(f"# per-core rate  {a.lanes} hashes/clock")
    print()
    print(f"localparam [255:0] MID  = 256'h{mid:064x};")
    print(f"localparam [511:0] TAIL = 512'h{tail:0128x};")
    print(f"localparam integer OFF  = {off};")
    print(f"localparam integer DIG  = {digits};")
    print(f"localparam integer DIFF = {a.difficulty};")
    print()
    print(f"// flat job descriptor, {JOBW} bits")
    print(f"job = {JOBW}'h{desc:0{JOBW // 4}x};")
    print()
    print("// lanes cover base+k, base+k+LANES, ...; a core reports the first hit")
    print(f"// or exhaustion after max_iters={a.max_iters} attempts per lane")
    return 0


if __name__ == "__main__":
    sys.exit(main())

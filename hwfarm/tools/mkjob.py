#!/usr/bin/env python3
"""Build an hwfarm job descriptor for one of the four supported protocols.

The hardware hashes one 64-byte block and only the nonce field varies, so the
host splits the message into (midstate, tail) and hands over the tail with the
nonce bytes zeroed.

Examples:
    # Anubis: ASCII challenge, zero-padded decimal, nibble rule
    python3 tools/mkjob.py --mode anubis --challenge deadbeefcafe \
        --digits 8 --difficulty 4

    # CrowdSec: ASCII salt, zero-padded base36, bit rule
    python3 tools/mkjob.py --mode crowdsec --salt 0123456789abcdef0123456789abcdef \
        --digits 5 --difficulty 12

    # go-away: raw 32-byte challenge, little-endian 64-bit nonce, bit rule
    python3 tools/mkjob.py --mode goaway --challenge-hex 9f2c...8192 --difficulty 12

    # mCaptcha: salt + u64_le(len) + string, canonical decimal band, u128 target
    python3 tools/mkjob.py --mode mcaptcha --salt hwfarm-salt \
        --string challenge --factor 200 --digits 4
"""
import argparse
import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_vectors import (  # noqa: E402
    IV, compress, descriptor, render, packed_digits, mcaptcha_target,
    leading_zero_nibbles, leading_zero_bits, MODE_ANUBIS, MODE_CROWDSEC,
    MODE_GOAWAY, MODE_MCAPTCHA,
)

JOBW = 1024
MODES = {
    "anubis": MODE_ANUBIS,
    "crowdsec": MODE_CROWDSEC,
    "goaway": MODE_GOAWAY,
    "mcaptcha": MODE_MCAPTCHA,
}


def pack(job_id, mid, tail, diff, off, dig, base, iters, mode, target):
    v = 0
    v |= job_id
    v |= mid << 32
    v |= tail << 288
    v |= diff << 800
    v |= off << 807
    v |= dig << 813
    v |= base << 817
    v |= iters << 849
    v |= mode << 881
    v |= target << 883
    assert v < (1 << JOBW)
    return v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=sorted(MODES), default="anubis")
    ap.add_argument("--challenge", help="Anubis challenge text")
    ap.add_argument("--challenge-hex", help="go-away 32-byte challenge, hex")
    ap.add_argument("--salt", help="CrowdSec hex salt / mCaptcha salt")
    ap.add_argument("--string", help="mCaptcha config string")
    ap.add_argument("--factor", type=int, default=200, help="mCaptcha difficulty factor")
    ap.add_argument("--digits", type=int, default=None, help="nonce field width")
    ap.add_argument("--difficulty", type=int, default=None,
                    help="Anubis nibbles, or CrowdSec/go-away bits")
    ap.add_argument("--job-id", type=int, default=0)
    ap.add_argument("--nonce-start", default=None,
                    help="decimal start (default: 0, or 10^(digits-1) for mCaptcha)")
    ap.add_argument("--max-iters", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--lanes", type=int, default=4, help="lanes per core")
    ap.add_argument("--verify", metavar="NONCE", help="check a nonce against the rule")
    a = ap.parse_args()

    mode = MODES[a.mode]
    target = 0

    if mode == MODE_ANUBIS:
        if not a.challenge:
            ap.error("--challenge is required for anubis")
        prefix = a.challenge.encode()
        digits = a.digits or 8
        difficulty = 4 if a.difficulty is None else a.difficulty
        render_nonce = lambda n: render(n, digits, 10).encode()  # noqa: E731
        base = 0
    elif mode == MODE_CROWDSEC:
        if not a.salt:
            ap.error("--salt is required for crowdsec")
        prefix = a.salt.encode()
        digits = a.digits or 5
        if digits > 5:
            ap.error("base36 digits are packed 6 bits each; at most 5 fit")
        difficulty = 12 if a.difficulty is None else a.difficulty
        render_nonce = lambda n: render(n, digits, 36).encode()  # noqa: E731
        base = 0
    elif mode == MODE_GOAWAY:
        if not a.challenge_hex:
            ap.error("--challenge-hex is required for goaway")
        prefix = bytes.fromhex(a.challenge_hex)
        digits = 8
        difficulty = 12 if a.difficulty is None else a.difficulty
        render_nonce = lambda n: n.to_bytes(8, "little")  # noqa: E731
        base = 0
    else:
        if not a.salt or not a.string:
            ap.error("--salt and --string are required for mcaptcha")
        prefix = (a.salt.encode() + struct.pack("<Q", len(a.string))
                  + a.string.encode())
        digits = a.digits or 4
        difficulty = 0
        if a.factor < 2:
            ap.error("--factor must be at least 2")
        target = mcaptcha_target(a.factor)
        render_nonce = lambda n: render(n, digits, 10).encode()  # noqa: E731
        base = 10 ** (digits - 1)

    if difficulty is not None and mode == MODE_ANUBIS and difficulty > 64:
        ap.error("difficulty must be <= 64 nibbles")
    if difficulty is not None and mode != MODE_ANUBIS and difficulty > 64:
        ap.error("difficulty must be <= 64 bits")
    if digits > 8:
        ap.error("digits must be <= 8")

    mid, tail, off = descriptor(prefix, digits)

    # The counter must not wrap within the requested range: the highest
    # candidate is base + max_iters*lanes - 1.
    if mode == MODE_GOAWAY:
        max_iters = a.max_iters if a.max_iters is not None else 1 << 26
    else:
        radix = 36 if mode == MODE_CROWDSEC else 10
        limit = radix ** digits
        max_iters = a.max_iters if a.max_iters is not None else \
            max(1, (limit - base) // a.lanes)
        last = base + max_iters * a.lanes
        if last > limit:
            ap.error(f"range reaches {last}, past {radix}^{digits} = {limit}")

    if mode == MODE_GOAWAY:
        base_packed = 0
    else:
        radix = 36 if mode == MODE_CROWDSEC else 10
        bits = 6 if mode == MODE_CROWDSEC else 4
        base_packed = packed_digits(base, digits, radix, bits)

    start = int(a.nonce_start) if a.nonce_start is not None else base

    if a.verify is not None:
        s = a.verify
        n = int(s, 36) if mode == MODE_CROWDSEC else int(s)
        payload = render_nonce(n)
        d = hashlib.sha256(prefix + payload).digest()
        if mode == MODE_ANUBIS:
            ok = leading_zero_nibbles(d) >= difficulty
            detail = f"{leading_zero_nibbles(d)} zero nibbles, need {difficulty}"
        elif mode == MODE_MCAPTCHA:
            score = int.from_bytes(d[:16], "big")
            ok = score >= target
            detail = f"score {score} vs target {target}"
        else:
            ok = leading_zero_bits(d) >= difficulty
            detail = f"{leading_zero_bits(d)} zero bits, need {difficulty}"
        print(f"nonce   {s}")
        print(f"digest  {d.hex()}")
        print(f"{detail}: {'ACCEPT' if ok else 'REJECT'}")
        return 0 if ok else 1

    desc = pack(a.job_id, mid, tail, difficulty, off, digits, base_packed,
                max_iters, mode, target)

    print(f"# mode           {a.mode} ({mode})")
    print(f"# length         {len(prefix)} prefix bytes, nonce {digits} digits")
    print(f"# nonce offset   {off}  (tail block)")
    print(f"# difficulty     {difficulty}")
    print(f"# nonce start    {start} (packed 0x{base_packed:08x})")
    if target:
        print(f"# target         {target:#034x}")
    print(f"# max iterations {max_iters} per lane")
    print(f"# per-core rate  {a.lanes} hashes/clock")
    print()
    print(f"localparam [255:0] MID  = 256'h{mid:064x};")
    print(f"localparam [511:0] TAIL = 512'h{tail:0128x};")
    print(f"localparam integer OFF  = {off};")
    print(f"localparam integer DIG  = {digits};")
    print(f"localparam integer DIFF = {difficulty};")
    print(f"localparam integer MODE = {mode};")
    print(f"localparam [127:0] TARGET = 128'h{target:032x};")
    print(f"localparam [31:0]  BASE = 32'h{base_packed:08x};")
    print()
    print(f"// flat job descriptor, {JOBW} bits")
    print(f"job = {JOBW}'h{desc:0{JOBW // 4}x};")
    print()
    print("// lanes cover base+k, base+k+LANES, ...; a core reports the first hit")
    print(f"// or exhaustion after max_iters={max_iters} attempts per lane")
    return 0


if __name__ == "__main__":
    sys.exit(main())

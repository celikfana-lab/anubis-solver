#!/usr/bin/env python3
"""Generate deterministic PoW vectors for the hwfarm testbenches.

Four modes, all one SHA-256 block on the hardware:

  anubis     sha256(challenge_ascii || zero-padded decimal nonce)
             hit: `difficulty` leading zero hex nibbles
  crowdsec   sha256(salt_ascii || zero-padded base36 nonce)
             hit: `difficulty` leading zero bits
  goaway     sha256(challenge_bytes || nonce_le64)
             hit: `difficulty` leading zero bits
  mcaptcha   sha256(salt || u64_le(len) || string || decimal nonce)
             hit: digest[0:16] as big-endian u128 >= target

The Anubis and CrowdSec servers hash the raw nonce string, so zero padding is
legal. mCaptcha hashes the canonical decimal text, so its job uses a band that
starts at 10^(width-1): every value in the band has exactly `width` digits.

Emits:
    tb/vec_jobs.vh    Verilog localparams (Icarus benches)
    tb/vec_jobs.txt   one line per job (Verilator harness)
"""
import hashlib
import os
import struct

K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
     0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
     0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
     0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
     0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
     0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
     0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
     0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]
IV = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]
M = 0xffffffff

MODE_ANUBIS = 0
MODE_CROWDSEC = 1
MODE_GOAWAY = 2
MODE_MCAPTCHA = 3

DIGITS = "0123456789abcdefghijklmnopqrstuvwxyz"


def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M


def compress(h, blk):
    w = [int.from_bytes(blk[4*i:4*i+4], 'big') for i in range(16)]
    for i in range(16, 64):
        s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3)
        s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10)
        w.append((w[i-16] + s0 + w[i-7] + s1) & M)
    a, b, c, d, e, f, g, hh = h
    for i in range(64):
        S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
        ch = (e & f) ^ ((~e & M) & g)
        t1 = (hh + S1 + ch + K[i] + w[i]) & M
        S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & M
        hh, g, f, e, d, c, b, a = g, f, e, (d + t1) & M, c, b, a, (t1 + t2) & M
    return [(x + y) & M for x, y in zip(h, (a, b, c, d, e, f, g, hh))]


def hx(v, bits):
    return format(v, '0%dX' % (bits // 4))


def leading_zero_nibbles(digest: bytes) -> int:
    n = 0
    for byte in digest:
        if byte == 0:
            n += 2
            continue
        if byte >> 4 == 0:
            n += 1
        break
    return n


def leading_zero_bits(digest: bytes) -> int:
    n = 0
    for byte in digest:
        if byte == 0:
            n += 8
            continue
        n += 8 - byte.bit_length()
        break
    return n


def render(value: int, width: int, radix: int) -> str:
    """Zero-padded digits, most significant first."""
    digits = []
    for _ in range(width):
        digits.append(value % radix)
        value //= radix
    return ''.join(DIGITS[d] for d in reversed(digits))


def packed_digits(value: int, width: int, radix: int,
                  digit_bits: int = 4) -> int:
    """The hardware counter image, LSB digit first.

    Decimal digits are 4 bits; base36 digits need 6 bits (0..35).
    """
    out = 0
    for i in range(width):
        out |= (value % radix) << (digit_bits * i)
        value //= radix
    return out


def mcaptcha_target(factor: int) -> int:
    top = (1 << 128) - 1
    return top - top // factor


def descriptor(prefix: bytes, nonce_len: int):
    """Return (midstate, zeroed tail block, nonce byte offset).

    The nonce field is zeroed; the lane ORs the rendered text or LE bytes in.
    """
    total = len(prefix) + nonce_len
    assert total % 64 <= 55, f"message {total} bytes does not fit one block"
    pad = b'\x80' + b'\x00' * ((55 - total) % 64) + (total * 8).to_bytes(8, 'big')
    full = prefix + b'\x00' * nonce_len + pad
    nblocks = len(full) // 64
    h = IV
    for i in range(nblocks - 1):
        h = compress(h, full[64*i:64*i+64])
    tail = full[64*(nblocks-1):]
    mid = int.from_bytes(b''.join(int(x).to_bytes(4, 'big') for x in h), 'big')
    off = len(prefix) - 64 * (nblocks - 1)
    assert 0 <= off and off + nonce_len <= 64, "nonce crosses the block boundary"
    return mid, int.from_bytes(tail, 'big'), off


def first_hit(prefix: bytes, nonce_len: int, render_nonce, hit,
              start: int, lanes: int, max_iters: int):
    """Hardware order: iteration it, lane k -> nonce start + it*lanes + k."""
    for it in range(max_iters):
        for k in range(lanes):
            n = start + it * lanes + k
            payload = render_nonce(n)
            digest = hashlib.sha256(prefix + payload).digest()
            if hit(digest):
                return n, digest, it, k
    return None


def emit(out, jobs, name, prefix, nonce_len, render_nonce, hit, mode,
         difficulty, start, lanes, max_iters, target=0):
    mid, tail, off = descriptor(prefix, nonce_len)
    found = first_hit(prefix, nonce_len, render_nonce, hit, start,
                      lanes, max_iters)
    assert found, f"{name}: no solution inside {max_iters} iterations"
    nonce, digest, it, k = found
    if mode == MODE_GOAWAY:
        packed = nonce
        base = start
    else:
        bits = 6 if mode == MODE_CROWDSEC else 4
        packed = packed_digits(nonce, nonce_len, 36 if bits == 6 else 10, bits)
        base = packed_digits(start, nonce_len, 36 if bits == 6 else 10, bits)

    out.write(f"// {name}: mode={mode} width={nonce_len} diff={difficulty} "
              f"start={start} lanes={lanes}\n")
    out.write(f"localparam [255:0] {name}_MID    = 256'h{hx(mid,256)};\n")
    out.write(f"localparam [511:0] {name}_TAIL   = 512'h{hx(tail,512)};\n")
    out.write(f"localparam integer {name}_OFF    = {off};\n")
    out.write(f"localparam integer {name}_DIG    = {nonce_len};\n")
    out.write(f"localparam integer {name}_DIFF   = {difficulty};\n")
    out.write(f"localparam integer {name}_MODE   = {mode};\n")
    out.write(f"localparam [127:0] {name}_TARGET = 128'h{hx(target,128)};\n")
    out.write(f"localparam [31:0]  {name}_BASE   = 32'h{base:08x};\n")
    out.write(f"localparam [31:0]  {name}_ITERS  = 32'd{max_iters};\n")
    out.write(f"localparam [31:0]  {name}_NONCE  = 32'h{packed:08x};\n")
    out.write(f"localparam [255:0] {name}_DIGEST = 256'h{digest.hex()};\n")
    out.write(f"// found at iteration {it}, lane {k}\n\n")

    jobs.append(dict(id=len(jobs), mid=mid, tail=tail, diff=difficulty,
                     off=off, dig=nonce_len, base=base, iters=max_iters,
                     mode=mode, target=target, nonce=packed,
                     digest=digest.hex(), status=1))
    return nonce, digest.hex(), it, k


def anubis(challenge: str, digits: int, difficulty: int, lanes: int,
           max_iters: int):
    prefix = challenge.encode()
    return (prefix, digits, lambda n: render(n, digits, 10).encode(),
            lambda d: leading_zero_nibbles(d) >= difficulty, difficulty)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    vh = os.path.join(here, "..", "tb", "vec_jobs.vh")
    txt = os.path.join(here, "..", "tb", "vec_jobs.txt")
    jobs = []
    reports = []

    with open(vh, "w") as f:
        f.write("// AUTO-GENERATED by tools/gen_vectors.py -- do not edit\n\n")
        for name, ch, digits, diff, iters in (
            ("JOB0", "9f2c1e7ab34d5068c1d2e3f405162738495a6b7c8d9e0f1a2b3c4d5e6f708192", 8, 3, 6000),
            ("JOB1", "0123456789abcdef0123456789abcdef", 8, 2, 4000),
            # 6111 needs more than 6000 one-lane iterations; the two-lane hit
            # arrives at 3055, so keep the budget large enough for one lane.
            ("JOB2", "deadbeefcafebabe0011223344556677", 6, 3, 8000),
        ):
            p, w, r, h, d = anubis(ch, digits, diff, 2, iters)
            reports.append(emit(f, jobs, name, p, w, r, h, MODE_ANUBIS, d,
                                0, 2, iters))

        # exhaustion: difficulty 8 nibbles in 32 attempts
        base = jobs[0]
        jobs.append(dict(id=3, mid=base['mid'], tail=base['tail'], diff=8,
                         off=base['off'], dig=base['dig'], base=0,
                         iters=32, mode=MODE_ANUBIS, target=0, nonce=0,
                         digest="0" * 64, status=0))
        f.write("// JOB3 is pushed by the testbench as an exhaustion case\n\n")

        # CrowdSec: 32-char ASCII salt, zero-padded base36 nonce, bit rule
        cs_salt = "0123456789abcdef0123456789abcdef"
        cs_width = 5
        cs_diff = 12
        emit(f, jobs, "JOB4", cs_salt.encode(), cs_width,
             lambda n: render(n, cs_width, 36).encode(),
             lambda d: leading_zero_bits(d) >= cs_diff,
             MODE_CROWDSEC, cs_diff, 0, 2, 40000)

        # go-away: 32-byte challenge, raw LE64 nonce, bit rule
        ga_ch = bytes.fromhex(
            "9f2c1e7ab34d5068c1d2e3f405162738495a6b7c8d9e0f1a2b3c4d5e6f708192")
        ga_diff = 12
        emit(f, jobs, "JOB5", ga_ch, 8,
             lambda n: n.to_bytes(8, "little"),
             lambda d: leading_zero_bits(d) >= ga_diff,
             MODE_GOAWAY, ga_diff, 0, 2, 40000)

        # mCaptcha: canonical decimal band 1000..9999, u128 score target
        mc_salt = "hwfarm-mcaptcha-salt"
        mc_string = "challenge-string"
        mc_prefix = (mc_salt.encode() + struct.pack("<Q", len(mc_string))
                     + mc_string.encode())
        mc_width = 4
        mc_factor = 200
        mc_target = mcaptcha_target(mc_factor)
        emit(f, jobs, "JOB6", mc_prefix, mc_width,
             lambda n: render(n, mc_width, 10).encode(),
             lambda d: int.from_bytes(d[:16], "big") >= mc_target,
             MODE_MCAPTCHA, 0, 10 ** (mc_width - 1), 2, 4000, target=mc_target)

    # bulk Anubis jobs for the Verilator harness
    for i in range(60):
        ch = hashlib.sha256(f"hwfarm-job-{i}".encode()).hexdigest()
        prefix, width, render_nonce, hit, _d = anubis(ch, 8, 3, 4, 100000)
        mid, tail, off = descriptor(prefix, width)
        found = first_hit(prefix, width, render_nonce, hit, 0, 4, 100000)
        assert found, f"bulk job {i} unsolved"
        nonce, digest, _it, _k = found
        jobs.append(dict(id=4 + i + 3, mid=mid, tail=tail, diff=3, off=off,
                         dig=width, base=0, iters=nonce + 64,
                         mode=MODE_ANUBIS, target=0,
                         nonce=packed_digits(nonce, width, 10, 4),
                         digest=digest.hex(), status=1))

    with open(txt, "w") as f:
        f.write("# id mid_hex tail_hex diff off dig base_hex iters mode "
                "target_hex nonce_hex digest_hex status\n")
        for j in jobs:
            f.write(f"{j['id']} {j['mid']:064x} {j['tail']:0128x} {j['diff']} "
                    f"{j['off']} {j['dig']} {j['base']:08x} {j['iters']} "
                    f"{j['mode']} {j['target']:032x} {j['nonce']:08x} "
                    f"{j['digest']} {j['status']}\n")

    print("wrote", vh)
    print("wrote", txt)
    for i, r in enumerate(reports):
        print(f"  JOB{i}: nonce={r[0]} digest={r[1]} iter={r[2]} lane={r[3]}")
    print("  JOB3: exhaustion case")


if __name__ == "__main__":
    main()

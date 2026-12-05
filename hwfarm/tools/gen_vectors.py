#!/usr/bin/env python3
"""Generate deterministic Anubis PoW vectors for the hwfarm testbenches.

Protocol (from the real implementation, lib/challenge/proofofwork/proofofwork.go):
    message  = bytes(randomData_ascii) || bytes(nonce_string)
    response = lowercase hex sha256(message)
    hit      = response starts with `difficulty` '0' characters   (nibbles)

The nonce is zero-padded to a fixed width. The server hashes the raw
nonce string and only calls strconv.Atoi() to check it is an integer,
so "00001234" is accepted and is exactly as valid as "1234".

Emits:
    tb/vec_jobs.vh    Verilog localparams (Icarus benches)
    tb/vec_jobs.txt   one line per job (Verilator harness)
"""
import hashlib
import os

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


def descriptor(challenge: str, digits: int):
    """Return (midstate, zeroed tail block, nonce byte offset)."""
    ch = challenge.encode()
    total = len(ch) + digits
    assert total % 64 <= 55, "tail must fit one block; pick another digit width"
    pad = b'\x80' + b'\x00' * ((55 - total) % 64) + (total * 8).to_bytes(8, 'big')
    full = ch + b'0' * digits + pad
    nblocks = len(full) // 64
    h = IV
    for i in range(nblocks - 1):
        h = compress(h, full[64*i:64*i+64])
    tail = full[64*(nblocks-1):]
    mid = int.from_bytes(b''.join(int(x).to_bytes(4, 'big') for x in h), 'big')
    off = len(ch) - 64 * (nblocks - 1)
    t = int.from_bytes(tail, 'big')
    mask = 0
    for i in range(digits):
        mask |= 0xFF << (8 * (63 - (off + i)))
    t &= ~mask & ((1 << 512) - 1)
    return mid, t, off


def first_hit(challenge: str, digits: int, difficulty: int, lanes: int, max_iters: int):
    ch = challenge.encode()
    for it in range(max_iters):
        for k in range(lanes):
            n = it * lanes + k
            d = hashlib.sha256(ch + f"{n:0{digits}d}".encode()).digest()
            if leading_zero_nibbles(d) >= difficulty:
                return n, d, it, k
    return None


def emit(jobs, name, challenge, digits, difficulty, lanes, max_iters, out):
    mid, tail, off = descriptor(challenge, digits)
    hit = first_hit(challenge, digits, difficulty, lanes, max_iters)
    assert hit, f"{name}: no solution inside {max_iters} iterations"
    nonce, d, it, k = hit
    bcd = int(f"{nonce:08d}", 16)

    out.write(f"// {name}: {challenge} digits={digits} diff={difficulty} lanes={lanes}\n")
    out.write(f"localparam [255:0] {name}_MID    = 256'h{hx(mid,256)};\n")
    out.write(f"localparam [511:0] {name}_TAIL   = 512'h{hx(tail,512)};\n")
    out.write(f"localparam integer {name}_OFF    = {off};\n")
    out.write(f"localparam integer {name}_DIG    = {digits};\n")
    out.write(f"localparam integer {name}_DIFF   = {difficulty};\n")
    out.write(f"localparam [31:0]  {name}_ITERS  = 32'd{max_iters};\n")
    out.write(f"localparam [31:0]  {name}_NONCE  = 32'h{bcd:08x};  // decimal {nonce:08d}\n")
    out.write(f"localparam [255:0] {name}_DIGEST = 256'h{d.hex()};\n")
    out.write(f"// found at iteration {it}, lane {k}\n\n")

    jobs.append(dict(id=len(jobs), mid=mid, tail=tail, diff=difficulty, off=off,
                     dig=digits, iters=max_iters, nonce=bcd,
                     digest=d.hex(), status=1))
    return nonce, d.hex(), it, k


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    vh = os.path.join(here, "..", "tb", "vec_jobs.vh")
    txt = os.path.join(here, "..", "tb", "vec_jobs.txt")
    jobs = []

    with open(vh, "w") as f:
        f.write("// AUTO-GENERATED by tools/gen_vectors.py -- do not edit\n\n")
        r0 = emit(jobs, "JOB0", "9f2c1e7ab34d5068c1d2e3f405162738495a6b7c8d9e0f1a2b3c4d5e6f708192",
                  8, 3, 2, 6000, f)
        r1 = emit(jobs, "JOB1", "0123456789abcdef0123456789abcdef",
                  8, 2, 2, 4000, f)
        r2 = emit(jobs, "JOB2", "deadbeefcafebabe0011223344556677",
                  6, 3, 2, 8000, f)

    # a job with no solution in range: difficulty 8 (32 bits) in 32 attempts
    base = jobs[0]
    jobs.append(dict(id=3, mid=base['mid'], tail=base['tail'], diff=8,
                     off=base['off'], dig=base['dig'], iters=32,
                     nonce=0, digest="0"*64, status=0))

    # bulk jobs for the Verilator harness: enough challenges to fill a farm of
    # many cores at once. Deterministic, so the vectors are reproducible.
    for i in range(60):
        ch = hashlib.sha256(f"hwfarm-job-{i}".encode()).hexdigest()
        mid, tail, off = descriptor(ch, 8)
        hit = first_hit(ch, 8, 3, 4, 100000)
        assert hit, f"bulk job {i} unsolved"
        nonce, d, _it, _k = hit
        # a lane count of 1 is the worst case: it needs `nonce` attempts
        jobs.append(dict(id=4 + i, mid=mid, tail=tail, diff=3, off=off,
                         dig=8, iters=nonce + 64, nonce=int(f"{nonce:08d}", 16),
                         digest=d.hex(), status=1))

    with open(txt, "w") as f:
        f.write("# id mid_hex tail_hex diff off dig iters nonce_bcd_hex digest_hex status\n")
        for j in jobs:
            f.write(f"{j['id']} {j['mid']:064x} {j['tail']:0128x} {j['diff']} "
                    f"{j['off']} {j['dig']} {j['iters']} {j['nonce']:08x} "
                    f"{j['digest']} {j['status']}\n")

    print("wrote", vh)
    print("wrote", txt)
    for i, r in enumerate((r0, r1, r2)):
        print(f"  JOB{i}: first nonce={r[0]} digest={r[1]} iter={r[2]} lane={r[3]}")
    print("  JOB3: exhaustion case")


if __name__ == "__main__":
    main()

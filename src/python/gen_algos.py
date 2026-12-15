#!/usr/bin/env python3
"""Build-time generator for the Python-bytecode tier.

Produces the restricted source that asm315 turns into raw CPython 3.15
bytecode.  The generated `.pyc` is the deliverable; this file is only the
assembler front end (the same role `gen_sha256.py` plays for Brainfuck).
"""
from __future__ import annotations

FULL = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF
LANES = 64
STRIDE = 36

REP = sum(1 << (STRIDE * i) for i in range(LANES))
INDEX_PACKED = sum(i << (STRIDE * i) for i in range(LANES))
ALLMASK = sum(FULL << (STRIDE * i) for i in range(LANES))


def mask_low(r):
    return sum(((1 << (32 - r)) - 1) << (STRIDE * i) for i in range(LANES))


def mask_high(r):
    return sum((((1 << r) - 1) << (32 - r)) << (STRIDE * i) for i in range(LANES))


def mask_byte(b):
    return sum(0xFF << (STRIDE * i + 8 * b) for i in range(LANES))


SHA_K = [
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

SHA_IV = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]


def _sha_rotr(rep, x, r):
    if rep == "s":
        return f"((({x} >> {r}) | ({x} << {32 - r})) & F)"
    return f"((({x} >> {r}) & L{r}) | (({x} << {32 - r}) & H{r}))"


def _sha_shift(rep, x, k):
    if rep == "s":
        return f"({x} >> {k})"
    return f"(({x} >> {k}) & L{k})"


def sha_compress_function(rep):
    """Emit an unrolled SHA-256 compression over 16 words.

    s = scalar 32-bit words, p = 64 lanes packed into one big integer per word.
    The working-variable slots rotate like the Brainfuck tier, so a round is
    two stores (new a into dead h, new e into dead d) instead of seven copies.
    """
    name = "_sha_c_s" if rep == "s" else "_sha_c_p"
    lines = []
    args = [f"h{i}" for i in range(8)] + [f"w{i}" for i in range(16)]
    lines.append(f"def {name}({', '.join(args)}):")
    if rep == "s":
        lines.append("    F = 4294967295")
    else:
        lines.append(f"    M = {ALLMASK}")
        for r in (2, 3, 6, 7, 10, 11, 13, 17, 18, 19, 22, 25):
            lines.append(f"    L{r} = {mask_low(r)}")
            if r in (2, 6, 7, 11, 13, 17, 18, 19, 22, 25):
                lines.append(f"    H{r} = {mask_high(r)}")
    mask = "F" if rep == "s" else "M"
    # working slots: sl0..sl7 initially h0..h7
    slots = {c: f"sl{i}" for i, c in enumerate("abcdefgh")}
    for c in "abcdefgh":
        lines.append(f"    {slots[c]} = h{'abcdefgh'.index(c)}")
    def rotr(x, r):
        return _sha_rotr(rep, x, r)
    def shr(x, k):
        return _sha_shift(rep, x, k)
    def add(*terms):
        return "(" + " + ".join(terms) + f") & {mask}"
    # message schedule: W16..W63
    for t in range(16, 64):
        x = f"w{t - 15}"
        y = f"w{t - 2}"
        s0 = f"({rotr(x, 7)} ^ {rotr(x, 18)} ^ {shr(x, 3)})"
        s1 = f"({rotr(y, 17)} ^ {rotr(y, 19)} ^ {shr(y, 10)})"
        lines.append(f"    w{t} = {add(f'w{t-16}', s0, f'w{t-7}', s1)}")
    # rounds
    for t in range(64):
        a, b, c, d, e, f, g, h = (slots[k] for k in "abcdefgh")
        S1 = f"({rotr(e, 6)} ^ {rotr(e, 11)} ^ {rotr(e, 25)})"
        ch = f"(({e} & {f}) ^ (({e} ^ {mask}) & {g}))"
        t1 = add(h, S1, ch, str(SHA_K[t] if rep == "s" else SHA_K[t] * REP), f"w{t}")
        S0 = f"({rotr(a, 2)} ^ {rotr(a, 13)} ^ {rotr(a, 22)})"
        maj = f"(({a} & {b}) ^ ({a} & {c}) ^ ({b} & {c}))"
        t2 = add(S0, maj)
        lines.append(f"    t1 = {t1}")
        lines.append(f"    t2 = {t2}")
        # new a goes into dead h slot; new e goes into dead d slot
        new_a = add("t1", "t2")
        new_e = add(d, "t1")
        lines.append(f"    {h} = {new_a}")
        lines.append(f"    {d} = {new_e}")
        # rotate roles: old h slot is now a, old a->b, old b->c, old c->d,
        # old d->e, old e->f, old f->g, old g->h
        old = dict(slots)
        slots = {
            "a": old["h"], "b": old["a"], "c": old["b"], "d": old["c"],
            "e": old["d"], "f": old["e"], "g": old["f"], "h": old["g"],
        }
    ret = ", ".join(f"(h{i} + {slots[c]}) & {mask}" for i, c in enumerate("abcdefgh"))
    lines.append(f"    return ({ret})")
    return "\n".join(lines)


PACKED_CONST_SOURCE = f"""
REP = {REP}
IDX = {INDEX_PACKED}
ALL = {ALLMASK}
B0 = {mask_byte(0)}
B1 = {mask_byte(1)}
B2 = {mask_byte(2)}
B3 = {mask_byte(3)}
"""


def sha_common_source():
    parts = [PACKED_CONST_SOURCE]
    parts.append(sha_compress_function("s"))
    parts.append(sha_compress_function("p"))
    parts.append(f'''
def _bswap32(x):
    return ((x & 255) << 24) | ((x & 65280) << 8) | ((x >> 8) & 65280) | ((x >> 24) & 255)

def _bswap_packed(x):
    return (((x & B0) << 24) | ((x & B1) << 8) | ((x & B2) >> 8) | ((x & B3) >> 24))

def _put_u32le(buf, v):
    buf.append(v & 255)
    buf.append((v >> 8) & 255)
    buf.append((v >> 16) & 255)
    buf.append((v >> 24) & 255)

def _put_u32be(buf, v):
    buf.append((v >> 24) & 255)
    buf.append((v >> 16) & 255)
    buf.append((v >> 8) & 255)
    buf.append(v & 255)

def _words16(data, off):
    w0 = (data[off] << 24) | (data[off + 1] << 16) | (data[off + 2] << 8) | data[off + 3]
    w1 = (data[off + 4] << 24) | (data[off + 5] << 16) | (data[off + 6] << 8) | data[off + 7]
    w2 = (data[off + 8] << 24) | (data[off + 9] << 16) | (data[off + 10] << 8) | data[off + 11]
    w3 = (data[off + 12] << 24) | (data[off + 13] << 16) | (data[off + 14] << 8) | data[off + 15]
    w4 = (data[off + 16] << 24) | (data[off + 17] << 16) | (data[off + 18] << 8) | data[off + 19]
    w5 = (data[off + 20] << 24) | (data[off + 21] << 16) | (data[off + 22] << 8) | data[off + 23]
    w6 = (data[off + 24] << 24) | (data[off + 25] << 16) | (data[off + 26] << 8) | data[off + 27]
    w7 = (data[off + 28] << 24) | (data[off + 29] << 16) | (data[off + 30] << 8) | data[off + 31]
    w8 = (data[off + 32] << 24) | (data[off + 33] << 16) | (data[off + 34] << 8) | data[off + 35]
    w9 = (data[off + 36] << 24) | (data[off + 37] << 16) | (data[off + 38] << 8) | data[off + 39]
    w10 = (data[off + 40] << 24) | (data[off + 41] << 16) | (data[off + 42] << 8) | data[off + 43]
    w11 = (data[off + 44] << 24) | (data[off + 45] << 16) | (data[off + 46] << 8) | data[off + 47]
    w12 = (data[off + 48] << 24) | (data[off + 49] << 16) | (data[off + 50] << 8) | data[off + 51]
    w13 = (data[off + 52] << 24) | (data[off + 53] << 16) | (data[off + 54] << 8) | data[off + 55]
    w14 = (data[off + 56] << 24) | (data[off + 57] << 16) | (data[off + 58] << 8) | data[off + 59]
    w15 = (data[off + 60] << 24) | (data[off + 61] << 16) | (data[off + 62] << 8) | data[off + 63]
    return w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15

def _sha256_scalar(data):
    n = len(data)
    buf = bytearray(data)
    buf.append(128)
    while len(buf) % 64 != 56:
        buf.append(0)
    bl = n * 8
    _put_u32be(buf, (bl >> 32) & 4294967295)
    _put_u32be(buf, bl & 4294967295)
    h0 = {SHA_IV[0]}
    h1 = {SHA_IV[1]}
    h2 = {SHA_IV[2]}
    h3 = {SHA_IV[3]}
    h4 = {SHA_IV[4]}
    h5 = {SHA_IV[5]}
    h6 = {SHA_IV[6]}
    h7 = {SHA_IV[7]}
    off = 0
    total = len(buf)
    while off < total:
        w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15 = _words16(buf, off)
        h0, h1, h2, h3, h4, h5, h6, h7 = _sha_c_s(h0, h1, h2, h3, h4, h5, h6, h7, w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15)
        off = off + 64
    out = bytearray()
    _put_u32be(out, h0)
    _put_u32be(out, h1)
    _put_u32be(out, h2)
    _put_u32be(out, h3)
    _put_u32be(out, h4)
    _put_u32be(out, h5)
    _put_u32be(out, h6)
    _put_u32be(out, h7)
    return bytes(out)

def _sha256_midstate(data):
    w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15 = _words16(data, 0)
    h0, h1, h2, h3, h4, h5, h6, h7 = _sha_c_s({SHA_IV[0]}, {SHA_IV[1]}, {SHA_IV[2]}, {SHA_IV[3]}, {SHA_IV[4]}, {SHA_IV[5]}, {SHA_IV[6]}, {SHA_IV[7]}, w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15)
    return h0, h1, h2, h3, h4, h5, h6, h7

def _lz_bits(data):
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b != 0:
            return i * 8 + 8 - b.bit_length()
        i = i + 1
    return n * 8

def _dec_bytes(n):
    if n == 0:
        return bytes([48])
    ds = bytearray()
    while n > 0:
        ds.append(48 + n % 10)
        n = n // 10
    out = bytearray()
    i = len(ds) - 1
    while i >= 0:
        out.append(ds[i])
        i = i - 1
    return bytes(out)

def _nonce4(nonce, use_le):
    if use_le == 1:
        return bytes([nonce & 255, (nonce >> 8) & 255, (nonce >> 16) & 255, (nonce >> 24) & 255])
    return bytes([(nonce >> 24) & 255, (nonce >> 16) & 255, (nonce >> 8) & 255, nonce & 255])

def _find_lane(h0, h1, h2, h3, h4, h5, h6, h7, bits):
    ws = [h0, h1, h2, h3, h4, h5, h6, h7]
    i = 0
    while i < 64:
        ok = 1
        j = 0
        while j < 8:
            rem = bits - j * 32
            if rem > 0:
                w = (ws[j] >> (36 * i)) & 4294967295
                if rem >= 32:
                    if w != 0:
                        ok = 0
                        break
                else:
                    if w >= (1 << (32 - rem)):
                        ok = 0
                        break
            j = j + 1
        if ok == 1:
            return i
        i = i + 1
    return -1

def _find_lane_rev(h0, h1, h2, h3, h4, h5, h6, h7, bits):
    ws = [h0, h1, h2, h3, h4, h5, h6, h7]
    full = bits // 32
    rem = bits % 32
    i = 0
    while i < 64:
        ok = 1
        j = 0
        while j < full:
            w = (ws[7 - j] >> (36 * i)) & 4294967295
            if w != 0:
                ok = 0
                break
            j = j + 1
        if ok == 1:
            if rem > 0:
                w = (ws[7 - full] >> (36 * i)) & 4294967295
                if (w & ((1 << rem) - 1)) != 0:
                    ok = 0
        if ok == 1:
            return i
        i = i + 1
    return -1

def _lane_bytes(h0, h1, h2, h3, h4, h5, h6, h7, lane):
    ws = [h0, h1, h2, h3, h4, h5, h6, h7]
    sh = 36 * lane
    out = bytearray()
    j = 0
    while j < 8:
        w = (ws[j] >> sh) & 4294967295
        out.append((w >> 24) & 255)
        out.append((w >> 16) & 255)
        out.append((w >> 8) & 255)
        out.append(w & 255)
        j = j + 1
    return bytes(out)

def _reverse_bytes(data):
    out = bytearray()
    i = len(data) - 1
    while i >= 0:
        out.append(data[i])
        i = i - 1
    return bytes(out)

def sha256_hash(data, nonce):
    use_le = 1
    if data[len(data) - 1] < 128:
        use_le = 0
    return _sha256_scalar(data + _nonce4(nonce, use_le))

def sha256_solve(data, difficulty, start, count):
    m0, m1, m2, m3, m4, m5, m6, m7 = _sha256_midstate(data)
    use_le = 1
    if data[len(data) - 1] < 128:
        use_le = 0
    p0 = m0 * REP
    p1 = m1 * REP
    p2 = m2 * REP
    p3 = m3 * REP
    p4 = m4 * REP
    p5 = m5 * REP
    p6 = m6 * REP
    p7 = m7 * REP
    w1 = {0x80000000 * REP}
    w15 = {0x220 * REP}
    base = start
    end = start + count
    while base < end:
        wn = (base * REP + IDX) & ALL
        if use_le == 1:
            wn = _bswap_packed(wn)
        h0, h1, h2, h3, h4, h5, h6, h7 = _sha_c_p(p0, p1, p2, p3, p4, p5, p6, p7, wn, w1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, w15)
        lane = _find_lane(h0, h1, h2, h3, h4, h5, h6, h7, difficulty)
        if lane >= 0:
            nonce = base + lane
            if nonce < end:
                return nonce, _lane_bytes(h0, h1, h2, h3, h4, h5, h6, h7, lane)
        base = base + 64
    return -1, bytes()

def fast_hash(challenge, nonce):
    return _sha256_scalar(challenge + _dec_bytes(nonce))

def fast_solve(challenge, difficulty, start, count):
    nonce = start
    end = start + count
    need = difficulty * 4
    while nonce < end:
        d = fast_hash(challenge, nonce)
        if _lz_bits(d) >= need:
            return nonce, d
        nonce = nonce + 1
    return -1, bytes()

def slow_solve(challenge, difficulty, start, count):
    return fast_solve(challenge, difficulty, start, count)

def _compact(difficulty):
    target = 1 << (256 - difficulty)
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        c = target << (8 * (3 - size))
    else:
        c = target >> (8 * (size - 3))
    if (c & 8388608) != 0:
        c = c >> 8
        size = size + 1
    return c | (size << 24)

def _meatrider_header(rd, difficulty, nonce):
    buf = bytearray()
    buf.append(1)
    buf.append(0)
    buf.append(0)
    buf.append(0)
    i = 0
    while i < 32:
        buf.append(rd[i])
        i = i + 1
    merkle = _sha256_scalar(bytes([109, 101, 97, 116, 114, 105, 100, 101, 114]) + rd)
    i = 0
    while i < 32:
        buf.append(merkle[i])
        i = i + 1
    _put_u32le(buf, 1231006505)
    _put_u32le(buf, _compact(difficulty))
    _put_u32le(buf, nonce)
    return bytes(buf)

def meatrider_hash(rd, difficulty, nonce):
    hdr = _meatrider_header(rd, difficulty, nonce)
    d = _sha256_scalar(_sha256_scalar(hdr))
    return _reverse_bytes(d)

def meatrider_solve(rd, difficulty, start, count):
    merkle = _sha256_scalar(bytes([109, 101, 97, 116, 114, 105, 100, 101, 114]) + rd)
    w0 = 0x01000000 * REP
    w1 = (rd[0] << 24 | rd[1] << 16 | rd[2] << 8 | rd[3]) * REP
    w2 = (rd[4] << 24 | rd[5] << 16 | rd[6] << 8 | rd[7]) * REP
    w3 = (rd[8] << 24 | rd[9] << 16 | rd[10] << 8 | rd[11]) * REP
    w4 = (rd[12] << 24 | rd[13] << 16 | rd[14] << 8 | rd[15]) * REP
    w5 = (rd[16] << 24 | rd[17] << 16 | rd[18] << 8 | rd[19]) * REP
    w6 = (rd[20] << 24 | rd[21] << 16 | rd[22] << 8 | rd[23]) * REP
    w7 = (rd[24] << 24 | rd[25] << 16 | rd[26] << 8 | rd[27]) * REP
    w8 = (rd[28] << 24 | rd[29] << 16 | rd[30] << 8 | rd[31]) * REP
    w9 = (merkle[0] << 24 | merkle[1] << 16 | merkle[2] << 8 | merkle[3]) * REP
    w10 = (merkle[4] << 24 | merkle[5] << 16 | merkle[6] << 8 | merkle[7]) * REP
    w11 = (merkle[8] << 24 | merkle[9] << 16 | merkle[10] << 8 | merkle[11]) * REP
    w12 = (merkle[12] << 24 | merkle[13] << 16 | merkle[14] << 8 | merkle[15]) * REP
    w13 = (merkle[16] << 24 | merkle[17] << 16 | merkle[18] << 8 | merkle[19]) * REP
    w14 = (merkle[20] << 24 | merkle[21] << 16 | merkle[22] << 8 | merkle[23]) * REP
    w15 = (merkle[24] << 24 | merkle[25] << 16 | merkle[26] << 8 | merkle[27]) * REP
    b0 = (merkle[28] << 24 | merkle[29] << 16 | merkle[30] << 8 | merkle[31]) * REP
    b1 = {1231006505} * REP
    b1 = _bswap_packed(b1)
    b2 = _compact(difficulty)
    b2 = b2 * REP
    b2 = _bswap_packed(b2)
    iv0 = {SHA_IV[0]} * REP
    iv1 = {SHA_IV[1]} * REP
    iv2 = {SHA_IV[2]} * REP
    iv3 = {SHA_IV[3]} * REP
    iv4 = {SHA_IV[4]} * REP
    iv5 = {SHA_IV[5]} * REP
    iv6 = {SHA_IV[6]} * REP
    iv7 = {SHA_IV[7]} * REP
    pad = {0x80000000 * REP}
    len80 = {0x280 * REP}
    len32 = {0x100 * REP}
    base = start
    end = start + count
    while base < end:
        wn = (base * REP + IDX) & ALL
        wn = _bswap_packed(wn)
        h0, h1, h2, h3, h4, h5, h6, h7 = _sha_c_p(iv0, iv1, iv2, iv3, iv4, iv5, iv6, iv7, w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15)
        h0, h1, h2, h3, h4, h5, h6, h7 = _sha_c_p(h0, h1, h2, h3, h4, h5, h6, h7, b0, b1, b2, wn, pad, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, len80)
        h0, h1, h2, h3, h4, h5, h6, h7 = _sha_c_p(iv0, iv1, iv2, iv3, iv4, iv5, iv6, iv7, h0, h1, h2, h3, h4, h5, h6, h7, pad, 0, 0, 0, 0, 0, 0, len32)
        lane = _find_lane_rev(h0, h1, h2, h3, h4, h5, h6, h7, difficulty)
        if lane >= 0:
            nonce = base + lane
            if nonce < end:
                return nonce, _reverse_bytes(_lane_bytes(h0, h1, h2, h3, h4, h5, h6, h7, lane))
        base = base + 64
    return -1, bytes()
''')
    return "\n".join(parts)


def full_source():
    return sha_common_source()

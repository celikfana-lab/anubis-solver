
"""Readable pure-Python baseline for the Python tier.

Same algorithms as the raw-3.15-bytecode solver, written as ordinary Python
source with loops and scalar 32/64-bit words (no 64-lane big-int packing and
no unrolled SHA rounds).  It exists so the bytecode tier can be benchmarked
against a normal Python implementation.
"""
F = 0xFFFFFFFF
M64 = 0xFFFFFFFFFFFFFFFF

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

def _rotr32(x, n):
    return ((x >> n) | (x << (32 - n))) & F

def _sha256_bytes(data):
    n = len(data)
    buf = bytearray(data)
    buf.append(128)
    while len(buf) % 64 != 56:
        buf.append(0)
    buf += (n * 8).to_bytes(8, "big")
    h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
         0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
    for off in range(0, len(buf), 64):
        w = [int.from_bytes(buf[off + 4 * i: off + 4 * i + 4], "big") for i in range(16)]
        for i in range(16, 64):
            x, y = w[i - 15], w[i - 2]
            s0 = _rotr32(x, 7) ^ _rotr32(x, 18) ^ (x >> 3)
            s1 = _rotr32(y, 17) ^ _rotr32(y, 19) ^ (y >> 10)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & F)
        a, b, c, d, e, f, g, hh = h
        for i in range(64):
            S1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)
            ch = (e & f) ^ ((e ^ F) & g)
            t1 = (hh + S1 + ch + SHA_K[i] + w[i]) & F
            S0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (S0 + maj) & F
            hh, g, f, e, d, c, b, a = g, f, e, (d + t1) & F, c, b, a, (t1 + t2) & F
        h = [(h[i] + x) & F for i, x in enumerate((a, b, c, d, e, f, g, hh))]
    return b"".join(x.to_bytes(4, "big") for x in h)

def _lz_bits(data):
    for i, b in enumerate(data):
        if b:
            return i * 8 + 8 - b.bit_length()
    return len(data) * 8

def _dec_bytes(n):
    return str(n).encode()

def _nonce4(nonce, use_le):
    return nonce.to_bytes(4, "little" if use_le == 1 else "big")

def _bswap32(x):
    return int.from_bytes(x.to_bytes(4, "big"), "little")

def _put_u32le(buf, v):
    buf += (v & F).to_bytes(4, "little")

def _put_u32be(buf, v):
    buf += (v & F).to_bytes(4, "big")

def _take_bytes(buf, n):
    return bytes(buf[:n])

def _load64le(data, off):
    return int.from_bytes(data[off:off + 8], "little")

def _load64le_list(data, off):
    return int.from_bytes(bytes(data[off:off + 8]), "little")

def sha256_hash(data, nonce):
    use_le = 1 if data[-1] >= 128 else 0
    return _sha256_bytes(data + _nonce4(nonce, use_le))

def sha256_solve(data, difficulty, start, count):
    end = start + count
    for nonce in range(start, end):
        d = sha256_hash(data, nonce)
        if _lz_bits(d) >= difficulty:
            return nonce, d
    return -1, b""

def wasm_sha256_hash(data, nonce):
    return sha256_hash(data, nonce)

def wasm_sha256_solve(data, difficulty, start, count):
    return sha256_solve(data, difficulty, start, count)

def fast_hash(challenge, nonce):
    return _sha256_bytes(challenge + _dec_bytes(nonce))

def fast_solve(challenge, difficulty, start, count):
    need = difficulty * 4
    for nonce in range(start, start + count):
        d = fast_hash(challenge, nonce)
        if _lz_bits(d) >= need:
            return nonce, d
    return -1, b""

def slow_hash(challenge, nonce):
    return fast_hash(challenge, nonce)

def slow_solve(challenge, difficulty, start, count):
    return fast_solve(challenge, difficulty, start, count)

def _compact(difficulty):
    target = 1 << (256 - difficulty)
    size = (target.bit_length() + 7) // 8
    c = target << (8 * (3 - size)) if size <= 3 else target >> (8 * (size - 3))
    if c & 0x00800000:
        c >>= 8
        size += 1
    return c | (size << 24)

def _meatrider_header(rd, difficulty, nonce):
    merkle = _sha256_bytes(b"meatrider" + rd)
    return (b"\x01\x00\x00\x00" + rd + merkle
            + (1231006505).to_bytes(4, "little")
            + _compact(difficulty).to_bytes(4, "little")
            + nonce.to_bytes(4, "little"))

def meatrider_hash(rd, difficulty, nonce):
    return _sha256_bytes(_sha256_bytes(_meatrider_header(rd, difficulty, nonce)))[::-1]

def meatrider_solve(rd, difficulty, start, count):
    for nonce in range(start, start + count):
        d = meatrider_hash(rd, difficulty, nonce)
        if _lz_bits(d) >= difficulty:
            return nonce, d
    return -1, b""

B2_IV = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
]
B2_SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
]
B2_G = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
        (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]

def _rotr64(x, n):
    return ((x >> n) | (x << (64 - n))) & M64

def _blake_compress(h, block, t0, t1, last):
    m = [int.from_bytes(block[8 * i:8 * i + 8], "little") for i in range(16)]
    v = h[:] + B2_IV[:]
    v[12] ^= t0
    v[13] ^= t1
    if last:
        v[14] ^= M64
    for r in range(12):
        sig = B2_SIGMA[r]
        for k, (a, b, c, d) in enumerate(B2_G):
            x, y = m[sig[2 * k]], m[sig[2 * k + 1]]
            v[a] = (v[a] + v[b] + x) & M64
            v[d] = _rotr64(v[d] ^ v[a], 32)
            v[c] = (v[c] + v[d]) & M64
            v[b] = _rotr64(v[b] ^ v[c], 24)
            v[a] = (v[a] + v[b] + y) & M64
            v[d] = _rotr64(v[d] ^ v[a], 16)
            v[c] = (v[c] + v[d]) & M64
            v[b] = _rotr64(v[b] ^ v[c], 63)
    return [h[i] ^ v[i] ^ v[i + 8] for i in range(8)]

def _blake2b(data, outlen, salt0, salt1):
    h = [B2_IV[0] ^ (outlen | 0x01010000), B2_IV[1], B2_IV[2], B2_IV[3],
         B2_IV[4] ^ salt0, B2_IV[5] ^ salt1, B2_IV[6], B2_IV[7]]
    n = len(data)
    blocks = max(1, (n + 127) // 128)
    buf = bytearray(data)
    buf += bytes(blocks * 128 - len(buf))
    t0 = t1 = 0
    for bi in range(blocks):
        base = bi * 128
        last = bi == blocks - 1
        inc = (n - base) if last else 128
        nt = t0 + inc
        if nt > M64:
            t1 = (t1 + 1) & M64
            t0 = nt & M64
        else:
            t0 = nt
        h = _blake_compress(h, buf[base:base + 128], t0, t1, last)
    return b"".join(x.to_bytes(8, "little") for x in h)[:outlen]

def blake2b_hash(data, outlen):
    return _blake2b(data, outlen, 0, 0)

def blake2b_hashx(data):
    return _blake2b(data, 64, int.from_bytes(b"HashX v1", "little"), 0)


def _put_u64le(buf, v):
    buf.append(v & 255)
    buf.append((v >> 8) & 255)
    buf.append((v >> 16) & 255)
    buf.append((v >> 24) & 255)
    buf.append((v >> 32) & 255)
    buf.append((v >> 40) & 255)
    buf.append((v >> 48) & 255)
    buf.append((v >> 56) & 255)

def _rotl64(x, k):
    return (((x << k) | (x >> (64 - k))) & 18446744073709551615)

def _rotr64_val(x, k):
    return (((x >> k) | (x << (64 - k))) & 18446744073709551615)

def _sipround(a, b, c, d):
    M64 = 18446744073709551615
    a = (a + b) & M64
    c = (c + d) & M64
    b = ((b << 13) | (b >> 51)) & M64
    d = ((d << 16) | (d >> 48)) & M64
    b = b ^ a
    d = d ^ c
    a = ((a << 32) | (a >> 32)) & M64
    c = (c + b) & M64
    a = (a + d) & M64
    b = ((b << 17) | (b >> 47)) & M64
    d = ((d << 21) | (d >> 43)) & M64
    b = b ^ c
    d = d ^ a
    c = ((c << 32) | (c >> 32)) & M64
    return a, b, c, d

def _siphash13_ctr(inp, k0, k1, k2, k3):
    v0 = k0
    v1 = k1
    v2 = k2
    v3 = k3 ^ inp
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0 = v0 ^ inp
    v2 = v2 ^ 255
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    return (v0 ^ v1) ^ (v2 ^ v3)

def _siphash24_state512(inp, k0, k1, k2, k3):
    v0 = k0
    v1 = k1 ^ 238
    v2 = k2
    v3 = k3 ^ inp
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0 = v0 ^ inp
    v2 = v2 ^ 238
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    o0 = v0
    o1 = v1
    o2 = v2
    o3 = v3
    v1 = v1 ^ 221
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    return o0, o1, o2, o3, v0, v1, v2, v3

def _rng_u8(g):
    if g[6] == 0:
        g[5] = _siphash13_ctr(g[4], g[0], g[1], g[2], g[3])
        g[4] = g[4] + 1
        g[6] = 8
    g[6] = g[6] - 1
    return (g[5] >> (g[6] * 8)) & 255

def _rng_u32(g):
    if g[8] == 0:
        g[7] = _siphash13_ctr(g[4], g[0], g[1], g[2], g[3])
        g[4] = g[4] + 1
        g[8] = 2
    g[8] = g[8] - 1
    return (g[7] >> (g[8] * 32)) & 4294967295

def _sched_uop(uop, cycle, commit, p0, p1, p5):
    while cycle < 196:
        if (uop & 4) != 0:
            if p5[cycle] == 0:
                if commit == 1:
                    p5[cycle] = uop
                return cycle
        if (uop & 1) != 0:
            if p0[cycle] == 0:
                if commit == 1:
                    p0[cycle] = uop
                return cycle
        if (uop & 2) != 0:
            if p1[cycle] == 0:
                if commit == 1:
                    p1[cycle] = uop
                return cycle
        cycle = cycle + 1
    return -1

def _sched_instr(uop1, uop2, cycle, commit, p0, p1, p5):
    if uop2 == 0:
        return _sched_uop(uop1, cycle, commit, p0, p1, p5)
    while cycle < 196:
        c1 = _sched_uop(uop1, cycle, 0, p0, p1, p5)
        c2 = _sched_uop(uop2, cycle, 0, p0, p1, p5)
        if c1 >= 0:
            if c1 == c2:
                if commit == 1:
                    _sched_uop(uop1, cycle, 1, p0, p1, p5)
                    _sched_uop(uop2, cycle, 1, p0, p1, p5)
                return c1
        cycle = cycle + 1
    return -1

def _hashx_generate(k0, k1, k2, k3):
    M64 = 18446744073709551615
    g = [k0, k1, k2, k3, 0, 0, 0, 0, 0]
    cycle = 0
    sub = 0
    mul_count = 0
    chain = 0
    latency = 0
    reg_lat = [0, 0, 0, 0, 0, 0, 0, 0]
    reg_op = [-1, -1, -1, -1, -1, -1, -1, -1]
    reg_par = [-1, -1, -1, -1, -1, -1, -1, -1]
    p0 = [0] * 196
    p1 = [0] * 196
    p5 = [0] * 196
    program = []
    attempt = 0
    last_instr = -1
    T = [
        [0, 4, 2, 4, 0, 0, 0, 0, 0, 1, 1],
        [1, 4, 2, 4, 0, 1, 0, 0, 0, 1, 1],
        [2, 3, 2, 0, 0, 2, 0, 1, 1, 1, 1],
        [3, 1, 7, 0, 0, 5, 0, 1, 1, 1, 1],
        [4, 1, 7, 0, 0, 4, 0, 1, 1, 1, 1],
        [5, 1, 3, 0, 3, 5, 1, 1, 1, 1, 1],
        [6, 1, 5, 0, 63, 6, 0, 1, 0, 0, 1],
        [7, 1, 7, 0, 4294967295, 7, 0, 1, 0, 0, 1],
        [8, 1, 7, 0, 4294967295, 8, 0, 1, 0, 0, 1],
        [9, 1, 7, 7, 0, 9, 0, 1, 0, 0, 0],
        [10, 1, 7, 7, 2147483648, 10, 0, 1, 0, 0, 0],
    ]
    layout = [0, 1, 2, 0, 2, 2, 0, 2, 2, 0, 2, 2, 3, 2, 2, 0, 2, 2, 0, 4, 2, 0, 2, 2, 3, 2, 2, 0, 2, 2, 0, 2, 2, 0, 2, 2]
    inv = [6, 8, 7, 7, 3, 4, 8, 5]
    item_templates = [[2], [9], inv, [1, 0], [10]]
    item_mask0 = [0, 0, 7, 1, 0]
    item_mask1 = [0, 0, 3, 1, 0]
    item_dup = [1, 1, 0, 1, 1]
    while len(program) < 512:
        item = layout[sub % 36]
        templates = item_templates[item]
        m0 = item_mask0[item]
        m1 = item_mask1[item]
        dup = item_dup[item]
        while True:
            index = 0
            if m0 != 0:
                mask = m0
                if attempt > 0:
                    mask = m1
                index = _rng_u8(g) & mask
            tpl = templates[index]
            tdata = T[tpl]
            group = tdata[5]
            if dup == 1 or group != last_instr:
                break
        last_instr = group
        opcode = tdata[0]
        tlat = tdata[1]
        uop1 = tdata[2]
        uop2 = tdata[3]
        imm_mask = tdata[4]
        imm_can0 = tdata[6]
        distinct = tdata[7]
        op_par_src = tdata[8]
        has_src = tdata[9]
        has_dst = tdata[10]
        imm32 = 0
        op_par = 0
        src = -1
        dst = -1
        if imm_mask != 0:
            if imm_mask == 2147483648:
                mask = 0
                popcnt = 0
                while popcnt < 4:
                    bit = _rng_u8(g) % 32
                    bm = 1 << bit
                    if (mask & bm) == 0:
                        mask = mask | bm
                        popcnt = popcnt + 1
                imm32 = mask
            else:
                while True:
                    imm32 = _rng_u32(g) & imm_mask
                    if imm32 != 0:
                        break
                    if imm_can0 == 1:
                        break
        if op_par_src == 0:
            if distinct == 1:
                op_par = 4294967295
            else:
                op_par = _rng_u32(g)
        sc = _sched_instr(uop1, uop2, cycle, 0, p0, p1, p5)
        if sc < 0:
            break
        if attempt > 0:
            chain = 1
        else:
            chain = 0
        if has_src == 1:
            avail = []
            i = 0
            while i < 8:
                if reg_lat[i] <= sc:
                    avail.append(i)
                i = i + 1
            cnt = len(avail)
            src_ok = 0
            if cnt == 2:
                if opcode == 5:
                    if avail[0] == 5 or avail[1] == 5:
                        op_par = 5
                        src = 5
                        src_ok = 1
            if src_ok == 0:
                if cnt > 0:
                    if cnt > 1:
                        idx = _rng_u32(g) % cnt
                    else:
                        idx = 0
                    src = avail[idx]
                    if op_par_src == 1:
                        op_par = src
                    src_ok = 1
            if src_ok == 0:
                if attempt < 1:
                    attempt = attempt + 1
                    continue
                attempt = attempt + 1
                sub = sub + 3
                cycle = sub // 3
                attempt = 0
                continue
        if has_dst == 1:
            avail = []
            i = 0
            while i < 8:
                ok = 1
                if reg_lat[i] > sc:
                    ok = 0
                if distinct == 1:
                    if i == src:
                        ok = 0
                if ok == 1:
                    if chain == 0:
                        if group == 2:
                            if reg_op[i] == 2:
                                ok = 0
                if ok == 1:
                    if reg_op[i] == group:
                        if reg_par[i] == op_par:
                            ok = 0
                if ok == 1:
                    if opcode == 5:
                        if i == 5:
                            ok = 0
                if ok == 1:
                    avail.append(i)
                i = i + 1
            cnt = len(avail)
            dst_ok = 0
            if cnt > 0:
                if cnt > 1:
                    idx = _rng_u32(g) % cnt
                else:
                    idx = 0
                dst = avail[idx]
                dst_ok = 1
            if dst_ok == 0:
                if attempt < 1:
                    attempt = attempt + 1
                    continue
                attempt = attempt + 1
                sub = sub + 3
                cycle = sub // 3
                attempt = 0
                continue
        attempt = 0
        sc = _sched_instr(uop1, uop2, cycle, 1, p0, p1, p5)
        if sc < 0:
            break
        if sc >= 192:
            break
        if has_dst == 1:
            ret = sc + tlat
            reg_lat[dst] = ret
            reg_op[dst] = group
            reg_par[dst] = op_par
            if ret > latency:
                latency = ret
        program.append([opcode, dst, src, imm32])
        if opcode <= 2:
            mul_count = mul_count + 1
        sub = sub + 1
        if uop2 != 0:
            sub = sub + 1
        cycle = sub // 3
    if len(program) == 512:
        if mul_count == 192:
            if latency == 194:
                return program
    return []

def _hashx_init(data):
    salt = 3564071719191929160
    seed = data
    counter = 0
    ok = 0
    while ok == 0:
        h = _blake2b(seed, 64, salt, 0)
        k0 = _load64le(h, 0)
        k1 = _load64le(h, 8)
        k2 = _load64le(h, 16)
        k3 = _load64le(h, 24)
        k4 = _load64le(h, 32)
        k5 = _load64le(h, 40)
        k6 = _load64le(h, 48)
        k7 = _load64le(h, 56)
        prog = _hashx_generate(k0, k1, k2, k3)
        if len(prog) == 512:
            ok = 1
            return [k4, k5, k6, k7, prog]
        if counter == 0:
            seed = data + bytes([0, 0, 0, 0])
        else:
            seed = data + bytes([counter & 255, (counter >> 8) & 255, (counter >> 16) & 255, (counter >> 24) & 255])
        counter = counter + 1
    return []

def _hashx_hash_state(state, nonce):
    M64 = 18446744073709551615
    k0 = state[0]
    k1 = state[1]
    k2 = state[2]
    k3 = state[3]
    prog = state[4]
    r0, r1, r2, r3, r4, r5, r6, r7 = _siphash24_state512(nonce, k0, k1, k2, k3)
    r = [r0, r1, r2, r3, r4, r5, r6, r7]
    target = 0
    ben = 1
    result = 0
    n = len(prog)
    i = 0
    while i < n:
        ins = prog[i]
        op = ins[0]
        dst = ins[1]
        src = ins[2]
        imm = ins[3]
        if op == 0:
            v = ((r[dst] * r[src]) >> 64) & M64
            r[dst] = v
            result = v
        elif op == 1:
            a = r[dst]
            b = r[src]
            if a >= 9223372036854775808:
                a = a - 18446744073709551616
            if b >= 9223372036854775808:
                b = b - 18446744073709551616
            v = ((a * b) >> 64) & M64
            r[dst] = v
            result = v
        elif op == 2:
            r[dst] = (r[dst] * r[src]) & M64
        elif op == 3:
            r[dst] = (r[dst] - r[src]) & M64
        elif op == 4:
            r[dst] = (r[dst] ^ r[src]) & M64
        elif op == 5:
            r[dst] = (r[dst] + (r[src] << imm)) & M64
        elif op == 6:
            r[dst] = _rotr64_val(r[dst], imm)
        elif op == 7:
            val = imm
            if imm >= 2147483648:
                val = imm - 4294967296
            r[dst] = (r[dst] + val) & M64
        elif op == 8:
            val = imm
            if imm >= 2147483648:
                val = imm - 4294967296
            r[dst] = (r[dst] ^ (val & M64)) & M64
        elif op == 9:
            target = i
        elif op == 10:
            if ben == 1:
                if (result & imm) == 0:
                    i = target
                    ben = 0
        i = i + 1
    r0 = (r[0] + k0) & M64
    r1 = (r[1] + k1) & M64
    r6 = (r[6] + k2) & M64
    r7 = (r[7] + k3) & M64
    r2 = r[2]
    r3 = r[3]
    r4 = r[4]
    r5 = r[5]
    r0, r1, r2, r3 = _sipround(r0, r1, r2, r3)
    r4, r5, r6, r7 = _sipround(r4, r5, r6, r7)
    out = bytearray()
    _put_u64le(out, r0 ^ r4)
    _put_u64le(out, r1 ^ r5)
    _put_u64le(out, r2 ^ r6)
    _put_u64le(out, r3 ^ r7)
    return bytes(out)

def hashx_hash(data, nonce):
    state = _hashx_init(data)
    return _hashx_hash_state(state, nonce)

def hashx_solve(data, difficulty, start, count):
    state = _hashx_init(data)
    nonce = start
    end = start + count
    while nonce < end:
        d = _hashx_hash_state(state, nonce)
        if _lz_bits(d) >= difficulty:
            return nonce, d
        nonce = nonce + 1
    return -1, bytes()


def _fb(x, y):
    return (x + y + 2 * ((x & 0xFFFFFFFF) * (y & 0xFFFFFFFF))) & M64

def _blamka_g(v, a, b, c, d):
    v[a] = _fb(v[a], v[b]); v[d] = _rotr64(v[d] ^ v[a], 32)
    v[c] = _fb(v[c], v[d]); v[b] = _rotr64(v[b] ^ v[c], 24)
    v[a] = _fb(v[a], v[b]); v[d] = _rotr64(v[d] ^ v[a], 16)
    v[c] = _fb(v[c], v[d]); v[b] = _rotr64(v[b] ^ v[c], 63)

def _blamka_round(R, i0, i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13, i14, i15):
    idx = [i0, i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13, i14, i15]
    v = [R[i] for i in idx]
    for (a, b, c, d) in B2_G:
        _blamka_g(v, a, b, c, d)
    for k in range(16):
        R[idx[k]] = v[k]

def _argon2_fill_block(prev, ref, nxt, with_xor):
    R = [0] * 128
    TMP = [0] * 128
    i = 0
    while i < 128:
        r = ref[i] ^ prev[i]
        R[i] = r
        t = r
        if with_xor == 1:
            t = t ^ nxt[i]
        TMP[i] = t
        i = i + 1
    _blamka_round(R, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
    _blamka_round(R, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31)
    _blamka_round(R, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47)
    _blamka_round(R, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63)
    _blamka_round(R, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79)
    _blamka_round(R, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95)
    _blamka_round(R, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111)
    _blamka_round(R, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127)
    _blamka_round(R, 0, 1, 16, 17, 32, 33, 48, 49, 64, 65, 80, 81, 96, 97, 112, 113)
    _blamka_round(R, 2, 3, 18, 19, 34, 35, 50, 51, 66, 67, 82, 83, 98, 99, 114, 115)
    _blamka_round(R, 4, 5, 20, 21, 36, 37, 52, 53, 68, 69, 84, 85, 100, 101, 116, 117)
    _blamka_round(R, 6, 7, 22, 23, 38, 39, 54, 55, 70, 71, 86, 87, 102, 103, 118, 119)
    _blamka_round(R, 8, 9, 24, 25, 40, 41, 56, 57, 72, 73, 88, 89, 104, 105, 120, 121)
    _blamka_round(R, 10, 11, 26, 27, 42, 43, 58, 59, 74, 75, 90, 91, 106, 107, 122, 123)
    _blamka_round(R, 12, 13, 28, 29, 44, 45, 60, 61, 76, 77, 92, 93, 108, 109, 124, 125)
    _blamka_round(R, 14, 15, 30, 31, 46, 47, 62, 63, 78, 79, 94, 95, 110, 111, 126, 127)
    i = 0
    while i < 128:
        nxt[i] = TMP[i] ^ R[i]
        i = i + 1

def _argon2_next_addresses(address_block, input_block, zero_block):
    input_block[6] = input_block[6] + 1
    _argon2_fill_block(zero_block, input_block, address_block, 0)
    _argon2_fill_block(zero_block, address_block, address_block, 0)

def _argon2_hprime(data, outlen):
    pre = bytearray()
    _put_u32le(pre, outlen)
    i = 0
    while i < len(data):
        pre.append(data[i])
        i = i + 1
    if outlen <= 64:
        return _blake2b(bytes(pre), outlen, 0, 0)
    v = _blake2b(bytes(pre), 64, 0, 0)
    out = bytearray()
    i = 0
    while i < 32:
        out.append(v[i])
        i = i + 1
    toproduce = outlen - 32
    while toproduce > 64:
        v = _blake2b(v, 64, 0, 0)
        i = 0
        while i < 32:
            out.append(v[i])
            i = i + 1
        toproduce = toproduce - 32
    v = _blake2b(v, toproduce, 0, 0)
    i = 0
    while i < toproduce:
        out.append(v[i])
        i = i + 1
    return bytes(out)

def _block_from_bytes(data, off):
    b = [0] * 128
    i = 0
    while i < 128:
        b[i] = _load64le(data, off + i * 8)
        i = i + 1
    return b

def argon2id_hash(data, nonce):
    use_le = 1
    if data[len(data) - 1] < 128:
        use_le = 0
    salt = _nonce8(nonce, use_le)
    buf = bytearray()
    _put_u32le(buf, 1)
    _put_u32le(buf, 32)
    _put_u32le(buf, 19456)
    _put_u32le(buf, 2)
    _put_u32le(buf, 19)
    _put_u32le(buf, 2)
    _put_u32le(buf, len(data))
    i = 0
    while i < len(data):
        buf.append(data[i])
        i = i + 1
    _put_u32le(buf, 8)
    i = 0
    while i < 8:
        buf.append(salt[i])
        i = i + 1
    _put_u32le(buf, 0)
    _put_u32le(buf, 0)
    h0 = _blake2b(bytes(buf), 64, 0, 0)
    mem = [None] * 19456
    z = 0
    while z < 19456:
        mem[z] = [0] * 128
        z = z + 1
    pre0 = bytearray()
    i = 0
    while i < 64:
        pre0.append(h0[i])
        i = i + 1
    _put_u32le(pre0, 0)
    _put_u32le(pre0, 0)
    mem[0] = _block_from_bytes(_argon2_hprime(bytes(pre0), 1024), 0)
    pre1 = bytearray()
    i = 0
    while i < 64:
        pre1.append(h0[i])
        i = i + 1
    _put_u32le(pre1, 1)
    _put_u32le(pre1, 0)
    mem[1] = _block_from_bytes(_argon2_hprime(bytes(pre1), 1024), 0)
    r = 0
    while r < 2:
        s = 0
        while s < 4:
            indep = 0
            if r == 0:
                if s < 2:
                    indep = 1
            zero_block = [0] * 128
            input_block = [0] * 128
            address_block = [0] * 128
            if indep == 1:
                input_block[0] = r
                input_block[1] = 0
                input_block[2] = s
                input_block[3] = 19456
                input_block[4] = 2
                input_block[5] = 2
            starting_index = 0
            if r == 0:
                if s == 0:
                    starting_index = 2
                    if indep == 1:
                        _argon2_next_addresses(address_block, input_block, zero_block)
            curr = s * 4864 + starting_index
            if curr % 19456 == 0:
                prev = curr + 19455
            else:
                prev = curr - 1
            i = starting_index
            while i < 4864:
                if curr % 19456 == 1:
                    prev = curr - 1
                if indep == 1:
                    if i % 128 == 0:
                        _argon2_next_addresses(address_block, input_block, zero_block)
                    pr = address_block[i % 128]
                else:
                    pr = mem[prev][0]
                lower = pr & 4294967295
                if r == 0:
                    if s == 0:
                        area = i - 1
                    else:
                        area = s * 4864 + i - 1
                else:
                    area = 19456 - 4864 + i - 1
                rel = lower
                rel = (rel * rel) >> 32
                rel = area - 1 - ((area * rel) >> 32)
                start_pos = 0
                if r != 0:
                    if s == 3:
                        start_pos = 0
                    else:
                        start_pos = (s + 1) * 4864
                ref_index = (start_pos + rel) % 19456
                if r == 0:
                    _argon2_fill_block(mem[prev], mem[ref_index], mem[curr], 0)
                else:
                    _argon2_fill_block(mem[prev], mem[ref_index], mem[curr], 1)
                curr = curr + 1
                prev = prev + 1
                i = i + 1
            s = s + 1
        r = r + 1
    final = bytearray()
    i = 0
    while i < 128:
        _put_u64le(final, mem[19455][i])
        i = i + 1
    return _argon2_hprime(bytes(final), 32)

def _nonce8(nonce, use_le):
    out = bytearray()
    if use_le == 1:
        _put_u64le(out, nonce & 18446744073709551615)
    else:
        i = 7
        while i >= 0:
            out.append((nonce >> (8 * i)) & 255)
            i = i - 1
    return bytes(out)

def argon2id_solve(data, difficulty, start, count):
    nonce = start
    end = start + count
    while nonce < end:
        d = argon2id_hash(data, nonce)
        if _lz_bits(d) >= difficulty:
            return nonce, d
        nonce = nonce + 1
    return -1, bytes()


def wasm_sha256_hash(data, nonce):
    return sha256_hash(data, nonce)

def wasm_sha256_solve(data, difficulty, start, count):
    return sha256_solve(data, difficulty, start, count)

def slow_hash(challenge, nonce):
    return fast_hash(challenge, nonce)

def solve(alg, challenge, difficulty, start, count):
    if alg == "fast":
        return fast_solve(challenge, difficulty, start, count)
    if alg == "slow":
        return slow_solve(challenge, difficulty, start, count)
    if alg == "sha256":
        return sha256_solve(challenge, difficulty, start, count)
    if alg == "wasm-sha256":
        return sha256_solve(challenge, difficulty, start, count)
    if alg == "meatrider":
        return meatrider_solve(challenge, difficulty, start, count)
    if alg == "argon2id":
        return argon2id_solve(challenge, difficulty, start, count)
    if alg == "hashx":
        return hashx_solve(challenge, difficulty, start, count)
    return -1, bytes()

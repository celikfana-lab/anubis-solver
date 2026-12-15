#!/usr/bin/env python3
"""HashX + Argon2id source generators (raw 3.15 bytecode via asm315)."""
from __future__ import annotations

M64 = 0xFFFFFFFFFFFFFFFF
FULL = 0xFFFFFFFF
B2_IV = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
]
SIGMA = [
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


def _rotr64(x, r):
    return f"(((({x}) >> {r}) | (({x}) << {64 - r})) & M64)"


def blake2b_compress_def():
    lines = []
    args = [f"h{i}" for i in range(8)] + [f"m{i}" for i in range(16)] + ["t0", "t1", "f0", "f1"]
    lines.append(f"def _blake_c({', '.join(args)}):")
    lines.append(f"    M64 = {M64}")
    for i in range(8):
        lines.append(f"    v{i} = h{i}")
    lines.append(f"    v8 = {B2_IV[0]}")
    lines.append(f"    v9 = {B2_IV[1]}")
    lines.append(f"    v10 = {B2_IV[2]}")
    lines.append(f"    v11 = {B2_IV[3]}")
    lines.append(f"    v12 = {B2_IV[4]} ^ t0")
    lines.append(f"    v13 = {B2_IV[5]} ^ t1")
    lines.append(f"    v14 = {B2_IV[6]} ^ f0")
    lines.append(f"    v15 = {B2_IV[7]} ^ f1")
    G_SETS = [
        (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
        (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
    ]
    for r in range(12):
        sig = SIGMA[r]
        for k, (a, b, c, d) in enumerate(G_SETS):
            x = sig[2 * k]
            y = sig[2 * k + 1]
            lines.append(f"    v{a} = (v{a} + v{b} + m{x}) & M64")
            lines.append(f"    v{d} = {_rotr64(f'v{d} ^ v{a}', 32)}")
            lines.append(f"    v{c} = (v{c} + v{d}) & M64")
            lines.append(f"    v{b} = {_rotr64(f'v{b} ^ v{c}', 24)}")
            lines.append(f"    v{a} = (v{a} + v{b} + m{y}) & M64")
            lines.append(f"    v{d} = {_rotr64(f'v{d} ^ v{a}', 16)}")
            lines.append(f"    v{c} = (v{c} + v{d}) & M64")
            lines.append(f"    v{b} = {_rotr64(f'v{b} ^ v{c}', 63)}")
    ret = ", ".join(f"h{i} ^ v{i} ^ v{i + 8}" for i in range(8))
    lines.append(f"    return ({ret})")
    return "\n".join(lines)


def blake2b_source():
    return f'''
{blake2b_compress_def()}

def _load64le(data, off):
    return (data[off] | (data[off + 1] << 8) | (data[off + 2] << 16) | (data[off + 3] << 24) | (data[off + 4] << 32) | (data[off + 5] << 40) | (data[off + 6] << 48) | (data[off + 7] << 56))

def _take_bytes(buf, n):
    out = bytearray()
    i = 0
    while i < n:
        out.append(buf[i])
        i = i + 1
    return bytes(out)

def _blake2b(data, outlen, salt0, salt1):
    M64 = {M64}
    h0 = {B2_IV[0]} ^ (outlen | 16842752)
    h1 = {B2_IV[1]}
    h2 = {B2_IV[2]}
    h3 = {B2_IV[3]}
    h4 = {B2_IV[4]} ^ salt0
    h5 = {B2_IV[5]} ^ salt1
    h6 = {B2_IV[6]}
    h7 = {B2_IV[7]}
    n = len(data)
    blocks = (n + 127) // 128
    if blocks == 0:
        blocks = 1
    buf = bytearray(data)
    target_len = blocks * 128
    while len(buf) < target_len:
        buf.append(0)
    t0 = 0
    t1 = 0
    bi = 0
    while bi < blocks:
        base = bi * 128
        m0 = _load64le(buf, base)
        m1 = _load64le(buf, base + 8)
        m2 = _load64le(buf, base + 16)
        m3 = _load64le(buf, base + 24)
        m4 = _load64le(buf, base + 32)
        m5 = _load64le(buf, base + 40)
        m6 = _load64le(buf, base + 48)
        m7 = _load64le(buf, base + 56)
        m8 = _load64le(buf, base + 64)
        m9 = _load64le(buf, base + 72)
        m10 = _load64le(buf, base + 80)
        m11 = _load64le(buf, base + 88)
        m12 = _load64le(buf, base + 96)
        m13 = _load64le(buf, base + 104)
        m14 = _load64le(buf, base + 112)
        m15 = _load64le(buf, base + 120)
        inc = 128
        f0 = 0
        if bi == blocks - 1:
            inc = n - base
            f0 = M64
        nt = t0 + inc
        if nt > M64:
            t1 = (t1 + 1) & M64
            t0 = nt & M64
        else:
            t0 = nt
        h0, h1, h2, h3, h4, h5, h6, h7 = _blake_c(h0, h1, h2, h3, h4, h5, h6, h7, m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15, t0, t1, f0, 0)
        bi = bi + 1
    full = bytearray()
    hs = [h0, h1, h2, h3, h4, h5, h6, h7]
    j = 0
    while j < 8:
        w = hs[j]
        k = 0
        while k < 8:
            full.append((w >> (8 * k)) & 255)
            k = k + 1
        j = j + 1
    return _take_bytes(full, outlen)

def blake2b_hash(data, outlen):
    return _blake2b(data, outlen, 0, 0)

def blake2b_hashx(data):
    return _blake2b(data, 64, {int.from_bytes(b"HashX v1", "little")}, 0)
'''


def hashx_source():
    return f'''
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
    return (((x << k) | (x >> (64 - k))) & {M64})

def _rotr64_val(x, k):
    return (((x >> k) | (x << (64 - k))) & {M64})

def _sipround(a, b, c, d):
    M64 = {M64}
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
    M64 = {M64}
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
    salt = {int.from_bytes(b"HashX v1", "little")}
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
    M64 = {M64}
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
'''


def _blamka_round_def():
    G_SETS = [
        (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
        (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
    ]
    lines = []
    args = ["R"] + [f"i{k}" for k in range(16)]
    lines.append(f"def _blamka_round({', '.join(args)}):")
    lines.append(f"    M64 = {M64}")
    for k in range(16):
        lines.append(f"    v{k} = R[i{k}]")
    for (a, b, c, d) in G_SETS:
        lines.append(f"    v{a} = (v{a} + v{b} + 2 * ((v{a} & 4294967295) * (v{b} & 4294967295))) & {M64}")
        lines.append(f"    v{d} = {_rotr64(f'v{d} ^ v{a}', 32)}")
        lines.append(f"    v{c} = (v{c} + v{d} + 2 * ((v{c} & 4294967295) * (v{d} & 4294967295))) & {M64}")
        lines.append(f"    v{b} = {_rotr64(f'v{b} ^ v{c}', 24)}")
        lines.append(f"    v{a} = (v{a} + v{b} + 2 * ((v{a} & 4294967295) * (v{b} & 4294967295))) & {M64}")
        lines.append(f"    v{d} = {_rotr64(f'v{d} ^ v{a}', 16)}")
        lines.append(f"    v{c} = (v{c} + v{d} + 2 * ((v{c} & 4294967295) * (v{d} & 4294967295))) & {M64}")
        lines.append(f"    v{b} = {_rotr64(f'v{b} ^ v{c}', 63)}")
    for k in range(16):
        lines.append(f"    R[i{k}] = v{k}")
    return "\n".join(lines)


def argon2id_source():
    col_rounds = []
    for i in range(8):
        idx = [16 * i + k for k in range(16)]
        col_rounds.append("    _blamka_round(R, " + ", ".join(str(x) for x in idx) + ")")
    row_rounds = []
    for i in range(8):
        base = 2 * i
        idx = []
        for k in range(8):
            idx.append(base + 16 * k)
            idx.append(base + 16 * k + 1)
        row_rounds.append("    _blamka_round(R, " + ", ".join(str(x) for x in idx) + ")")
    col_code = "\n".join(col_rounds)
    row_code = "\n".join(row_rounds)
    return f'''
{_blamka_round_def()}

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
{col_code}
{row_code}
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
        _put_u64le(out, nonce & {M64})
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
'''

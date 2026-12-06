#!/usr/bin/env python3
"""Generate src/vulkan/spvasm/sha256_comp.spvasm (raw SPIR-V assembly).

One invocation hashes one nonce from the host-folded prefix midstate:

    mode 0 (fast/slow):  message = prefix || decimal(nonce)
    mode 1 (sha256):     message = prefix || u32 nonce [le|be]

The prefix is a whole number of 64-byte blocks, so the tail (nonce + padding +
length) is one block.  What this generator buys over glslang's output:

  * every schedule and round value stays in SSA registers; no OpVariable, no
    OpLoad/OpStore, no OpFunctionCall in the hot path;
  * the 48 schedule words and 64 round steps are unrolled, so the driver sees
    a straight-line dependency graph instead of a 64-trip loop it must peel;
  * the decimal-digit count is a chain of OpSelect instead of a branch tree,
    and the message words are merged with OpPhi;
  * the digest test is branch-free per word: no byte array, no loop, and the
    variable shift is clamped so it can never be executed with an undefined
    amount;
  * the result append uses OpAtomicIAdd with the same scope/semantics as the
    GLSL atomicAdd it replaces.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spvasm  # noqa: E402

K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
    0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
    0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
    0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
    0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
    0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]

M32 = 0xFFFFFFFF


def rotr(f, m, x, n):
    if n == 0:
        return x
    if n == 32:
        return x
    u = m.uint()
    return f.bor(f.shr(x, m.const_u32(n)), f.shl(x, m.const_u32(32 - n)))


def sha256_block(m, f, h, w):
    """Append the 48 expanded words and run the 64 rounds; return the new h."""
    assert len(w) == 16, f"message must be 16 words, got {len(w)}"
    ww = list(w)
    for i in range(16, 64):
        x = ww[i - 15]
        s0 = f.bxor(rotr(f, m, x, 7), f.bxor(rotr(f, m, x, 18), f.shr(x, m.const_u32(3))))
        y = ww[i - 2]
        s1 = f.bxor(rotr(f, m, y, 17), f.bxor(rotr(f, m, y, 19), f.shr(y, m.const_u32(10))))
        ww.append(f.iadd(f.iadd(ww[i - 16], s0), f.iadd(ww[i - 7], s1)))

    a, b, c, d, e, fff, g, hh = h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
    for i in range(64):
        s1 = f.bxor(rotr(f, m, e, 6), f.bxor(rotr(f, m, e, 11), rotr(f, m, e, 25)))
        ch = f.bxor(f.band(e, fff), f.band(f.bnot(e), g))
        t1 = f.iadd(f.iadd(f.iadd(hh, s1), f.iadd(ch, m.const_u32(K[i]))), ww[i])
        s0 = f.bxor(rotr(f, m, a, 2), f.bxor(rotr(f, m, a, 13), rotr(f, m, a, 22)))
        maj = f.bxor(f.band(a, b), f.bxor(f.band(a, c), f.band(b, c)))
        t2 = f.iadd(s0, maj)
        hh, g, fff = g, fff, e
        e = f.iadd(d, t1)
        d, c, b, a = c, b, a, f.iadd(t1, t2)
    return [f.iadd(h[j], v) for j, v in enumerate([a, b, c, d, e, fff, g, hh])]


def pack(f, m, parts):
    """parts: [(value id, shift)] -> OR the shifted values, or 0."""
    u = m.uint()
    if not parts:
        return m.const_u32(0)
    acc = None
    for val, shift in parts:
        if isinstance(val, int):
            val = m.const_u32(val)
        term = val if shift == 0 else f.shl(val, m.const_u32(shift))
        acc = term if acc is None else f.bor(acc, term)
    return acc


def leading_zero_ok(m, f, glsl, words, need):
    """Branch-free 'top `need` bits of words[] are zero', per 32-bit word."""
    u = m.uint()
    ok = m.const_bool(True)
    rem = need
    for w in words:
        r32 = f.umin(glsl, rem, m.const_u32(32))
        s = f.isub(m.const_u32(32), r32)
        s = f.umin(glsl, f.umax(glsl, s, m.const_u32(1)), m.const_u32(31))
        shifted = f.shr(w, s)
        c1 = f.land(f.uge(rem, m.const_u32(32)), f.ieq(w, m.const_u32(0)))
        c2 = f.land(f.land(f.ugt(rem, m.const_u32(0)), f.ult(rem, m.const_u32(32))),
                    f.ieq(shifted, m.const_u32(0)))
        c3 = f.ieq(rem, m.const_u32(0))
        ok = f.land(ok, f.lor(c1, f.lor(c2, c3)))
        rem = f.isub(rem, f.umin(glsl, rem, m.const_u32(32)))
    return ok, rem


def build():
    m = spvasm.Module()
    m.capability("Shader")
    u = m.uint()
    uvec3 = m.uvec(3)
    void = m.void()
    bool = m.bool()

    arr8 = m.array(u, 8)
    params_t = m.struct([arr8, u, u, u, u, u, u, u])
    m.decorate(params_t, "Block")
    for i, off in enumerate([0, 32, 36, 40, 44, 48, 52, 56]):
        m.member_decorate(params_t, i, "Offset", off)

    inner8 = m.array(u, 8)
    hashes_t = m.array(inner8, 8, stride=32)
    res_t = m.struct([u, u, u, u, inner8, hashes_t])
    m.decorate(res_t, "Block")
    for i, off in enumerate([0, 4, 8, 12, 16, 48]):
        m.member_decorate(res_t, i, "Offset", off)

    ss_params_p = m.ptr("StorageBuffer", params_t)
    ss_res_p = m.ptr("StorageBuffer", res_t)
    ss_u_p = m.ptr("StorageBuffer", u)
    in_uvec3_p = m.ptr("Input", uvec3)

    g_params = m.global_var(ss_params_p, "StorageBuffer")
    g_res = m.global_var(ss_res_p, "StorageBuffer")
    g_gid = m.global_var(in_uvec3_p, "Input")
    m.decorate(g_params, "DescriptorSet", 0)
    m.decorate(g_params, "Binding", 0)
    m.decorate(g_res, "DescriptorSet", 0)
    m.decorate(g_res, "Binding", 1)
    m.decorate(g_gid, "BuiltIn", "GlobalInvocationId")

    f = m.function(void, [], "main")
    m.entry_point(f.id, "main", [g_gid])
    m.execution_mode(f.id, "LocalSize", 64, 1, 1)
    f.label()

    def member_ptr(struct_var, struct_type, index, ptr_type):
        return f.access_chain(ptr_type, struct_var, m.const_u32(index))

    # ---- parameters ------------------------------------------------------
    gid3 = f.load(g_gid, uvec3)
    gid = f.op("OpCompositeExtract", u, gid3, 0)
    p_base = member_ptr(g_params, params_t, 6, ss_u_p)
    base_nonce = f.load(p_base, u)
    nonce = f.iadd(base_nonce, gid)

    p_mode = member_ptr(g_params, params_t, 2, ss_u_p)
    mode = f.load(p_mode, u)
    p_prefix = member_ptr(g_params, params_t, 1, ss_u_p)
    prefix_len = f.load(p_prefix, u)

    # ---- message words ---------------------------------------------------
    entry = f.current
    is_dec = f.ieq(mode, m.const_u32(0))
    outer_merge = m.new_id("L")
    dec = m.new_id("L")
    fixed = m.new_id("L")
    f.selection_merge(outer_merge)
    f.branch_cond(is_dec, dec, fixed)

    # mode 1: fixed four-byte nonce
    f.label_at(fixed)
    p_use_le = member_ptr(g_params, params_t, 3, ss_u_p)
    use_le = f.load(p_use_le, u)
    b0 = f.band(nonce, m.const_u32(0xFF))
    b1 = f.band(f.shr(nonce, m.const_u32(8)), m.const_u32(0xFF))
    b2 = f.band(f.shr(nonce, m.const_u32(16)), m.const_u32(0xFF))
    b3 = f.band(f.shr(nonce, m.const_u32(24)), m.const_u32(0xFF))
    be = f.bor(f.bor(f.shl(b0, m.const_u32(24)), f.shl(b1, m.const_u32(16))),
               f.bor(f.shl(b2, m.const_u32(8)), b3))
    w0_fixed = f.op("OpSelect", u, f.ieq(use_le, m.const_u32(1)), be, nonce)
    w1_fixed = m.const_u32(0x80000000)
    w2_fixed = m.const_u32(0)
    len_fixed = f.iadd(prefix_len, m.const_u32(4))
    f.branch(outer_merge)

    # mode 0: decimal nonce, most significant digit first
    f.label_at(dec)
    digits = []
    q = nonce
    for _ in range(10):
        digits.append(f.op("OpUMod", u, q, m.const_u32(10)))
        q = f.op("OpUDiv", u, q, m.const_u32(10))
    n = [f.iadd(d, m.const_u32(48)) for d in digits]

    # digit count: one OpSelect per threshold, no branch tree
    d_count = m.const_u32(1)
    for k in range(2, 11):
        threshold = 10 ** (k - 1)
        d_count = f.op("OpSelect", u, f.uge(nonce, m.const_u32(threshold)),
                       m.const_u32(k), d_count)

    # w0..w2 and message length for each digit count.  n[i] is digit i from the
    # least significant end, so d digits use n[d-1] down to n[0].
    layouts = {
        1: [(n[0], 24), (0x80, 16)],
        2: [(n[1], 24), (n[0], 16), (0x80, 8)],
        3: [(n[2], 24), (n[1], 16), (n[0], 8), (0x80, 0)],
        4: [(n[3], 24), (n[2], 16), (n[1], 8), (n[0], 0)],
        5: [(n[4], 24), (n[3], 16), (n[2], 8), (n[1], 0)],
        6: [(n[5], 24), (n[4], 16), (n[3], 8), (n[2], 0)],
        7: [(n[6], 24), (n[5], 16), (n[4], 8), (n[3], 0)],
        8: [(n[7], 24), (n[6], 16), (n[5], 8), (n[4], 0)],
        9: [(n[8], 24), (n[7], 16), (n[6], 8), (n[5], 0)],
        10: [(n[9], 24), (n[8], 16), (n[7], 8), (n[6], 0)],
    }
    second = {
        1: [], 2: [], 3: [],
        4: [(0x80, 24)],
        5: [(n[0], 24), (0x80, 16)],
        6: [(n[1], 24), (n[0], 16), (0x80, 8)],
        7: [(n[2], 24), (n[1], 16), (n[0], 8), (0x80, 0)],
        8: [(n[3], 24), (n[2], 16), (n[1], 8), (n[0], 0)],
        9: [(n[4], 24), (n[3], 16), (n[2], 8), (n[1], 0)],
        10: [(n[5], 24), (n[4], 16), (n[3], 8), (n[2], 0)],
    }
    third = {
        1: [], 2: [], 3: [], 4: [], 5: [], 6: [], 7: [],
        8: [(0x80, 24)],
        9: [(n[0], 24), (0x80, 16)],
        10: [(n[1], 24), (n[0], 16), (0x80, 8)],
    }

    sw_merge = m.new_id("L")
    f.selection_merge(sw_merge)
    cases = []
    case_vals = {}
    for d in range(1, 11):
        lab = m.new_id("L")
        cases.append((d, lab))
        case_vals[d] = lab
    f.switch(d_count, case_vals[1], cases[1:])
    phis = {1: [], 2: [], 3: [], 4: []}
    for d in range(1, 11):
        f.label_at(case_vals[d])
        w0 = pack(f, m, layouts[d])
        w1 = pack(f, m, second[d])
        w2 = pack(f, m, third[d])
        ln = f.iadd(prefix_len, m.const_u32(d))
        f.branch(sw_merge)
        phis[1].append((w0, case_vals[d]))
        phis[2].append((w1, case_vals[d]))
        phis[3].append((w2, case_vals[d]))
        phis[4].append((ln, case_vals[d]))
    f.label_at(sw_merge)
    w0_dec = f.phi(u, phis[1])
    w1_dec = f.phi(u, phis[2])
    w2_dec = f.phi(u, phis[3])
    len_dec = f.phi(u, phis[4])
    f.branch(outer_merge)

    f.label_at(outer_merge)
    w0 = f.phi(u, [(w0_dec, sw_merge), (w0_fixed, fixed)])
    w1 = f.phi(u, [(w1_dec, sw_merge), (w1_fixed, fixed)])
    w2 = f.phi(u, [(w2_dec, sw_merge), (w2_fixed, fixed)])
    msglen = f.phi(u, [(len_dec, sw_merge), (len_fixed, fixed)])
    _ = entry

    # ---- midstate and compression ---------------------------------------
    h = []
    for i in range(8):
        p = f.access_chain(ss_u_p, g_params, m.const_u32(0), m.const_u32(i))
        h.append(f.load(p, u))

    zero = m.const_u32(0)
    w = [w0, w1, w2] + [zero] * 12
    w.append(f.shl(msglen, m.const_u32(3)))
    h = sha256_block(m, f, h, w)

    # ---- digest test -----------------------------------------------------
    p_diff = member_ptr(g_params, params_t, 4, ss_u_p)
    diff = f.load(p_diff, u)
    p_bits = member_ptr(g_params, params_t, 5, ss_u_p)
    check_bits = f.load(p_bits, u)
    need = f.op("OpSelect", u, f.ieq(check_bits, m.const_u32(1)), diff,
                f.shl(diff, m.const_u32(2)))
    ok, _rem = leading_zero_ok(m, f, m.extinst_import(), h, need)

    # ---- append result ---------------------------------------------------
    res_merge = m.new_id("L")
    hit = m.new_id("L")
    skip = m.new_id("L")
    f.selection_merge(res_merge)
    f.branch_cond(ok, hit, skip)

    f.label_at(hit)
    rcount_p = f.access_chain(ss_u_p, g_res, m.const_u32(0))
    one = m.const_u32(1)
    dev = m.const_u32(1)     # Device scope, as glslang emits for atomicAdd
    relaxed = m.const_u32(0)
    slot = f.op("OpAtomicIAdd", u, rcount_p, dev, relaxed, one)

    store_merge = m.new_id("L")
    do_store = m.new_id("L")
    no_store = m.new_id("L")
    store_cond = f.ult(slot, m.const_u32(8))
    f.selection_merge(store_merge)
    f.branch_cond(store_cond, do_store, no_store)

    f.label_at(do_store)
    nonce_p = f.access_chain(ss_u_p, g_res, m.const_u32(4), slot)
    f.store(nonce_p, nonce)
    for i in range(8):
        hp = f.access_chain(ss_u_p, g_res, m.const_u32(5), slot, m.const_u32(i))
        f.store(hp, h[i])
    f.branch(store_merge)

    f.label_at(no_store)
    f.branch(store_merge)

    f.label_at(store_merge)
    f.branch(res_merge)

    f.label_at(skip)
    f.branch(res_merge)

    f.label_at(res_merge)
    f.ret()

    return m.render()


def main():
    root = Path(__file__).resolve().parents[2]
    out = root / "src" / "vulkan" / "spvasm" / "sha256_comp.spvasm"
    text = build()
    out.write_text(text)
    print(f"wrote {out} ({len(text.splitlines())} lines, "
          f"{len(text.encode())} bytes)")


if __name__ == "__main__":
    main()

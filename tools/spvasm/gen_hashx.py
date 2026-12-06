#!/usr/bin/env python3
"""Generate src/vulkan/spvasm/hashx_comp.spvasm (raw SPIR-V assembly).

HashX is a SipHash-derived digest over a 64-bit register file, with an
interpreter for the generated program in between.  glslang compiles the
if/else-if opcode chain into a branch tree and emits a 64-bit add as
add/compare/select/add.  This version changes the parts that matter:

  * OpSwitch dispatches the eleven opcodes (one indirect selection instead of
    a linear compare chain);
  * 64-bit add/sub use OpIAddCarry / OpISubBorrow instead of the compare and
    select carry idiom, and 64-bit multiply-high uses OpUMulExtended;
  * dynamic 64-bit shifts are branch-free with shift amounts masked to 0..31,
    so no path executes a shift by 64 (undefined in SPIR-V);
  * the SipHash rounds and the digest's leading-zero test stay in SSA, and the
    register file is the only local array.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spvasm  # noqa: E402
from gen_sha256 import leading_zero_ok  # noqa: E402

ZERO32 = 0


def pair_type(m):
    return m.struct([m.uint(), m.uint()])


def build():
    m = spvasm.Module()
    m.capability("Shader")
    u = m.uint()
    uvec3 = m.uvec(3)
    uvec4 = m.uvec(4)
    uvec2 = m.uvec(2)
    void = m.void()
    boolean = m.bool()
    pair_t = pair_type(m)
    glsl = m.extinst_import()

    def ex(value, index, ty=u):
        return f0.op("OpCompositeExtract", ty, value, index)

    def zero():
        return (m.const_u32(0), m.const_u32(0))

    def add64(a, b):
        carry = f0.op("OpIAddCarry", pair_t, a[0], b[0])
        lo = ex(carry, 0)
        c = ex(carry, 1)
        hi = f0.iadd(f0.iadd(a[1], b[1]), c)
        return (lo, hi)

    def sub64(a, b):
        borrow = f0.op("OpISubBorrow", pair_t, a[0], b[0])
        lo = ex(borrow, 0)
        br = ex(borrow, 1)
        hi = f0.isub(f0.isub(a[1], b[1]), br)
        return (lo, hi)

    def xor64(a, b):
        return (f0.bxor(a[0], b[0]), f0.bxor(a[1], b[1]))

    def and64(a, b):
        return (f0.band(a[0], b[0]), f0.band(a[1], b[1]))

    def select64(cond, a, b):
        return (f0.select(cond, a[0], b[0]), f0.select(cond, a[1], b[1]))

    def rotl64(a, n):
        if n == 0:
            return a
        if n == 32:
            return (a[1], a[0])
        return (f0.bor(f0.shl(a[0], m.const_u32(n)), f0.shr(a[1], m.const_u32(32 - n))),
                f0.bor(f0.shl(a[1], m.const_u32(n)), f0.shr(a[0], m.const_u32(32 - n))))

    def shr_safe(x, amount):
        """64->32 shift of one word by an amount in 1..32 (32 means zero)."""
        v = f0.shr(x, f0.band(amount, m.const_u32(31)))
        return f0.select(f0.ieq(amount, m.const_u32(32)), m.const_u32(0), v)

    def rotl64_dyn(a, n):
        # rotl(n) = (x << n) | (x >> (64-n)), written per 32-bit word with
        # both the narrow (n<32) and wide (n>=32) placements, then selected;
        # n==0 returns x.  No shift amount is ever >= 32.
        mm = f0.band(n, m.const_u32(31))
        s32 = f0.band(f0.isub(n, m.const_u32(32)), m.const_u32(31))
        amt_n = f0.isub(m.const_u32(32), n)
        amt_w = f0.isub(m.const_u32(32), s32)
        lo_n = f0.bor(f0.shl(a[0], mm), shr_safe(a[1], amt_n))
        hi_n = f0.bor(f0.shl(a[1], mm), shr_safe(a[0], amt_n))
        lo_w = f0.bor(f0.shl(a[1], s32), shr_safe(a[0], amt_w))
        hi_w = f0.bor(f0.shl(a[0], s32), shr_safe(a[1], amt_w))
        wide = f0.uge(n, m.const_u32(32))
        lo = f0.select(wide, lo_w, lo_n)
        hi = f0.select(wide, hi_w, hi_n)
        return select64(f0.ieq(n, m.const_u32(0)), a, (lo, hi))

    def shiftl64_dyn(a, n):
        mm = f0.band(n, m.const_u32(31))
        lo = f0.shl(a[0], mm)
        hi_a = f0.shl(a[0], f0.band(f0.isub(n, m.const_u32(32)), m.const_u32(31)))
        hi_b = f0.bor(f0.shl(a[1], mm),
                      f0.shr(a[0], f0.band(f0.isub(m.const_u32(32), n), m.const_u32(31))))
        wide = f0.uge(n, m.const_u32(32))
        lo = f0.select(wide, m.const_u32(0), lo)
        hi = f0.select(wide, hi_a, hi_b)
        return select64(f0.ieq(n, m.const_u32(0)), a, (lo, hi))

    def umul32(x, y):
        p = f0.op("OpUMulExtended", pair_t, x, y)
        return (ex(p, 0), ex(p, 1))  # member 0 low, member 1 high

    def umulh64(a, b):
        # ((uint128)a * b) >> 64, from four 32x32 products:
        #   mid  = (p0 >> 32) + (p1 & mask) + (p2 & mask)
        #   high = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32)
        z = m.const_u32(0)
        al, ah = a
        bl, bh = b
        p0 = umul32(al, bl)
        p1 = umul32(al, bh)
        p2 = umul32(ah, bl)
        p3 = umul32(ah, bh)
        mid = add64(add64((p0[1], z), (p1[0], z)), (p2[0], z))
        return add64(add64(p3, (p1[1], z)), add64((p2[1], z), (mid[1], z)))

    def signbit(x):
        return f0.ine(f0.band(x, m.const_u32(0x80000000)), m.const_u32(0))

    def smulh64(a, b):
        h = umulh64(a, b)
        h = select64(signbit(a[1]), sub64(h, b), h)
        h = select64(signbit(b[1]), sub64(h, a), h)
        return h

    def mul64(a, b):
        p = f0.op("OpUMulExtended", pair_t, a[0], b[0])
        lo = ex(p, 0)
        h = ex(p, 1)
        hi = f0.iadd(f0.iadd(f0.imul(a[0], b[1]), f0.imul(a[1], b[0])), h)
        return (lo, hi)

    def sipround(v):
        v[0] = add64(v[0], v[1])
        v[2] = add64(v[2], v[3])
        v[1] = rotl64(v[1], 13)
        v[3] = rotl64(v[3], 16)
        v[1] = xor64(v[1], v[0])
        v[3] = xor64(v[3], v[2])
        v[0] = rotl64(v[0], 32)
        v[2] = add64(v[2], v[1])
        v[0] = add64(v[0], v[3])
        v[1] = rotl64(v[1], 17)
        v[3] = rotl64(v[3], 21)
        v[1] = xor64(v[1], v[2])
        v[3] = xor64(v[3], v[0])
        v[2] = rotl64(v[2], 32)

    # ---- interface -------------------------------------------------------
    arr8 = m.array(u, 8)
    params_t = m.struct([u, u, u, u, arr8])
    m.decorate(params_t, "Block")
    for i, off in enumerate([0, 4, 8, 12, 16]):
        m.member_decorate(params_t, i, "Offset", off)

    rt_uvec4 = m.runtime_array(uvec4, stride=16)
    prog_t = m.struct([rt_uvec4])
    m.decorate(prog_t, "Block")
    m.member_decorate(prog_t, 0, "Offset", 0)

    inner8 = m.array(u, 8)
    hashes_t = m.array(inner8, 8, stride=32)
    res_t = m.struct([u, u, u, u, inner8, hashes_t])
    m.decorate(res_t, "Block")
    for i, off in enumerate([0, 4, 8, 12, 16, 48]):
        m.member_decorate(res_t, i, "Offset", off)

    ss_params_p = m.ptr("StorageBuffer", params_t)
    ss_prog_p = m.ptr("StorageBuffer", prog_t)
    ss_res_p = m.ptr("StorageBuffer", res_t)
    ss_u_p = m.ptr("StorageBuffer", u)
    ss_uvec4_p = m.ptr("StorageBuffer", uvec4)
    in_uvec3_p = m.ptr("Input", uvec3)
    fn_u_p = m.ptr("Function", u)
    fn_uvec2_p = m.ptr("Function", uvec2)
    fn_arr2_p = m.ptr("Function", m.array(uvec2, 8, stride=8))

    g_params = m.global_var(ss_params_p, "StorageBuffer")
    g_prog = m.global_var(ss_prog_p, "StorageBuffer")
    g_res = m.global_var(ss_res_p, "StorageBuffer")
    g_gid = m.global_var(in_uvec3_p, "Input")
    for g, binding in ((g_params, 0), (g_prog, 1), (g_res, 2)):
        m.decorate(g, "DescriptorSet", 0)
        m.decorate(g, "Binding", binding)
    m.decorate(g_gid, "BuiltIn", "GlobalInvocationId")

    f0 = m.function(void, [], "main")
    m.entry_point(f0.id, "main", [g_gid])
    m.execution_mode(f0.id, "LocalSize", 256, 1, 1)
    f0.label()

    # Function-scope variables live in the entry block.
    rvar = m.new_id("v")
    f0.inst(f"{rvar} = OpVariable {fn_arr2_p} Function")
    i_var = m.new_id("v")
    f0.inst(f"{i_var} = OpVariable {fn_u_p} Function")
    res_var = m.new_id("v")
    f0.inst(f"{res_var} = OpVariable {fn_u_p} Function")
    tgt_var = m.new_id("v")
    f0.inst(f"{tgt_var} = OpVariable {fn_u_p} Function")
    be_var = m.new_id("v")
    f0.inst(f"{be_var} = OpVariable {m.ptr('Function', boolean)} Function")
    f0.store(i_var, m.const_u32(0))
    f0.store(res_var, m.const_u32(0))
    f0.store(tgt_var, m.const_u32(0))
    f0.store(be_var, m.const_bool(True))

    def member(index, ty=ss_u_p):
        return f0.access_chain(ty, g_params, m.const_u32(index))

    gid3 = f0.load(g_gid, uvec3)
    gid = ex(gid3, 0)
    count = f0.load(member(3), u)
    cont = m.new_id("L")
    exit_ = m.new_id("L")
    done = f0.uge(gid, count)
    f0.selection_merge(cont)
    f0.branch_cond(done, exit_, cont)
    f0.label_at(exit_)
    f0.ret()
    f0.label_at(cont)

    nonce = f0.iadd(f0.load(member(2), u), gid)

    # ---- SipHash prologue ------------------------------------------------
    k = [f0.load(f0.access_chain(ss_u_p, g_params, m.const_u32(4), m.const_u32(i)), u)
         for i in range(8)]
    kp = [(k[0], k[1]), (k[2], k[3]), (k[4], k[5]), (k[6], k[7])]
    v = list(kp)
    nn = (nonce, m.const_u32(0))
    v[1] = xor64(v[1], (m.const_u32(0xEE), m.const_u32(0)))
    v[3] = xor64(v[3], nn)
    sipround(v)
    sipround(v)
    v[0] = xor64(v[0], nn)
    v[2] = xor64(v[2], (m.const_u32(0xEE), m.const_u32(0)))
    sipround(v)
    sipround(v)
    sipround(v)
    sipround(v)
    base_state = list(v)
    v[1] = xor64(v[1], (m.const_u32(0xDD), m.const_u32(0)))
    sipround(v)
    sipround(v)
    sipround(v)
    sipround(v)

    regs = [base_state[0], base_state[1], base_state[2], base_state[3],
            v[0], v[1], v[2], v[3]]
    for i, reg in enumerate(regs):
        ptr = f0.access_chain(fn_uvec2_p, rvar, m.const_u32(i))
        val = f0.op("OpCompositeConstruct", uvec2, reg[0], reg[1])
        f0.store(ptr, val)

    def rload(index):
        ptr = f0.access_chain(fn_uvec2_p, rvar, index)
        val = f0.load(ptr, uvec2)
        return (ex(val, 0), ex(val, 1))

    def rstore(index, reg):
        ptr = f0.access_chain(fn_uvec2_p, rvar, index)
        f0.store(ptr, f0.op("OpCompositeConstruct", uvec2, reg[0], reg[1]))

    # ---- interpreter -----------------------------------------------------
    code_size = f0.load(member(0), u)
    header = m.new_id("L")
    body = m.new_id("L")
    work = m.new_id("L")
    merge = m.new_id("L")
    sw_merge = m.new_id("L")
    loop_cont = m.new_id("L")

    f0.branch(header)
    f0.label_at(header)
    f0.loop_merge(merge, loop_cont)
    f0.branch(body)

    f0.label_at(body)
    i = f0.load(i_var, u)
    cond = f0.ult(i, code_size)
    f0.branch_cond(cond, work, merge)

    f0.label_at(work)
    instr = f0.load(f0.access_chain(ss_uvec4_p, g_prog, m.const_u32(0), i), uvec4)
    o = ex(instr, 0)
    dst = ex(instr, 1)
    src = ex(instr, 2)
    imm = ex(instr, 3)
    result = f0.load(res_var, u)
    target = f0.load(tgt_var, u)
    be = f0.load(be_var, boolean)

    cases = {k: m.new_id("L") for k in range(11)}
    dflt = m.new_id("L")
    # each case pushes (result, target, be, i) to the merge block
    f0.selection_merge(sw_merge)
    f0.switch(o, dflt, [(k, cases[k]) for k in range(11)])

    incs = []

    def finish(res, tgt, bev, inext):
        # the switch sits inside `while (i < code_size)`; i++ is unconditional
        incs.append((res, tgt, bev, f0.iadd(inext, m.const_u32(1)), f0.current))
        f0.branch(sw_merge)

    for k in range(11):
        f0.label_at(cases[k])
        if k in (0, 1):
            a = rload(dst)
            b = rload(src)
            h = umulh64(a, b) if k == 0 else smulh64(a, b)
            rstore(dst, h)
            finish(h[0], target, be, i)
        elif k == 2:
            rstore(dst, mul64(rload(dst), rload(src)))
            finish(result, target, be, i)
        elif k == 3:
            rstore(dst, sub64(rload(dst), rload(src)))
            finish(result, target, be, i)
        elif k == 4:
            rstore(dst, xor64(rload(dst), rload(src)))
            finish(result, target, be, i)
        elif k == 5:
            amount = f0.band(imm, m.const_u32(63))
            shifted = shiftl64_dyn(rload(src), amount)
            rstore(dst, add64(rload(dst), shifted))
            finish(result, target, be, i)
        elif k == 6:
            amount = f0.band(imm, m.const_u32(63))
            amount = f0.band(f0.isub(m.const_u32(64), amount), m.const_u32(63))
            rstore(dst, rotl64_dyn(rload(dst), amount))
            finish(result, target, be, i)
        elif k in (7, 8):
            sext = f0.select(f0.ine(f0.band(imm, m.const_u32(0x80000000)), m.const_u32(0)),
                             m.const_u32(0xFFFFFFFF), m.const_u32(0))
            imm64 = (imm, sext)
            if k == 7:
                rstore(dst, add64(rload(dst), imm64))
            else:
                rstore(dst, xor64(rload(dst), imm64))
            finish(result, target, be, i)
        elif k == 9:
            finish(result, i, be, i)
        else:
            hit = f0.land(be, f0.ieq(f0.band(result, imm), m.const_u32(0)))
            inext = f0.select(hit, target, i)
            be_next = f0.op("OpSelect", boolean, hit, m.const_bool(False), be)
            finish(result, target, be_next, inext)
    f0.label_at(dflt)
    finish(result, target, be, i)

    f0.label_at(sw_merge)
    res_p = f0.phi(u, [(x[0], x[4]) for x in incs])
    tgt_p = f0.phi(u, [(x[1], x[4]) for x in incs])
    be_p = f0.phi(boolean, [(x[2], x[4]) for x in incs])
    i_p = f0.phi(u, [(x[3], x[4]) for x in incs])
    f0.store(res_var, res_p)
    f0.store(tgt_var, tgt_p)
    f0.store(be_var, be_p)
    f0.store(i_var, i_p)
    f0.branch(loop_cont)

    f0.label_at(loop_cont)
    f0.branch(header)

    f0.label_at(merge)

    # ---- SipHash epilogue ------------------------------------------------
    r0 = add64(rload(m.const_u32(0)), kp[0])
    r1 = add64(rload(m.const_u32(1)), kp[1])
    r6 = add64(rload(m.const_u32(6)), kp[2])
    r7 = add64(rload(m.const_u32(7)), kp[3])
    rstore(m.const_u32(0), r0)
    rstore(m.const_u32(1), r1)
    rstore(m.const_u32(6), r6)
    rstore(m.const_u32(7), r7)

    v = [rload(m.const_u32(i)) for i in range(4)]
    sipround(v)
    for q in range(4):
        rstore(m.const_u32(q), v[q])
    v = [rload(m.const_u32(4 + i)) for i in range(4)]
    sipround(v)
    for q in range(4):
        rstore(m.const_u32(4 + q), v[q])

    w = [xor64(rload(m.const_u32(q)), rload(m.const_u32(4 + q))) for q in range(4)]

    def bswap(x):
        b0 = f0.band(x, m.const_u32(0xFF))
        b1 = f0.band(f0.shr(x, m.const_u32(8)), m.const_u32(0xFF))
        b2 = f0.band(f0.shr(x, m.const_u32(16)), m.const_u32(0xFF))
        b3 = f0.band(f0.shr(x, m.const_u32(24)), m.const_u32(0xFF))
        return f0.bor(f0.bor(f0.shl(b0, m.const_u32(24)), f0.shl(b1, m.const_u32(16))),
                      f0.bor(f0.shl(b2, m.const_u32(8)), b3))

    dg = []
    for q in range(4):
        dg.append(bswap(w[q][0]))
        dg.append(bswap(w[q][1]))

    diff = f0.load(member(1), u)
    ok, _ = leading_zero_ok(m, f0, glsl, dg, diff)

    res_merge = m.new_id("L")
    hit_l = m.new_id("L")
    skip_l = m.new_id("L")
    f0.selection_merge(res_merge)
    f0.branch_cond(ok, hit_l, skip_l)
    f0.label_at(hit_l)
    rcount = f0.access_chain(ss_u_p, g_res, m.const_u32(0))
    slot = f0.op("OpAtomicIAdd", u, rcount, m.const_u32(1), m.const_u32(0),
                 m.const_u32(1))
    sm = m.new_id("L")
    do_store = m.new_id("L")
    no_store = m.new_id("L")
    in_range = f0.ult(slot, m.const_u32(8))
    f0.selection_merge(sm)
    f0.branch_cond(in_range, do_store, no_store)
    f0.label_at(do_store)
    f0.store(f0.access_chain(ss_u_p, g_res, m.const_u32(4), slot), nonce)
    for i in range(8):
        f0.store(f0.access_chain(ss_u_p, g_res, m.const_u32(5), slot,
                                 m.const_u32(i)), dg[i])
    f0.branch(sm)
    f0.label_at(no_store)
    f0.branch(sm)
    f0.label_at(sm)
    f0.branch(res_merge)
    f0.label_at(skip_l)
    f0.branch(res_merge)
    f0.label_at(res_merge)
    f0.ret()

    return m.render()


def main():
    root = Path(__file__).resolve().parents[2]
    out = root / "src" / "vulkan" / "spvasm" / "hashx.spvasm"
    text = build()
    out.write_text(text)
    print(f"wrote {out} ({len(text.splitlines())} lines, "
          f"{len(text.encode())} bytes)")


if __name__ == "__main__":
    main()

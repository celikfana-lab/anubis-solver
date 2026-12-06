#!/usr/bin/env python3
"""Generate src/vulkan/spvasm/argon2id.spvasm (raw SPIR-V assembly).

Cooperative Argon2id: one workgroup per candidate, 32 work-items over a 1 KiB
block in shared memory, the 19 MiB matrix in an SSBO, and the final BLAKE2b tag
computed by thread 0.

What changes from the glslang output:

  * all helper functions are inlined except fill_block/next_addresses, which
    stay real functions so the 96-call BLAKE2b compressor is not duplicated at
    five call sites; the inlined bodies keep values in SSA instead of glslang's
    load/store locals;
  * 64-bit add/sub use OpIAddCarry/OpISubBorrow (carry in the same instruction)
    rather than add + unsigned compare + select + add;
  * rotr64 has a constant rotation at every call site, so the runtime shift
    ladder in the GLSL source disappears (32 is a swap, the others are one
    shift/shift/or pair);
  * the BLAKE2b message loads are done with 32-bit words at a known offset
    instead of glslang's byte-at-a-time tag_byte function;
  * the shared-memory barriers are emitted once as OpControlBarrier +
    OpMemoryBarrier with explicit scopes/semantics, not as two GLSL builtins
    that each produce a barrier;
  * the difficulty test is the same branch-free per-word mask test as in the
    SHA-256 kernel, over byteswapped digest words.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spvasm  # noqa: E402
from gen_sha256 import leading_zero_ok  # noqa: E402

# uvec2(lo, hi) constants, exactly as the GLSL source spells them.
IV = [
    (0xF3BCC908, 0x6A09E667), (0x84CAA73B, 0xBB67AE85),
    (0xFE94F82B, 0x3C6EF372), (0x5F1D36F1, 0xA54FF53A),
    (0xADE682D1, 0x510E527F), (0x2B3E6C1F, 0x9B05688C),
    (0xFB41BD6B, 0x1F83D9AB), (0x137E2179, 0x5BE0CD19),
]

# The 96 BG calls of b2b_compress, in source order: (a,b,c,d) register indices
# and the two message words.  Rounds 11 and 12 reuse the first two schedules.
BG_QUADS = [
    (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
    (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
]
BG_WORDS = [
    (0, 1), (2, 3), (4, 5), (6, 7), (8, 9), (10, 11), (12, 13), (14, 15),
    (14, 10), (4, 8), (9, 15), (13, 6), (1, 12), (0, 2), (11, 7), (5, 3),
    (11, 8), (12, 0), (5, 2), (15, 13), (10, 14), (3, 6), (7, 1), (9, 4),
    (7, 9), (3, 1), (13, 12), (11, 14), (2, 6), (5, 10), (4, 0), (15, 8),
    (9, 0), (5, 7), (2, 4), (10, 15), (14, 1), (11, 12), (6, 8), (3, 13),
    (2, 12), (6, 10), (0, 11), (8, 3), (4, 13), (7, 5), (15, 14), (1, 9),
    (12, 5), (1, 15), (14, 13), (4, 10), (0, 7), (6, 3), (9, 2), (8, 11),
    (13, 11), (7, 14), (12, 1), (3, 9), (5, 0), (15, 4), (8, 6), (2, 10),
    (6, 15), (14, 9), (11, 3), (0, 8), (12, 2), (13, 7), (1, 4), (10, 5),
    (10, 2), (8, 4), (7, 6), (1, 5), (15, 11), (9, 14), (3, 12), (13, 0),
    (0, 1), (2, 3), (4, 5), (6, 7), (8, 9), (10, 11), (12, 13), (14, 15),
    (14, 10), (4, 8), (9, 15), (13, 6), (1, 12), (0, 2), (11, 7), (5, 3),
]


class A2:
    def __init__(self, m):
        self.m = m
        self.u = m.uint()
        self.uvec2 = m.uvec(2)
        self.uvec3 = m.uvec(3)
        self.void = m.void()
        self.bool = m.bool()
        self.pair = m.struct([self.u, self.u])
        self.glsl = m.extinst_import()
        self.f = None

    # ---- module helpers --------------------------------------------------
    def const(self, v):
        return self.m.const_u32(v)

    def ptr_u(self, storage="StorageBuffer"):
        return self.m.ptr(storage, self.u)

    def ex(self, value, index, ty=None):
        return self.f.op("OpCompositeExtract", ty or self.u, value, index)

    def pair_const(self, lo, hi):
        return (self.const(lo), self.const(hi))

    # ---- 64-bit arithmetic ----------------------------------------------
    def add64(self, a, b):
        c = self.f.op("OpIAddCarry", self.pair, a[0], b[0])
        lo = self.ex(c, 0)
        carry = self.ex(c, 1)
        hi = self.f.iadd(self.f.iadd(a[1], b[1]), carry)
        return (lo, hi)

    def sub64(self, a, b):
        c = self.f.op("OpISubBorrow", self.pair, a[0], b[0])
        lo = self.ex(c, 0)
        borrow = self.ex(c, 1)
        hi = self.f.isub(self.f.isub(a[1], b[1]), borrow)
        return (lo, hi)

    def xor64(self, a, b):
        return (self.f.bxor(a[0], b[0]), self.f.bxor(a[1], b[1]))

    def and64(self, a, b):
        return (self.f.band(a[0], b[0]), self.f.band(a[1], b[1]))

    def rotr64(self, a, n):
        f = self.f
        if n == 32:
            return (a[1], a[0])
        if n == 24:
            return (f.bor(f.shr(a[0], self.const(24)), f.shl(a[1], self.const(8))),
                    f.bor(f.shr(a[1], self.const(24)), f.shl(a[0], self.const(8))))
        if n == 16:
            return (f.bor(f.shr(a[0], self.const(16)), f.shl(a[1], self.const(16))),
                    f.bor(f.shr(a[1], self.const(16)), f.shl(a[0], self.const(16))))
        if n == 63:
            return (f.bor(f.shl(a[0], self.const(1)), f.shr(a[1], self.const(31))),
                    f.bor(f.shl(a[1], self.const(1)), f.shr(a[0], self.const(31))))
        raise ValueError(n)

    def umul_hi(self, a, b):
        p = self.f.op("OpUMulExtended", self.pair, a, b)
        return self.ex(p, 1)  # member 0 is low, member 1 is high

    def blamka(self, a, b):
        f = self.f
        p = f.op("OpUMulExtended", self.pair, a[0], b[0])
        lo = self.ex(p, 0)
        msb = self.ex(p, 1)
        lsb = lo
        x = (f.shl(lsb, self.const(1)),
             f.bor(f.shr(lsb, self.const(31)), f.shl(msb, self.const(1))))
        return self.add64(self.add64(a, b), x)

    def ag(self, a, b, c, d):
        f = self.f
        a = self.blamka(a, b)
        d = self.rotr64(self.xor64(d, a), 32)
        c = self.blamka(c, d)
        b = self.rotr64(self.xor64(b, c), 24)
        a = self.blamka(a, b)
        d = self.rotr64(self.xor64(d, a), 16)
        c = self.blamka(c, d)
        b = self.rotr64(self.xor64(b, c), 63)
        return a, b, c, d

    def bswap(self, x):
        f = self.f
        b0 = f.band(x, self.const(0xFF))
        b1 = f.band(f.shr(x, self.const(8)), self.const(0xFF))
        b2 = f.band(f.shr(x, self.const(16)), self.const(0xFF))
        b3 = f.band(f.shr(x, self.const(24)), self.const(0xFF))
        return f.bor(f.bor(f.shl(b0, self.const(24)), f.shl(b1, self.const(16))),
                     f.bor(f.shl(b2, self.const(8)), b3))

    # ---- structured control flow helpers --------------------------------
    def emit_if(self, cond, body):
        f = self.f
        merge = self.m.new_id("L")
        then = self.m.new_id("L")
        f.selection_merge(merge)
        f.branch_cond(cond, then, merge)
        f.label_at(then)
        body()
        f.branch(merge)
        f.label_at(merge)
        return merge

    def counted_loop(self, ivar, start, limit, step, body):
        """for (ivar = start; ivar < limit; ivar += step) { body(ivar) }"""
        f = self.f
        header = self.m.new_id("L")
        cond_block = self.m.new_id("L")
        work = self.m.new_id("L")
        cont = self.m.new_id("L")
        merge = self.m.new_id("L")
        f.store(ivar, start)
        f.branch(header)
        f.label_at(header)
        f.loop_merge(merge, cont)
        f.branch(cond_block)
        f.label_at(cond_block)
        i = f.load(ivar, self.u)
        f.branch_cond(f.ult(i, limit), work, merge)
        f.label_at(work)
        body(i)
        f.branch(cont)
        f.label_at(cont)
        f.store(ivar, f.iadd(f.load(ivar, self.u), step))
        f.branch(header)
        f.label_at(merge)
        return merge

    def barrier_shared(self):
        f = self.f
        f.op_none("OpControlBarrier", self.const(2), self.const(2), self.const(264))
        f.op_none("OpMemoryBarrier", self.const(1), self.const(264))

    def barrier_full(self):
        f = self.f
        f.op_none("OpControlBarrier", self.const(2), self.const(2), self.const(264))
        f.op_none("OpMemoryBarrier", self.const(1), self.const(3400))


def build():
    m = spvasm.Module()
    m.capability("Shader")
    a = A2(m)
    u = a.u

    # ---- interface -------------------------------------------------------
    arr3 = m.array(u, 3)
    params_t = m.struct([u, u, u, u, u, arr3])
    m.decorate(params_t, "Block")
    for i, off in enumerate([0, 4, 8, 12, 16, 20]):
        m.member_decorate(params_t, i, "Offset", off)

    rt_u = m.runtime_array(u, stride=4)
    mem_t = m.struct([rt_u])
    m.decorate(mem_t, "Block")
    m.member_decorate(mem_t, 0, "Offset", 0)

    inner8 = m.array(u, 8)
    hashes_t = m.array(inner8, 8, stride=32)
    res_t = m.struct([u, u, u, u, inner8, hashes_t])
    m.decorate(res_t, "Block")
    for i, off in enumerate([0, 4, 8, 12, 16, 48]):
        m.member_decorate(res_t, i, "Offset", off)

    sR_t = m.array(a.uvec2, 128, stride=None)

    ss_params_p = m.ptr("StorageBuffer", params_t)
    ss_mem_p = m.ptr("StorageBuffer", mem_t)
    ss_init_p = m.ptr("StorageBuffer", mem_t)
    ss_res_p = m.ptr("StorageBuffer", res_t)
    ss_u_p = m.ptr("StorageBuffer", u)
    wg_arr_p = m.ptr("Workgroup", sR_t)
    wg_uvec2_p = m.ptr("Workgroup", a.uvec2)
    fn_u_p = m.ptr("Function", u)
    in_uvec3_p = m.ptr("Input", a.uvec3)

    g_params = m.global_var(ss_params_p, "StorageBuffer")
    g_mem = m.global_var(ss_mem_p, "StorageBuffer")
    g_init = m.global_var(ss_init_p, "StorageBuffer")
    g_res = m.global_var(ss_res_p, "StorageBuffer")
    g_sr = m.global_var(wg_arr_p, "Workgroup")
    g_gid = m.global_var(in_uvec3_p, "Input")
    g_lid = m.global_var(in_uvec3_p, "Input")
    for g, binding in ((g_params, 0), (g_mem, 1), (g_init, 2), (g_res, 3)):
        m.decorate(g, "DescriptorSet", 0)
        m.decorate(g, "Binding", binding)
    m.decorate(g_gid, "BuiltIn", "WorkgroupId")
    m.decorate(g_lid, "BuiltIn", "LocalInvocationId")

    def mem_word(index, var=None):
        """OpLoad a uint from mem[] at a variable word index."""
        var = var or g_mem
        p = f_access.access_chain(ss_u_p, var, m.const_u32(0), index)
        return f_access.load(p, u)

    def mem_store(index, value, var=None):
        var = var or g_mem
        p = f_access.access_chain(ss_u_p, var, m.const_u32(0), index)
        f_access.store(p, value)

    def mem_pair(index):
        return (mem_word(index), mem_word(f_access.iadd(index, m.const_u32(1))))

    def mem_pair_store(index, value):
        mem_store(index, value[0])
        mem_store(f_access.iadd(index, m.const_u32(1)), value[1])

    def srd(index):
        p = f_access.access_chain(wg_uvec2_p, g_sr, index)
        v = f_access.load(p, a.uvec2)
        return (a.ex(v, 0), a.ex(v, 1))

    def swr(index, value):
        p = f_access.access_chain(wg_uvec2_p, g_sr, index)
        v = f_access.op("OpCompositeConstruct", a.uvec2, value[0], value[1])
        f_access.store(p, v)

    # ---- fill_block ------------------------------------------------------
    fb = m.function(a.void, [u, u, u, u, u, u], "fill_block")
    p_dst = fb.add_param(u)
    p_prev = fb.add_param(u)
    p_ref = fb.add_param(u)
    p_xor = fb.add_param(u)
    p_base = fb.add_param(u)
    p_m = fb.add_param(u)
    fb.label()
    a.f = fb
    f_access = fb

    lid3 = fb.load(g_lid, a.uvec3)
    tid = a.ex(lid3, 0)
    g4 = fb.shr(tid, m.const_u32(2))
    gi = fb.band(tid, m.const_u32(3))

    def block_off(blk):
        return fb.imul(fb.iadd(p_base, blk), m.const_u32(256))

    # row1 of the Blake2 sigma schedule is not arithmetic; select by gi.
    row1 = [[0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]]

    def perm_group(ph):
        if ph == 0:
            return [fb.iadd(gi, m.const_u32(4 * j)) for j in range(4)]
        merge = m.new_id("L")
        cases = [m.new_id("L") for _ in range(4)]
        fb.selection_merge(merge)
        fb.switch(gi, cases[0], [(k, cases[k]) for k in range(1, 4)])
        incoming = [[] for _ in range(4)]
        for k in range(4):
            fb.label_at(cases[k])
            for j in range(4):
                incoming[j].append((m.const_u32(row1[k][j]), cases[k]))
            fb.branch(merge)
        fb.label_at(merge)
        return [fb.phi(u, incoming[j]) for j in range(4)]

    def offv(p):
        return fb.iadd(fb.shl(fb.shr(p, m.const_u32(1)), m.const_u32(4)),
                       fb.band(p, m.const_u32(1)))

    # initial sR = prev ^ ref (four strided elements per thread)
    for j in range(4):
        idx = fb.iadd(tid, m.const_u32(32 * j))
        pv = mem_pair(fb.iadd(block_off(p_prev), fb.shl(idx, m.const_u32(1))))
        rv = mem_pair(fb.iadd(block_off(p_ref), fb.shl(idx, m.const_u32(1))))
        swr(idx, a.xor64(pv, rv))
    a.barrier_shared()

    # two phases of the row-wise G pass, then the column-wise pass
    for ph in (0, 1):
        ps = perm_group(ph)
        b0 = fb.imul(g4, m.const_u32(16))
        vals = [srd(fb.iadd(b0, p)) for p in ps]
        vals = list(a.ag(*vals))
        for k in range(4):
            swr(fb.iadd(b0, ps[k]), vals[k])
        a.barrier_shared()

    for ph in (0, 1):
        ps = perm_group(ph)
        b0 = fb.shl(g4, m.const_u32(1))
        idxs = [fb.iadd(b0, offv(p)) for p in ps]
        vals = [srd(i) for i in idxs]
        vals = list(a.ag(*vals))
        for k in range(4):
            swr(idxs[k], vals[k])
        a.barrier_shared()

    # write the new block, optionally XORing the old one (pass >= 1)
    mask = fb.select(fb.ine(p_xor, m.const_u32(0)),
                     m.const_u32(0xFFFFFFFF), m.const_u32(0))
    for j in range(4):
        idx = fb.iadd(tid, m.const_u32(32 * j))
        off = fb.iadd(block_off(p_prev), fb.shl(idx, m.const_u32(1)))
        pv = mem_pair(off)
        off2 = fb.iadd(block_off(p_ref), fb.shl(idx, m.const_u32(1)))
        rv = mem_pair(off2)
        v = a.xor64(a.xor64(srd(idx), pv), rv)
        off3 = fb.iadd(block_off(p_dst), fb.shl(idx, m.const_u32(1)))
        dv = mem_pair(off3)
        v = a.xor64(v, a.and64(dv, (mask, mask)))
        mem_pair_store(off3, v)
    a.barrier_full()
    fb.ret()

    # ---- next_addresses --------------------------------------------------
    na = m.function(a.void, [u, u], "next_addresses")
    n_base = na.add_param(u)
    n_m = na.add_param(u)
    na.label()
    a.f = na
    f_access = na

    o = na.iadd(na.imul(na.iadd(na.iadd(n_base, n_m), m.const_u32(1)),
                        m.const_u32(256)), m.const_u32(12))
    lo = na.iadd(mem_word(o), m.const_u32(1))
    hi = mem_word(na.iadd(o, m.const_u32(1)))
    hi2 = na.select(na.ieq(lo, m.const_u32(0)),
                    na.iadd(hi, m.const_u32(1)), hi)
    mem_store(na.iadd(o, m.const_u32(1)), hi2)
    mem_store(o, lo)
    na.op("OpFunctionCall", a.void, fb.id, na.iadd(n_m, m.const_u32(2)), n_m,
          na.iadd(n_m, m.const_u32(1)), m.const_u32(0), n_base, n_m)
    na.op("OpFunctionCall", a.void, fb.id, na.iadd(n_m, m.const_u32(2)), n_m,
          na.iadd(n_m, m.const_u32(2)), m.const_u32(0), n_base, n_m)
    na.ret()

    # ---- main ------------------------------------------------------------
    main = m.function(a.void, [], "main")
    m.entry_point(main.id, "main", [g_gid, g_lid])
    m.execution_mode(main.id, "LocalSize", 32, 1, 1)
    main.label()
    a.f = main
    f_access = main

    # Function-scope variables: all declared before any other instruction.
    i_var = m.new_id("v")
    main.inst(f"{i_var} = OpVariable {fn_u_p} Function")
    pass_var = m.new_id("v")
    main.inst(f"{pass_var} = OpVariable {fn_u_p} Function")
    slice_var = m.new_id("v")
    main.inst(f"{slice_var} = OpVariable {fn_u_p} Function")

    gid3 = main.load(g_gid, a.uvec3)
    idx = a.ex(gid3, 0)
    lid3 = main.load(g_lid, a.uvec3)
    tid = a.ex(lid3, 0)

    def param(index, ty=ss_u_p):
        return main.access_chain(ty, g_params, m.const_u32(index))

    p_count = main.load(param(3), u)
    gbase = main.imul(idx, main.iadd(main.load(param(0), u), m.const_u32(3)))
    m_blocks = main.load(param(0), u)
    t_passes = main.load(param(1), u)

    # early out
    cont0 = m.new_id("L")
    exit0 = m.new_id("L")
    idx_big = main.uge(idx, p_count)
    main.selection_merge(cont0)
    main.branch_cond(idx_big, exit0, cont0)
    main.label_at(exit0)
    main.ret()
    main.label_at(cont0)

    # copy B0/B1 from initblk
    a.f = main
    f_access = main

    def copy_one(i):
        dst = main.iadd(main.imul(gbase, m.const_u32(256)), i)
        src = main.iadd(main.imul(idx, m.const_u32(512)), i)
        p = main.access_chain(ss_u_p, g_init, m.const_u32(0), src)
        main.store(main.access_chain(ss_u_p, g_mem, m.const_u32(0), dst),
                   main.load(p, u))

    a.counted_loop(i_var, tid, m.const_u32(512), m.const_u32(32), copy_one)

    # zero the address input block (block m)
    zero_base = main.imul(main.iadd(gbase, m_blocks), m.const_u32(256))

    def zero_one(i):
        main.store(main.access_chain(ss_u_p, g_mem, m.const_u32(0),
                                     main.iadd(zero_base, i)), m.const_u32(0))

    a.counted_loop(i_var, tid, m.const_u32(256), m.const_u32(32), zero_one)
    a.barrier_full()

    seg = main.op("OpUDiv", u, m_blocks, m.const_u32(4))


    # The nested-branch pseudo logic is clearer expressed directly here.
    def slice_body2(slice_id):
        pass_v = main.load(pass_var, u)
        first = main.ieq(pass_v, m.const_u32(0))
        di = main.land(first, main.ult(slice_id, m.const_u32(2)))
        start = main.select(main.land(first, main.ieq(slice_id, m.const_u32(0))),
                            m.const_u32(2), m.const_u32(0))
        with_xor = main.select(first, m.const_u32(0), m.const_u32(1))

        def do_di():
            def tid0():
                addr_base = main.imul(main.iadd(main.iadd(gbase, m_blocks),
                                                m.const_u32(1)), m.const_u32(256))
                for k in range(256):
                    main.store(main.access_chain(ss_u_p, g_mem, m.const_u32(0),
                                                 main.iadd(addr_base, m.const_u32(k))),
                               m.const_u32(0))
                words = [(pass_v, m.const_u32(0)),
                         (m.const_u32(0), m.const_u32(0)),
                         (slice_id, m.const_u32(0)),
                         (m_blocks, m.const_u32(0)),
                         (t_passes, m.const_u32(0)),
                         (m.const_u32(2), m.const_u32(0))]
                for k, wv in enumerate(words):
                    off = main.iadd(main.imul(main.iadd(main.iadd(gbase, m_blocks),
                                                        m.const_u32(1)),
                                              m.const_u32(256)),
                                    m.const_u32(2 * k))
                    mem_pair_store(off, wv)

            a.emit_if(main.ieq(tid, m.const_u32(0)), tid0)
            a.barrier_full()
            a.emit_if(main.ieq(start, m.const_u32(2)),
                      lambda: main.op("OpFunctionCall", a.void, na.id, gbase, m_blocks))

        a.emit_if(di, do_di)

        def inner(i):
            curr = main.iadd(main.imul(slice_id, seg), i)
            prev = main.select(main.ieq(curr, m.const_u32(0)),
                               main.isub(m_blocks, m.const_u32(1)),
                               main.isub(curr, m.const_u32(1)))

            # next_addresses refills the address block, so it must run
            # before the data-independent pseudo value is read.
            def maybe_next():
                a.emit_if(main.ieq(main.band(i, m.const_u32(127)), m.const_u32(0)),
                          lambda: main.op("OpFunctionCall", a.void, na.id, gbase,
                                          m_blocks))

            a.emit_if(di, maybe_next)

            # pseudo: in the data-independent path it is the address block;
            # otherwise the first word of the previous block.
            p2_block = main.imul(main.iadd(main.iadd(gbase, m_blocks),
                                           m.const_u32(2)), m.const_u32(256))
            pseudo_di = mem_word(main.iadd(p2_block,
                                           main.shl(main.band(i, m.const_u32(127)),
                                                    m.const_u32(1))))
            pseudo_dd = mem_word(main.imul(main.iadd(gbase, prev), m.const_u32(256)))
            pseudo = main.select(di, pseudo_di, pseudo_dd)

            # ref_area and the reference block index
            ref_area = main.select(
                first,
                main.select(main.ieq(slice_id, m.const_u32(0)),
                            main.isub(i, m.const_u32(1)),
                            main.isub(main.iadd(main.imul(slice_id, seg), i),
                                      m.const_u32(1))),
                main.isub(main.iadd(main.isub(m_blocks, seg), i), m.const_u32(1)))
            rp = a.umul_hi(pseudo, pseudo)
            rp = main.isub(main.isub(ref_area, m.const_u32(1)),
                           a.umul_hi(ref_area, rp))
            start2 = main.select(first, m.const_u32(0),
                                 main.select(main.ieq(slice_id, m.const_u32(3)),
                                             m.const_u32(0),
                                             main.imul(main.iadd(slice_id, m.const_u32(1)),
                                                       seg)))
            ref = main.op("OpUMod", u, main.iadd(start2, rp), m_blocks)

            main.op("OpFunctionCall", a.void, fb.id, curr, prev, ref, with_xor,
                    gbase, m_blocks)

        a.counted_loop(i_var, start, seg, m.const_u32(1), inner)

    def pass_body(_pass):
        main.store(slice_var, m.const_u32(0))

        def slice_loop(_):
            slice_body2(main.load(slice_var, u))

        a.counted_loop(slice_var, m.const_u32(0), m.const_u32(4), m.const_u32(1),
                       slice_loop)

    a.counted_loop(pass_var, m.const_u32(0), t_passes, m.const_u32(1), pass_body)
    a.barrier_full()

    # ---- final tag (thread 0) -------------------------------------------
    def finalize():
        def b2b(h, mm, tt, last):
            v = list(h) + [a.pair_const(lo, hi) for lo, hi in IV]
            v[12] = a.xor64(a.pair_const(*IV[4]), tt)
            v[13] = a.pair_const(*IV[5])
            v[14] = (a.xor64(a.pair_const(*IV[6]),
                             a.pair_const(0xFFFFFFFF, 0xFFFFFFFF))
                     if last else a.pair_const(*IV[6]))
            v[15] = a.pair_const(*IV[7])
            for call in range(96):
                qa, qb, qc, qd = BG_QUADS[call % 8]
                x, y = BG_WORDS[call]
                i0, i1, i2, i3 = v[qa], v[qb], v[qc], v[qd]
                i0 = a.add64(a.add64(i0, i1), mm[x])
                i3 = a.rotr64(a.xor64(i3, i0), 32)
                i2 = a.add64(i2, i3)
                i1 = a.rotr64(a.xor64(i1, i2), 24)
                i0 = a.add64(a.add64(i0, i1), mm[y])
                i3 = a.rotr64(a.xor64(i3, i0), 16)
                i2 = a.add64(i2, i3)
                i1 = a.rotr64(a.xor64(i1, i2), 63)
                v[qa], v[qb], v[qc], v[qd] = i0, i1, i2, i3
            return [a.xor64(h[i], a.xor64(v[i], v[i + 8])) for i in range(8)]

        last_block = main.isub(main.iadd(gbase, m_blocks), m.const_u32(1))
        blk_base = main.imul(last_block, m.const_u32(256))

        h = [a.xor64(a.pair_const(*IV[0]), a.pair_const(0x01010020, 0))]
        h += [a.pair_const(lo, hi) for lo, hi in IV[1:]]

        for b in range(9):
            mm = []
            for k in range(16):
                if b == 0 and k == 0:
                    mm.append((m.const_u32(0x20), mem_word(blk_base)))
                elif b == 8:
                    if k == 0:
                        mm.append((mem_word(main.iadd(blk_base, m.const_u32(255))),
                                   m.const_u32(0)))
                    else:
                        mm.append((m.const_u32(0), m.const_u32(0)))
                else:
                    wi = 32 * b + 2 * k - 1
                    lo = mem_word(main.iadd(blk_base, m.const_u32(wi)))
                    hi = mem_word(main.iadd(blk_base, m.const_u32(wi + 1)))
                    mm.append((lo, hi))
            length = 1028 if b == 8 else (b + 1) * 128
            h = b2b(h, mm, (m.const_u32(length), m.const_u32(0)), b == 8)

        # h0.x, h0.y, h1.x, h1.y, ... in little-endian byte order, checked MSB
        # first within each byte, so byteswapped words give the right order.
        words = []
        for i in range(4):
            words.append(a.bswap(h[i][0]))
            words.append(a.bswap(h[i][1]))

        diff = main.load(param(4), u)
        ok, _ = leading_zero_ok(m, main, a.glsl, words, diff)

        rmerge = m.new_id("L")
        hit = m.new_id("L")
        skip = m.new_id("L")
        main.selection_merge(rmerge)
        main.branch_cond(ok, hit, skip)
        main.label_at(hit)
        rcount = main.access_chain(ss_u_p, g_res, m.const_u32(0))
        slot = main.op("OpAtomicIAdd", u, rcount, m.const_u32(1), m.const_u32(0),
                       m.const_u32(1))
        sm = m.new_id("L")
        do_store = m.new_id("L")
        no_store = m.new_id("L")
        in_range = main.ult(slot, m.const_u32(8))
        main.selection_merge(sm)
        main.branch_cond(in_range, do_store, no_store)
        main.label_at(do_store)
        p_base = main.load(param(2), u)
        main.store(main.access_chain(ss_u_p, g_res, m.const_u32(4), slot),
                   main.iadd(p_base, idx))
        for i in range(8):
            main.store(main.access_chain(ss_u_p, g_res, m.const_u32(5), slot,
                                         m.const_u32(i)), words[i])
        main.branch(sm)
        main.label_at(no_store)
        main.branch(sm)
        main.label_at(sm)
        main.branch(rmerge)
        main.label_at(skip)
        main.branch(rmerge)
        main.label_at(rmerge)

    a.emit_if(main.ieq(tid, m.const_u32(0)), finalize)
    main.ret()

    return m.render()


def main():
    root = Path(__file__).resolve().parents[2]
    out = root / "src" / "vulkan" / "spvasm" / "argon2id.spvasm"
    text = build()
    out.write_text(text)
    print(f"wrote {out} ({len(text.splitlines())} lines, "
          f"{len(text.encode())} bytes)")


if __name__ == "__main__":
    main()

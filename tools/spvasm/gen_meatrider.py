#!/usr/bin/env python3
"""Generate src/vulkan/spvasm/meatrider_comp.spvasm (raw SPIR-V assembly).

The `meatrider` tier hashes an 80-byte Bitcoin header whose bytes 0..63 are a
host-folded midstate and whose bytes 64..79 are `tail` + the candidate nonce.
Two SHA-256 compressions and the display-order digest, all in SSA; the same
tricks as gen_sha256.py apply (full unroll, no local arrays, OpExtInst UMin for
the clamped shift, branch-free leading-zero test).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spvasm  # noqa: E402
from gen_sha256 import leading_zero_ok, sha256_block  # noqa: E402

IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
      0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]


def bswap(f, m, x):
    u = m.uint()
    b0 = f.band(x, m.const_u32(0xFF))
    b1 = f.band(f.shr(x, m.const_u32(8)), m.const_u32(0xFF))
    b2 = f.band(f.shr(x, m.const_u32(16)), m.const_u32(0xFF))
    b3 = f.band(f.shr(x, m.const_u32(24)), m.const_u32(0xFF))
    return f.bor(f.bor(f.shl(b0, m.const_u32(24)), f.shl(b1, m.const_u32(16))),
                 f.bor(f.shl(b2, m.const_u32(8)), b3))


def build():
    m = spvasm.Module()
    m.capability("Shader")
    u = m.uint()
    uvec3 = m.uvec(3)
    void = m.void()

    arr8 = m.array(u, 8)
    arr3 = m.array(u, 3)
    params_t = m.struct([arr8, arr3, u, u, u])
    m.decorate(params_t, "Block")
    for i, off in enumerate([0, 32, 44, 48, 52]):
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

    def member(index, ptr_type=ss_u_p):
        return f.access_chain(ptr_type, g_params, m.const_u32(index))

    gid3 = f.load(g_gid, uvec3)
    gid = f.op("OpCompositeExtract", u, gid3, 0)
    chunk = f.load(member(4), u)
    nonce = f.iadd(f.load(member(3), u), gid)

    # early out for the tail invocations of the last workgroup
    cont = m.new_id("L")
    exit_ = m.new_id("L")
    too_far = f.uge(gid, chunk)
    f.selection_merge(cont)
    f.branch_cond(too_far, exit_, cont)
    f.label_at(exit_)
    f.ret()
    f.label_at(cont)

    def bswap_local(x):
        return bswap(f, m, x)

    # the three tail words, then the nonce; all little-endian on the wire
    tail0 = f.load(f.access_chain(ss_u_p, g_params, m.const_u32(1), m.const_u32(0)), u)
    tail1 = f.load(f.access_chain(ss_u_p, g_params, m.const_u32(1), m.const_u32(1)), u)
    tail2 = f.load(f.access_chain(ss_u_p, g_params, m.const_u32(1), m.const_u32(2)), u)
    w = [
        bswap_local(tail0),
        bswap_local(tail1),
        bswap_local(tail2),
        bswap_local(nonce),
        m.const_u32(0x80000000),
        m.const_u32(0), m.const_u32(0), m.const_u32(0),
        m.const_u32(0), m.const_u32(0), m.const_u32(0), m.const_u32(0),
        m.const_u32(0), m.const_u32(0), m.const_u32(0),
        m.const_u32(0x00000280),
    ]

    h = []
    for i in range(8):
        h.append(f.load(f.access_chain(ss_u_p, g_params, m.const_u32(0), m.const_u32(i)), u))
    h = sha256_block(m, f, h, w)

    # exactly 16 message words: h1 (8), 0x80 (1), six zeros, length (1)
    w2 = [h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7],
          m.const_u32(0x80000000),
          m.const_u32(0), m.const_u32(0), m.const_u32(0),
          m.const_u32(0), m.const_u32(0), m.const_u32(0),
          m.const_u32(0x00000100)]
    h = sha256_block(m, f, [m.const_u32(v) for v in IV], w2)
    dg = [bswap_local(h[7 - i]) for i in range(8)]

    diff = f.load(member(2), u)
    ok, _ = leading_zero_ok(m, f, m.extinst_import(), dg, diff)

    res_merge = m.new_id("L")
    hit = m.new_id("L")
    skip = m.new_id("L")
    f.selection_merge(res_merge)
    f.branch_cond(ok, hit, skip)
    f.label_at(hit)
    rcount_p = f.access_chain(ss_u_p, g_res, m.const_u32(0))
    slot = f.op("OpAtomicIAdd", u, rcount_p, m.const_u32(1), m.const_u32(0),
                m.const_u32(1))
    sm = m.new_id("L")
    do_store = m.new_id("L")
    no_store = m.new_id("L")
    in_range = f.ult(slot, m.const_u32(8))
    f.selection_merge(sm)
    f.branch_cond(in_range, do_store, no_store)
    f.label_at(do_store)
    f.store(f.access_chain(ss_u_p, g_res, m.const_u32(4), slot), nonce)
    for i in range(8):
        f.store(f.access_chain(ss_u_p, g_res, m.const_u32(5), slot, m.const_u32(i)),
                dg[i])
    f.branch(sm)
    f.label_at(no_store)
    f.branch(sm)
    f.label_at(sm)
    f.branch(res_merge)
    f.label_at(skip)
    f.branch(res_merge)
    f.label_at(res_merge)
    f.ret()

    return m.render()


def main():
    root = Path(__file__).resolve().parents[2]
    out = root / "src" / "vulkan" / "spvasm" / "meatrider_comp.spvasm"
    text = build()
    out.write_text(text)
    print(f"wrote {out} ({len(text.splitlines())} lines, "
          f"{len(text.encode())} bytes)")


if __name__ == "__main__":
    main()

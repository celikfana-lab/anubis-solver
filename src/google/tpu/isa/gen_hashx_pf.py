#!/usr/bin/env python3
"""gen_hashx_pf -- HashX -> Pufferfish (pxc) raw-ISA JIT.

HANDOFF §9 open item 5. Ports the *verified* HashX lowering from
src/google/tpu/hashx_pjrt.c (itself --selftest-checked against hashx.c) from
StableHLO to my slot-IR (pf_sim), then to 51-byte pxc bundles via pf_emit
(libtpu's own slot encoders).

KEY CONSTRAINT (HANDOFF §3, open Q1): pxc has NO integer vector multiply.
hashx_pjrt uses stablehlo.multiply, which libtpu lowers internally; my raw
path cannot. So u32 multiply is emitted as a **verified shift-add sequence**:

    x*y (low 32) = sum_i ((x << i) & mask_i(y)) , mask_i = (bit_i(y)) ? ~0 : 0

16-bit-half products (for mulhi32) need only k=16 shifts; 32x32->low32 needs
k=32. Everything reduces to vadd/vsub/vand/vor/vxor/vshll/vshrl + constants,
which are verified in pf_sim. This is slower than any hardware mul (noted)
but correct; replacing `_mul32` with a bound `vmul.8x128.u32` / MXU lowering
later is a drop-in.

Structural facts (same as hashx_pjrt):
  * fixed per-challenge program; opcodes/dst/src/imm compile-time;
  * 8x128 lanes -> each u64 is a u32 pair; each lane runs an independent
    nonce; u64 emulated with u32 ops;
  * block-local control flow, 16 blocks x 32; body emitted twice + bitwise
    per-lane select; per-lane `enable`; `result` per lane;
  * finalization: mix keys, SipRound per half, xor halves -> w0..w3.

Verified WITHOUT silicon (test_hashx_pf.py):
  (a) slot-IR lowering reproduces hashx.c digests bit-for-bit in pf_sim,
      8 parallel lanes, random real HashX programs;
  (b) every emitted slot op byte-exact vs libtpu's own encoder.
NOT verified without silicon: PENDING_ON_SILICON.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pf_builder import PfBuilder  # noqa: E402

U32 = 0xFFFFFFFF

UMULH_R, SMULH_R, MUL_R, SUB_R, XOR_R, ADD_RS, ROR_C, ADD_C, XOR_C, TARGET, BRANCH = range(11)
OPNAME = ["UMULH_R", "SMULH_R", "MUL_R", "SUB_R", "XOR_R", "ADD_RS", "ROR_C",
          "ADD_C", "XOR_C", "TARGET", "BRANCH"]

PENDING_ON_SILICON = [
    "pxc has NO integer vector multiply (HANDOFF §3 Q1); u32 multiply is a "
    "verified shift-add sequence here. Replacing `_mul32` with a bound "
    "`vmul.8x128.u32` / MXU lowering would speed it up; correctness unchanged",
    "pxc intra-bundle scheduling/hazards: one op per 51-byte bundle; verify",
    "pxc `veq` output convention (i1 vs all-ones i32): my mask `norm(m|-m)` "
    "handles both, but silicon must confirm `veq` writes a readable vector reg",
    "pxc `vshll/vshrl/vshra.8x128.s32` shift-amount source (imm vs `vy` reg, "
    "per-lane vs uniform) and `vshra` `reversed`; `vy` synthesized to amt",
    "pxc `vsel` NOT used: bitwise select (vand/vxor/vor) instead",
    "constant synthesis uses only vsub/veq/vshll/vor (no vbcast/scalar->vec)",
    "Pufferfish physical vreg count >= peak_vregs; u32 wraparound on silicon",
    "program packaging: `TensorCoreProgram` proto + check byte + HBM header "
    "(HANDOFF §9.3) + `PJRT_Executable_DeserializeAndLoad` patch (§9.4); "
    "`image` here is raw concatenated 51-byte bundles, NOT a loadable proto",
    "digest/difficulty check + hit handling + result store left to caller; "
    "host re-verifies any hit with hashx.c",
]

# ----------------------------------------------------------------------
# 32-bit multiply via shift-add (no pxc integer vector multiply)
# ----------------------------------------------------------------------

def _mul32(b, d, a, bb, k, scratch):
    """d = (a * bb) & 0xFFFFFFFF via k shift-add steps. `a`,`bb` u32 vregs.

    bit_i(bb) per lane -> mask = allones/0; acc += (a<<i)&mask ; a<<=1.
    """
    acc = b._scratch(); ash = b._scratch(); bit = b._scratch()
    mask = b._scratch(); tmp = b._scratch(); sh = b._scratch(); one = b._scratch()
    z = b._ensure_zero()
    b.const(one, 1)
    # acc = 0 ; ash = a
    b.sub(acc, z, z)
    b.mov(ash, a)
    for i in range(k):
        # bit = (bb >> i) & 1   ; per-lane
        b.shrl(bit, bb, i)
        b.land(bit, bit, one)
        # mask = 0 - bit = allones/0
        b.sub(mask, z, bit)
        # tmp = ash & mask ; acc += tmp
        b.land(tmp, ash, mask)
        b.add(acc, acc, tmp)
        # ash <<= 1
        b.shll(ash, ash, 1)
    b.mov(d, acc)
    for r in (acc, ash, bit, mask, tmp, sh, one):
        b._unscratch(r)
    return d


def _mul32_16(b, d, a, bb, scratch):
    """16x16 -> low32 product; operands already masked < 2^16. k=16."""
    return _mul32(b, d, a, bb, 16, scratch)


# ----------------------------------------------------------------------
# 64-bit on u32 pairs (port of hashx_pjrt)
# ----------------------------------------------------------------------

def add64(b, dlo, dhi, alo, ahi, blo, bhi, scratch):
    tmp = [b._scratch() for _ in range(5)]
    both, either, carry_src, carry, lo = tmp
    z = b._ensure_zero()
    sh = b._scratch(); b.const(sh, 31)
    b.land(both, alo, blo)
    b.lor(either, alo, blo)
    b.add(lo, alo, blo)
    b.not32(carry_src, lo)
    b.land(carry_src, either, carry_src)
    b.lor(carry, both, carry_src)
    b.shrl(carry, carry, 31)
    # hi = ahi + bhi + carry ; use scratch to avoid clobber
    h1 = b._scratch()
    b.add(h1, ahi, bhi)
    b.add(dhi, h1, carry)
    b.mov(dlo, lo)
    b._unscratch(sh); b._unscratch(h1)
    for t in tmp:
        b._unscratch(t)
    return dlo, dhi


def sub64(b, dlo, dhi, alo, ahi, blo, bhi, scratch):
    nb_lo = b._scratch(); nb_hi = b._scratch()
    one_lo = b._scratch(); one_hi = b._scratch()
    b.not32(nb_lo, blo); b.not32(nb_hi, bhi)
    b.const(one_lo, 1); b.const(one_hi, 0)
    add64(b, dlo, dhi, alo, ahi, nb_lo, nb_hi, scratch)
    add64(b, dlo, dhi, dlo, dhi, one_lo, one_hi, scratch)
    b._unscratch(nb_lo); b._unscratch(nb_hi); b._unscratch(one_lo); b._unscratch(one_hi)
    return dlo, dhi


def xor64(b, dlo, dhi, alo, ahi, blo, bhi):
    b.lxor(dlo, alo, blo); b.lxor(dhi, ahi, bhi); return dlo, dhi


def mulhi32(b, d, x, y, scratch):
    """high 32 bits of 32x32 unsigned, via 16-bit halves (k=16 mul32)."""
    xl = b._scratch(); xh = b._scratch(); yl = b._scratch(); yh = b._scratch()
    ll = b._scratch(); hl = b._scratch(); lh = b._scratch(); hh = b._scratch()
    mid = b._scratch(); t = b._scratch(); c = b._scratch(); sh = b._scratch()
    z = b._ensure_zero()
    b.const(c, 0xffff); b.const(sh, 16)
    b.land(xl, x, c); b.shrl(xh, x, 16)
    b.land(yl, y, c); b.shrl(yh, y, 16)
    _mul32_16(b, ll, xl, yl, scratch)
    _mul32_16(b, hl, xh, yl, scratch)
    _mul32_16(b, lh, xl, yh, scratch)
    _mul32_16(b, hh, xh, yh, scratch)
    # mid = (ll>>16) + (hl&0xffff) + (lh&0xffff)
    b.shrl(mid, ll, 16)
    b.land(t, hl, c); b.add(mid, mid, t)
    b.land(t, lh, c); b.add(mid, mid, t)
    # hi = hh + (hl>>16) + (lh>>16) + (mid>>16)
    b.mov(d, hh)
    b.shrl(t, hl, 16); b.add(d, d, t)
    b.shrl(t, lh, 16); b.add(d, d, t)
    b.shrl(t, mid, 16); b.add(d, d, t)
    for r in (xl, xh, yl, yh, ll, hl, lh, hh, mid, t, c, sh):
        b._unscratch(r)
    return d


def mul32(b, d, a, bb, scratch):
    return _mul32(b, d, a, bb, 32, scratch)


def mul64(b, dlo, dhi, alo, ahi, blo, bhi, scratch):
    """(dlo,dhi) = (a*b) & 2^64-1 ; full u64 from u32 pairs."""
    t1 = b._scratch(); t2 = b._scratch(); t3 = b._scratch(); t4 = b._scratch()
    lo = b._scratch(); hi = b._scratch()
    mul32(b, lo, alo, blo, scratch)                     # low = (alo*blo)&U32
    # hi = (alo*bhi + ahi*blo)&U32 + mulhi32(alo,blo)
    mul32(b, t1, alo, bhi, scratch)
    mul32(b, t2, ahi, blo, scratch)
    mulhi32(b, t3, alo, blo, scratch)
    b.add(t4, t1, t2)
    b.add(hi, t4, t3)
    b.mov(dlo, lo); b.mov(dhi, hi)
    for r in (t1, t2, t3, t4, lo, hi):
        b._unscratch(r)
    return dlo, dhi


def umulh64(b, dlo, dhi, alo, ahi, blo, bhi, scratch):
    """high 64 of unsigned 128 product (port of hashx_pjrt umulh64)."""
    p0_hi = b._scratch(); p1_lo = b._scratch(); p1_hi = b._scratch()
    p2_lo = b._scratch(); p2_hi = b._scratch(); p3_lo = b._scratch(); p3_hi = b._scratch()
    midlo = b._scratch(); midhi = b._scratch()
    z = b._ensure_zero(); one_lo = b._scratch(); one_hi = b._scratch()
    b.const(one_lo, 1); b.const(one_hi, 0)
    mulhi32(b, p0_hi, alo, blo, scratch)
    mul32(b, p1_lo, alo, bhi, scratch); mulhi32(b, p1_hi, alo, bhi, scratch)
    mul32(b, p2_lo, ahi, blo, scratch); mulhi32(b, p2_hi, ahi, blo, scratch)
    mul32(b, p3_lo, ahi, bhi, scratch); mulhi32(b, p3_hi, ahi, bhi, scratch)
    # mid = p0_hi + p1_lo + p2_lo  (as 64, starting from (p0_hi,0))
    ml = b._scratch(); mh = b._scratch()
    b.mov(ml, p0_hi); b.mov(mh, z)
    add64(b, midlo, midhi, ml, mh, p1_lo, z, scratch)
    add64(b, midlo, midhi, midlo, midhi, p2_lo, z, scratch)
    # r = (p3_lo,p3_hi) + (p1_hi,0)+(p2_hi,0)+(mid.hi,0)
    b.mov(dlo, p3_lo); b.mov(dhi, p3_hi)
    add64(b, dlo, dhi, dlo, dhi, p1_hi, z, scratch)
    add64(b, dlo, dhi, dlo, dhi, p2_hi, z, scratch)
    add64(b, dlo, dhi, dlo, dhi, midhi, z, scratch)
    for r in (p0_hi, p1_lo, p1_hi, p2_lo, p2_hi, p3_lo, p3_hi, midlo, midhi,
              ml, mh, one_lo, one_hi):
        b._unscratch(r)
    return dlo, dhi


def smulh64(b, dlo, dhi, alo, ahi, blo, bhi, scratch):
    """high 64 of signed 128 product (port of hashx_pjrt smulh64)."""
    # h = umulh64
    hlo = b._scratch(); hhi = b._scratch(); sa = b._scratch(); sb = b._scratch()
    mlo = b._scratch(); mhi = b._scratch(); z = b._ensure_zero(); sh = b._scratch()
    umulh64(b, hlo, hhi, alo, ahi, blo, bhi, scratch)
    # sa = a.hi >> 31 (logical -> sign 0/1) ; sb likewise
    b.const(sh, 31)
    b.shrl(sa, ahi, 31); b.shrl(sb, bhi, 31)
    # if sa: h -= b ; if sb: h -= a
    # conditional subtract via mask
    apply_cond_sub(b, hlo, hhi, sa, blo, bhi, mlo, mhi, scratch, z)
    apply_cond_sub(b, hlo, hhi, sb, alo, ahi, mlo, mhi, scratch, z)
    b.mov(dlo, hlo); b.mov(dhi, hhi)
    for r in (hlo, hhi, sa, sb, mlo, mhi, sh):
        b._unscratch(r)
    return dlo, dhi


def apply_cond_sub(b, hlo, hhi, cond, xlo, xhi, tlo, thi, scratch, z):
    """if cond!=0: h -= x ; using mask allones/0."""
    m = b._scratch()
    b.sub(m, z, cond)               # cond 1 -> 0xFFFFFFFF ; already 0/1
    # build negated x masked? simplest: compute h - x into temps, select
    nlo = b._scratch(); nhi = b._scratch()
    sub64(b, nlo, nhi, hlo, hhi, xlo, xhi, scratch)
    b.vsel(hlo, m, nlo, hlo)
    b.vsel(hhi, m, nhi, hhi)
    b._unscratch(m); b._unscratch(nlo); b._unscratch(nhi)


def _rotl64(b, dlo, dhi, xlo, xhi, n, scratch):
    """rotate left 64 on u32 pair by const n (0..63)."""
    n &= 63
    if n == 0:
        b.mov(dlo, xlo); b.mov(dhi, xhi); return dlo, dhi
    if n == 32:
        t = b._scratch()
        b.mov(t, xlo); b.mov(dlo, xhi); b.mov(dhi, t); b._unscratch(t)
        return dlo, dhi
    t0 = b._scratch(); t1 = b._scratch(); t2 = b._scratch(); t3 = b._scratch()
    olo = b._scratch(); ohi = b._scratch()
    if n < 32:
        # lo = (xlo<<n)|(xhi>>(32-n)) ; hi=(xhi<<n)|(xlo>>(32-n))
        b.shll(t0, xlo, n); b.shrl(t1, xhi, 32 - n); b.lor(olo, t0, t1)
        b.shll(t2, xhi, n); b.shrl(t3, xlo, 32 - n); b.lor(ohi, t2, t3)
    else:
        s = 64 - n
        # lo=(xlo>>s)|(xhi<<(32-s)) ; hi=(xhi>>s)|(xlo<<(32-s))
        b.shrl(t0, xlo, s); b.shll(t1, xhi, 32 - s); b.lor(olo, t0, t1)
        b.shrl(t2, xhi, s); b.shll(t3, xlo, 32 - s); b.lor(ohi, t2, t3)
    b.mov(dlo, olo); b.mov(dhi, ohi)
    for r in (t0, t1, t2, t3, olo, ohi):
        b._unscratch(r)
    return dlo, dhi


def _rotr64(b, dlo, dhi, xlo, xhi, n, scratch):
    return _rotl64(b, dlo, dhi, xlo, xhi, (64 - (n & 63)) & 63, scratch)


def _shiftl64(b, dlo, dhi, xlo, xhi, n, scratch):
    """logical shift left 64 by const n."""
    n &= 63
    if n == 0:
        b.mov(dlo, xlo); b.mov(dhi, xhi); return dlo, dhi
    t0 = b._scratch(); t1 = b._scratch(); olo = b._scratch(); ohi = b._scratch()
    z = b._ensure_zero()
    if n >= 32:
        b.mov(olo, z); b.shll(ohi, xlo, n - 32)
    else:
        # hi = (xhi<<n)|(xlo>>(32-n)) ; lo=(xlo<<n)
        b.shll(olo, xlo, n)
        b.shll(t1, xhi, n); b.shrl(t0, xlo, 32 - n); b.lor(ohi, t1, t0)
    b.mov(dlo, olo); b.mov(dhi, ohi)
    for r in (t0, t1, olo, ohi):
        b._unscratch(r)
    return dlo, dhi


# ----------------------------------------------------------------------
# SipHash + HashX
# ----------------------------------------------------------------------

def sipround(b, v, scratch):
    """v = list of 4 (lo,hi) pairs."""
    v0l, v0h = v[0]; v1l, v1h = v[1]; v2l, v2h = v[2]; v3l, v3h = v[3]
    s = scratch
    add64(b, v0l, v0h, v0l, v0h, v1l, v1h, s)
    add64(b, v2l, v2h, v2l, v2h, v3l, v3h, s)
    _rotl64(b, v1l, v1h, v1l, v1h, 13, s)
    _rotl64(b, v3l, v3h, v3l, v3h, 16, s)
    xor64(b, v1l, v1h, v1l, v1h, v0l, v0h)
    xor64(b, v3l, v3h, v3l, v3h, v2l, v2h)
    _rotl64(b, v0l, v0h, v0l, v0h, 32, s)
    add64(b, v2l, v2h, v2l, v2h, v1l, v1h, s)
    add64(b, v0l, v0h, v0l, v0h, v3l, v3h, s)
    _rotl64(b, v1l, v1h, v1l, v1h, 17, s)
    _rotl64(b, v3l, v3h, v3l, v3h, 21, s)
    xor64(b, v1l, v1h, v1l, v1h, v2l, v2h)
    xor64(b, v3l, v3h, v3l, v3h, v0l, v0h)
    _rotl64(b, v2l, v2h, v2l, v2h, 32, s)
    v[0] = (v0l, v0h); v[1] = (v1l, v1h); v[2] = (v2l, v2h); v[3] = (v3l, v3h)


def _const64(b, lo_reg, hi_reg, value):
    b.const(lo_reg, value & U32); b.const(hi_reg, (value >> 32) & U32)


def init_state(b, keys, nonce_lo, nonce_hi, r, scratch):
    """SipHash-2-4-ctr-512 register expansion; writes into preallocated r.

    r is a list of 8 (lo,hi) vreg pairs that stay fixed for the whole program.
    """
    k = []
    for i in range(4):
        lo = b.alloc(); hi = b.alloc(); _const64(b, lo, hi, keys[i]); k.append((lo, hi))
    z = b._ensure_zero()
    ee_lo = b.alloc(); ee_hi = b.alloc(); _const64(b, ee_lo, ee_hi, 0xee)
    dd_lo = b.alloc(); dd_hi = b.alloc(); _const64(b, dd_lo, dd_hi, 0xdd)
    # work on scratch copies so `k` stays intact
    v0l = b.alloc(); v0h = b.alloc(); v1l = b.alloc(); v1h = b.alloc()
    v2l = b.alloc(); v2h = b.alloc(); v3l = b.alloc(); v3h = b.alloc()
    b.mov(v0l, k[0][0]); b.mov(v0h, k[0][1])
    b.mov(v1l, k[1][0]); b.mov(v1h, k[1][1])
    b.mov(v2l, k[2][0]); b.mov(v2h, k[2][1])
    b.mov(v3l, k[3][0]); b.mov(v3h, k[3][1])
    # v1 ^= 0xee ; v3 ^= nonce
    xor64(b, v1l, v1h, v1l, v1h, ee_lo, ee_hi)
    xor64(b, v3l, v3h, v3l, v3h, nonce_lo, nonce_hi)
    vv = [(v0l, v0h), (v1l, v1h), (v2l, v2h), (v3l, v3h)]
    sipround(b, vv, scratch); sipround(b, vv, scratch)
    xor64(b, v0l, v0h, v0l, v0h, nonce_lo, nonce_hi)
    xor64(b, v2l, v2h, v2l, v2h, ee_lo, ee_hi)
    sipround(b, vv, scratch); sipround(b, vv, scratch); sipround(b, vv, scratch); sipround(b, vv, scratch)
    # r[0..3] = v0..v3
    for i in range(4):
        b.mov(r[i][0], vv[i][0]); b.mov(r[i][1], vv[i][1])
    # v1 ^= 0xdd ; 4 more rounds ; r[4..7] = v0..v3
    xor64(b, v1l, v1h, v1l, v1h, dd_lo, dd_hi)
    sipround(b, vv, scratch); sipround(b, vv, scratch); sipround(b, vv, scratch); sipround(b, vv, scratch)
    for i in range(4):
        b.mov(r[4 + i][0], vv[i][0]); b.mov(r[4 + i][1], vv[i][1])


def exec_op(b, prog, idx, r, result, scratch):
    """one non-branch instruction (port of hashx_pjrt exec_op)."""
    op = prog[4 * idx]; dst = prog[4 * idx + 1]; src = prog[4 * idx + 2]; imm = prog[4 * idx + 3]
    if op == TARGET or op == BRANCH:
        return
    dl, dh = r[dst]
    sl, sh = r[src] if 0 <= src < len(r) else (None, None)
    s = scratch
    if op == UMULH_R:
        umulh64(b, dl, dh, dl, dh, sl, sh, s); b.mov(result, dl)
    elif op == SMULH_R:
        smulh64(b, dl, dh, dl, dh, sl, sh, s); b.mov(result, dl)
    elif op == MUL_R:
        mul64(b, dl, dh, dl, dh, sl, sh, s)
    elif op == SUB_R:
        sub64(b, dl, dh, dl, dh, sl, sh, s)
    elif op == XOR_R:
        xor64(b, dl, dh, dl, dh, sl, sh)
    elif op == ADD_RS:
        # dst += src << (imm & 63)
        tl = b._scratch(); th = b._scratch()
        _shiftl64(b, tl, th, sl, sh, imm & 63, s)
        add64(b, dl, dh, dl, dh, tl, th, s)
        b._unscratch(tl); b._unscratch(th)
    elif op == ROR_C:
        _rotr64(b, dl, dh, dl, dh, imm & 63, s)
    elif op == ADD_C:
        clo = b._scratch(); chi = b._scratch()
        _const64(b, clo, chi, _signext(imm))
        add64(b, dl, dh, dl, dh, clo, chi, s)
        b._unscratch(clo); b._unscratch(chi)
    elif op == XOR_C:
        clo = b._scratch(); chi = b._scratch()
        _const64(b, clo, chi, _signext(imm))
        xor64(b, dl, dh, dl, dh, clo, chi)
        b._unscratch(clo); b._unscratch(chi)
    else:
        raise ValueError(f"unsupported opcode {op}")
    r[dst] = (dl, dh)


def _signext(imm):
    imm &= U32
    v = imm - (1 << 32) if imm & 0x80000000 else imm
    return v & ((1 << 64) - 1)        # sign-extend i32 -> u64


def jit(keys, prog, count, out_lo=None, out_hi=None):
    """Emit slot-IR for the HashX program `prog` (4*count u32) with SipHash
    keys `keys`. `nonce` is read per-lane from registers `nonce_lo`/`nonce_hi`
    supplied by the caller at runtime; we reserve vregs for it.

    Returns JitResult.
    """
    b = PfBuilder(num_scratch=8)
    nonce_lo = b.alloc(); nonce_hi = b.alloc()
    b.const(nonce_hi, 0)               # nonce hi=0 for u32/8x128 lanes
    # NOTE: caller must place per-lane nonce in `nonce_lo`; we leave it as an
    # input reg (documented). We reserve it.
    n_vreg = {"nonce_lo": nonce_lo, "nonce_hi": nonce_hi}

    nreg = 16
    r = []
    base = b.alloc()
    # allocate 16 contiguous vregs for r0..r7 lo/hi ; builder alloc gives any
    slots = [b.alloc() for _ in range(nreg)]
    for i in range(8):
        r.append((slots[2 * i], slots[2 * i + 1]))

    scratch = []   # 64-bit helpers allocate their own scratch from builder
    init_state(b, keys, nonce_lo, nonce_hi, r, scratch)

    result = b.alloc(); b.const(result, 0)
    enable = b.alloc(); b.const(enable, U32)   # allones=on ; 0=off (per-lane mask)

    nblocks = count // 32
    for kblock in range(nblocks):
        b0 = kblock * 32
        r2 = [(b.alloc(), b.alloc()) for _ in range(8)]
        result2 = b._scratch()

        exec_op(b, prog, b0 + 0, r, result, scratch)
        for i in range(b0 + 2, b0 + 17):
            exec_op(b, prog, i, r, result, scratch)

        # snapshot AFTER first pass (hashx_pjrt memcpy r2,r then result2=result)
        for j in range(8):
            b.mov(r2[j][0], r[j][0]); b.mov(r2[j][1], r[j][1])
        b.mov(result2, result)

        # branch: (enable && (result & imm) == 0)
        imm = prog[4 * (b0 + 17) + 3]
        masked = b._scratch(); immreg = b._scratch(); zreg = b._ensure_zero(); iszero = b._scratch(); take = b._scratch()
        b.const(immreg, imm)
        b.land(masked, result, immreg)                 # per-lane
        # iszero = (masked == 0) -> allones/0 mask
        b.eqmask(iszero, masked, zreg)
        # take = enable ? iszero : 0 ; enable is 0xFFFFFFFF/0 per lane
        # enable stored as 1/0 ; convert: take = iszero & enable_mask
        # normalize enable to allones:
        # (we store enable as 0xFFFFFFFF/0 directly)
        b.land(take, iszero, enable)
        # second pass over body on r2
        for i in range(b0 + 2, b0 + 17):
            exec_op(b, prog, i, r2, result2, scratch)
        # blend r = take ? r2 : r ; result likewise
        for j in range(8):
            b.vsel(r[j][0], take, r2[j][0], r[j][0])
            b.vsel(r[j][1], take, r2[j][1], r[j][1])
        b.vsel(result, take, result2, result)
        # enable = take ? 0 : enable
        inv = b._scratch(); b.not32(inv, take); b.land(enable, enable, inv); b._unscratch(inv)
        for rr in r2:
            b._unscratch(rr[0]); b._unscratch(rr[1])
        b._unscratch(result2); b._unscratch(masked); b._unscratch(immreg); b._unscratch(iszero); b._unscratch(take)

        for i in range(b0 + 18, b0 + 32):
            exec_op(b, prog, i, r, result, scratch)

    # finalization
    klo = b._scratch(); khi = b._scratch()
    # r0 += k0 ; r1 += k1 ; r6 += k2 ; r7 += k3
    _const64(b, klo, khi, keys[0]); add64(b, r[0][0], r[0][1], r[0][0], r[0][1], klo, khi, scratch)
    _const64(b, klo, khi, keys[1]); add64(b, r[1][0], r[1][1], r[1][0], r[1][1], klo, khi, scratch)
    _const64(b, klo, khi, keys[2]); add64(b, r[6][0], r[6][1], r[6][0], r[6][1], klo, khi, scratch)
    _const64(b, klo, khi, keys[3]); add64(b, r[7][0], r[7][1], r[7][0], r[7][1], klo, khi, scratch)
    b._unscratch(klo); b._unscratch(khi)
    vA = [r[0], r[1], r[2], r[3]]; vB = [r[4], r[5], r[6], r[7]]
    sipround(b, vA, scratch); sipround(b, vB, scratch)
    # w0..w3 = xor halves ; put in output regs
    outs = [b.alloc() for _ in range(8)]   # w0lo,w0hi,w1lo,w1hi,w2lo,w2hi,w3lo,w3hi
    for i in range(4):
        xor64(b, outs[2 * i], outs[2 * i + 1], vA[i][0], vA[i][1], vB[i][0], vB[i][1])
    b.halt()

    return JitResult(builder=b, program=b.program, r=r, outs=outs,
                     nonce=n_vreg, result=result, enable=enable,
                     key=keys, count=count)


class JitResult:
    def __init__(self, builder, program, r, outs, nonce, result, enable, key, count):
        self.builder = builder
        self.program = program
        self.r = r
        self.outs = outs                 # 8 vregs: w0.lo,w0.hi,...w3.hi
        self.nonce = nonce
        self.result = result
        self.enable = enable
        self.key = key
        self.count = count

    @property
    def peak_vregs(self):
        return self.builder.peak

    def pending_on_silicon(self):
        return list(PENDING_ON_SILICON)

    def stats(self):
        from collections import Counter
        c = Counter(i.op for i in self.program)
        return {"instructions": len(self.program), "opcounts": dict(c),
                "peak_vregs": self.peak_vregs, "bundles": len(self.program),
                "bytes": 51 * len(self.program)}

    def image(self, lib=None):
        """Raw concatenated 51-byte bundles via libtpu encoders."""
        from pf_emit import PfEmitter
        em = PfEmitter(lib)
        em.program = list(self.program)
        return em.raw_image()


def emit_ir(keys, prog, count):
    return jit(keys, prog, count).program


if __name__ == "__main__":
    print("gen_hashx_pf.py -- HashX -> Pufferfish raw-ISA JIT")
    print("verify with: python3 test_hashx_pf.py")

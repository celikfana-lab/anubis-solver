#!/usr/bin/env python3
"""gen_hashx_pf -- HashX -> Pufferfish (pxc) raw-ISA JIT.

HANDOFF §9 open item 5. Ports the *verified* HashX lowering from
src/google/tpu/hashx_pjrt.c (itself --selftest-checked against hashx.c) to the
slot-IR (pf_sim), then to 51-byte pxc bundles via pf_emit (libtpu's own slot
encoders).

Two things make this fit the 32-entry vector register file:

1. **Immediate operands.** pxc `TensorCoreVectorAlu0/1` has a `VectorY`
   selector: `VECTOR_Y_IMM1_IMM0` makes the y operand a 32-bit value from the
   two 16-bit `imm0`/`imm1` bundle fields (recovered from libtpu's descriptors;
   verified by bit-probing its encoders). Every HashX constant -- SipHash keys,
   0xee/0xdd, sign-extended add/xor immediates, shift amounts -- is emitted as
   an immediate operand. No constant register is ever live.

2. **In-place predicated replay.** HashX's interpreter replays the branch body
   with `branch_enable = false` when `(result & mask) == 0`. The old lowering
   kept a 16-register snapshot of the state and re-ran the body on a second
   copy (32 registers just for state). Instead, the body is replayed *in
   place*, and every write is `dst = take ? new : dst` per lane. Lanes that did
   not take the branch keep their pass-1 value; lanes that did evolve through
   the pass-2 body. No snapshot, no second register set.

KEY CONSTRAINT (HANDOFF §3, open Q1): pxc has NO integer vector multiply.
u32 multiply is a **verified shift-add sequence**:

    x*y (low 32) = sum_i ((x << i) & mask_i(y)) , mask_i = (bit_i(y)) ? ~0 : 0

16-bit-half products (for mulhi32) need only k=16 shifts; 32x32->low32 needs
k=32. Everything reduces to vadd/vsub/vand/vor/vxor/vshll/vshrl + immediates,
which are verified in pf_sim.

Structural facts (same as hashx_pjrt):
  * fixed per-challenge program; opcodes/dst/src/imm compile-time;
  * 8x128 lanes -> each u64 is a u32 pair; each lane runs an independent
    nonce; u64 emulated with u32 ops;
  * block-local control flow, 16 blocks x 32; body replayed in place with a
    per-lane `take` mask; per-lane `enable`; `result` per lane;
  * finalization: mix keys, SipRound per half, xor halves -> w0..w3.

Verified WITHOUT silicon (test_hashx_pf.py):
  (a) slot-IR lowering reproduces hashx.c digests bit-for-bit in pf_sim,
      8 parallel lanes, random real HashX programs;
  (b) every emitted slot op byte-exact vs libtpu's own encoder;
  (c) live-set peak <= 32 after pf_alloc rewrite.
NOT verified without silicon: PENDING_ON_SILICON.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pf_builder import PfBuilder  # noqa: E402
from pf_sim import Imm, MReg  # noqa: E402

U32 = 0xFFFFFFFF

UMULH_R, SMULH_R, MUL_R, SUB_R, XOR_R, ADD_RS, ROR_C, ADD_C, XOR_C, TARGET, BRANCH = range(11)
OPNAME = ["UMULH_R", "SMULH_R", "MUL_R", "SUB_R", "XOR_R", "ADD_RS", "ROR_C",
          "ADD_C", "XOR_C", "TARGET", "BRANCH"]

PENDING_ON_SILICON = [
    "pxc has NO integer vector multiply (HANDOFF §3 Q1); u32 multiply is a "
    "verified shift-add sequence here. Replacing it with a bound "
    "`vmul.8x128.u32` / MXU lowering would speed it up; correctness unchanged",
    "pxc intra-bundle scheduling/hazards: the emitter still uses one op per "
    "51-byte bundle, although pf_bundle.py can pack several slots per bundle "
    "(VALU0+VALU1+Scalar0 in one bundle encodes fine); verify the hazards",
    "`veq`/`vgt`/... write the pxc mask file (`vm0..vm7`), not a vector "
    "register. The IR now models masks explicitly and the branch uses "
    "`vsel.8x128 vmN, t, f` + `vmand`/`vmneg`; silicon must confirm the vsel "
    "truth table (`dest = mask ? y : vx` is the assumed order, from the "
    "formatter's `vsel vmN, y, vx` print order)",
    "pxc `VectorY` immediate form: `y_src = VECTOR_Y_IMM1_IMM0` with imm0 low "
    "16 and imm1 high 16 (verified from libtpu's encoding, not on silicon). "
    "The per-lane broadcast of a 32-bit immediate is the assumed semantics",
    "vsel truth table and the `Predication` field (PREG0..14, per-instruction) "
    "are encoded but not executed; predication would make the replay free",
    "REGISTER FILE: dest is 5 bits -> 32 vector registers. With immediates and "
    "the in-place predicated replay the peak is now <= 32 (pf_alloc.analyze); "
    "spilling is still not implemented",
    "packaging is DONE on the host (pf_bundle.py real multi-slot bundles, "
    "pf_program.py bit-packed 10-bundle/512-byte HBM image + DecodeProgram, "
    "pf_wire.py TensorCoreProgram bytes, pf_template.py field-12 patch, "
    "hashx_pjrt --load): what is left is the first silicon load of a patched "
    "template (colab_tpu_load.sh)",
    "digest/difficulty check + hit handling + result store left to caller; "
    "host re-verifies any hit with hashx.c",
]

# ----------------------------------------------------------------------
# 32-bit multiply via shift-add
# ----------------------------------------------------------------------

def _mul32(b, d, a, bb, k):
    """d = (a * bb) & 0xFFFFFFFF via k shift-add steps. `a`,`bb` u32 vregs."""
    acc = b._scratch(); ash = b._scratch(); bit = b._scratch()
    b.mov_imm(acc, 0)
    b.mov(ash, a)
    for i in range(k):
        b.shrl(bit, bb, i)                 # imm shift amount
        b.land(bit, bit, Imm(1))
        b.sub(bit, bit, Imm(1))            # bit-1 -> 0xffffffff/0
        b.not32(bit, bit)                  # -> allones/0 (bit becomes mask)
        b.land(bit, ash, bit)              # mask -> masked addend (mask dies)
        b.add(acc, acc, bit)
        b.shll(ash, ash, 1)                # imm shift amount
    b.mov(d, acc)
    for r in (acc, ash, bit):
        b._unscratch(r)
    return d


def _mul32_16(b, d, a, bb, scratch):
    """16x16 -> low32 product; operands already masked < 2^16. k=16."""
    return _mul32(b, d, a, bb, 16)


# ----------------------------------------------------------------------
# 64-bit on u32 pairs (port of hashx_pjrt; b-operands may be Imm)
# ----------------------------------------------------------------------

def add64(b, dlo, dhi, alo, ahi, blo, bhi, scratch):
    tmp = [b._scratch() for _ in range(4)]
    both, either, carry_src, carry = tmp
    lo = b._scratch()
    b.land(both, alo, blo)
    b.lor(either, alo, blo)
    b.add(lo, alo, blo)
    b.not32(carry_src, lo)                 # one vxor 0xffffffff
    b.land(carry_src, either, carry_src)
    b.lor(carry, both, carry_src)
    b.shrl(carry, carry, 31)
    h1 = b._scratch()
    b.add(h1, ahi, bhi)
    b.add(dhi, h1, carry)
    b.mov(dlo, lo)
    b._unscratch(h1)
    for t in tmp:
        b._unscratch(t)
    b._unscratch(lo)
    return dlo, dhi


def sub64(b, dlo, dhi, alo, ahi, blo, bhi, scratch):
    nb_lo = b._scratch(); nb_hi = b._scratch()
    b.not32(nb_lo, blo); b.not32(nb_hi, bhi)
    add64(b, dlo, dhi, alo, ahi, nb_lo, nb_hi, scratch)
    add64(b, dlo, dhi, dlo, dhi, Imm(1), Imm(0), scratch)
    b._unscratch(nb_lo); b._unscratch(nb_hi)
    return dlo, dhi


def xor64(b, dlo, dhi, alo, ahi, blo, bhi):
    b.lxor(dlo, alo, blo); b.lxor(dhi, ahi, bhi); return dlo, dhi


def mulhi32(b, d, x, y, scratch):
    """high 32 bits of 32x32 unsigned, via 16-bit halves (k=16 mul32).

    Order matters for register pressure: the 16x16 products are consumed and
    released as soon as possible, and the *high* product is computed last so
    it never sits live across the other multiplies.
    """
    xl = b._scratch(); xh = b._scratch(); yl = b._scratch(); yh = b._scratch()
    ll = b._scratch(); hl = b._scratch(); lh = b._scratch(); hh = b._scratch()
    mid = b._scratch(); t = b._scratch()
    b.land(xl, x, Imm(0xffff)); b.shrl(xh, x, 16)
    b.land(yl, y, Imm(0xffff)); b.shrl(yh, y, 16)
    _mul32_16(b, ll, xl, yl, scratch)          # xl,yl -> ll
    b.shrl(mid, ll, 16); b._unscratch(ll)      # mid starts here
    _mul32_16(b, lh, xl, yh, scratch)          # xl used last here
    b.land(t, lh, Imm(0xffff)); b.add(mid, mid, t)
    b.shrl(lh, lh, 16)                         # lh -> lh>>16 (reuse)
    _mul32_16(b, hl, xh, yl, scratch)          # yl used last here
    b.land(t, hl, Imm(0xffff)); b.add(mid, mid, t)
    b.shrl(hl, hl, 16)                         # hl -> hl>>16 (reuse)
    # fold the high corrections into `hl` before the last product, so only one
    # correction register is live across it (was three)
    b.add(hl, hl, lh)
    b.shrl(t, mid, 16); b.add(hl, hl, t)
    _mul32_16(b, hh, xh, yh, scratch)          # computed last
    b.mov(d, hh)
    b.add(d, d, hl)
    for r in (xl, xh, yl, yh, hl, lh, hh, mid, t):
        b._unscratch(r)
    return d


def mul32(b, d, a, bb, scratch):
    return _mul32(b, d, a, bb, 32)


def mul64(b, dlo, dhi, alo, ahi, blo, bhi, scratch):
    """(dlo,dhi) = (a*b) & 2^64-1 ; full u64 from u32 pairs."""
    t1 = b._scratch(); t2 = b._scratch(); t3 = b._scratch(); t4 = b._scratch()
    lo = b._scratch(); hi = b._scratch()
    # hi first, low product LAST: `lo` would otherwise sit live across the
    # three other multiplies (that was 6 of the 35 live registers at peak).
    mul32(b, t1, alo, bhi, scratch)
    mul32(b, t2, ahi, blo, scratch)
    b.add(t4, t1, t2)                                   # t1,t2 die here
    mulhi32(b, t3, alo, blo, scratch)
    b.add(hi, t4, t3)                                   # t3 dies here
    mul32(b, lo, alo, blo, scratch)                     # low = (alo*blo)&U32
    b.mov(dlo, lo); b.mov(dhi, hi)
    for r in (t1, t2, t3, t4, lo, hi):
        b._unscratch(r)
    return dlo, dhi


def umulh64(b, dlo, dhi, alo, ahi, blo, bhi, scratch):
    """high 64 of unsigned 128 product (port of hashx_pjrt umulh64)."""
    p0_hi = b._scratch(); p1_lo = b._scratch(); p1_hi = b._scratch()
    p2_lo = b._scratch(); p2_hi = b._scratch()
    midlo = b._scratch(); midhi = b._scratch()
    mulhi32(b, p0_hi, alo, blo, scratch)
    ml = b._scratch(); mh = b._scratch()
    b.mov(ml, p0_hi); b.mov_imm(mh, 0)
    b._unscratch(p0_hi)
    mul32(b, p1_lo, alo, bhi, scratch); mulhi32(b, p1_hi, alo, bhi, scratch)
    # mid = p0_hi + p1_lo + p2_lo  (as 64, starting from (p0_hi,0))
    add64(b, midlo, midhi, ml, mh, p1_lo, Imm(0), scratch)
    b._unscratch(p1_lo); b._unscratch(ml); b._unscratch(mh)
    mul32(b, p2_lo, ahi, blo, scratch); mulhi32(b, p2_hi, ahi, blo, scratch)
    add64(b, midlo, midhi, midlo, midhi, p2_lo, Imm(0), scratch)
    b._unscratch(p2_lo)
    # fold (p1_hi,0)+(p2_hi,0)+(mid.hi,0) into ONE 64-bit accumulator before
    # the p3 product: three separate adds kept three registers live across the
    # p3 multiply, which was the last register over the 32-entry budget.
    tlo = b._scratch(); thi = b._scratch()
    b.mov(tlo, p1_hi); b.mov_imm(thi, 0)
    add64(b, tlo, thi, tlo, thi, p2_hi, Imm(0), scratch)
    add64(b, tlo, thi, tlo, thi, midhi, Imm(0), scratch)
    for r in (p1_hi, p2_hi, midlo, midhi):
        b._unscratch(r)
    # p3 is the last use of ahi/bhi, so produce it and write dlo/dhi now
    p3_lo = b._scratch(); p3_hi = b._scratch()
    mul32(b, p3_lo, ahi, bhi, scratch); mulhi32(b, p3_hi, ahi, bhi, scratch)
    b.mov(dlo, p3_lo); b.mov(dhi, p3_hi)
    b._unscratch(p3_lo); b._unscratch(p3_hi)
    add64(b, dlo, dhi, dlo, dhi, tlo, thi, scratch)
    b._unscratch(tlo); b._unscratch(thi)
    return dlo, dhi


def smulh64(b, dlo, dhi, alo, ahi, blo, bhi, scratch):
    """high 64 of signed 128 product (port of hashx_pjrt smulh64)."""
    hlo = b._scratch(); hhi = b._scratch(); sa = b._scratch(); sb = b._scratch()
    mlo = b._scratch(); mhi = b._scratch()
    umulh64(b, hlo, hhi, alo, ahi, blo, bhi, scratch)
    # sa = a.hi >> 31 (logical -> sign 0/1) ; sb likewise
    b.shrl(sa, ahi, 31); b.shrl(sb, bhi, 31)
    # if sa: h -= b ; if sb: h -= a
    apply_cond_sub(b, hlo, hhi, sa, blo, bhi, mlo, mhi, scratch)
    apply_cond_sub(b, hlo, hhi, sb, alo, ahi, mlo, mhi, scratch)
    b.mov(dlo, hlo); b.mov(dhi, hhi)
    for r in (hlo, hhi, sa, sb, mlo, mhi):
        b._unscratch(r)
    return dlo, dhi


def apply_cond_sub(b, hlo, hhi, cond, xlo, xhi, tlo, thi, scratch):
    """if cond!=0: h -= x ; using mask allones/0."""
    m = b._scratch()
    b.sub(m, cond, Imm(1))          # cond 1 -> 0xffffffff ; 0 -> 0
    b.not32(m, m)                   # -> allones/0
    nlo = b._scratch(); nhi = b._scratch()
    sub64(b, nlo, nhi, hlo, hhi, xlo, xhi, scratch)
    b.vsel_inplace(hlo, m, nlo)
    b.vsel_inplace(hhi, m, nhi)
    for r in (m, nlo, nhi):
        b._unscratch(r)


def _rotl64(b, dlo, dhi, xlo, xhi, n, scratch):
    """rotate left 64 on u32 pair by const n (0..63)."""
    n &= 63
    if n == 0:
        b.mov(dlo, xlo); b.mov(dhi, xhi); return dlo, dhi
    if n == 32:
        # in-place swap needs a temp: dlo may be xlo and dhi may be xhi
        t = b._scratch()
        b.mov(t, xlo); b.mov(dlo, xhi); b.mov(dhi, t)
        b._unscratch(t)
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
    if n >= 32:
        b.mov_imm(olo, 0); b.shll(ohi, xlo, n - 32)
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
    """v = list of 4 (lo,hi) pairs, updated in place."""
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


def init_state(b, keys, nonce_lo, r, scratch):
    """SipHash-2-4-ctr-512 expansion, written straight into r[0..3] then r[4..7].

    `r` must already hold 4 pairs (r0..r3); r[4..7] are appended here. Keeping
    the key array out of registers is what makes the init fit: keys are
    immediates.
    """
    vv = r[0:4]                              # r0..r3 are the working state
    b.mov_imm(vv[0][0], keys[0] & U32); b.mov_imm(vv[0][1], keys[0] >> 32)
    b.mov_imm(vv[1][0], keys[1] & U32); b.mov_imm(vv[1][1], keys[1] >> 32)
    b.mov_imm(vv[2][0], keys[2] & U32); b.mov_imm(vv[2][1], keys[2] >> 32)
    b.mov_imm(vv[3][0], keys[3] & U32); b.mov_imm(vv[3][1], keys[3] >> 32)
    # v1 ^= 0xee ; v3 ^= nonce
    xor64(b, vv[1][0], vv[1][1], vv[1][0], vv[1][1], Imm(0xee), Imm(0))
    xor64(b, vv[3][0], vv[3][1], vv[3][0], vv[3][1], nonce_lo, Imm(0))
    sipround(b, vv, scratch); sipround(b, vv, scratch)
    xor64(b, vv[0][0], vv[0][1], vv[0][0], vv[0][1], nonce_lo, Imm(0))
    xor64(b, vv[2][0], vv[2][1], vv[2][0], vv[2][1], Imm(0xee), Imm(0))
    sipround(b, vv, scratch); sipround(b, vv, scratch)
    sipround(b, vv, scratch); sipround(b, vv, scratch)
    # r4..r7 = post-6-round v ; they are the working state for the last 4
    # rounds (r0..r3 must keep the post-6-round value as the final state[0..3])
    for i in range(4):
        r.append((b._scratch(), b._scratch()))
        b.mov(r[4 + i][0], vv[i][0]); b.mov(r[4 + i][1], vv[i][1])
    vv2 = r[4:8]
    xor64(b, vv2[1][0], vv2[1][1], vv2[1][0], vv2[1][1], Imm(0xdd), Imm(0))
    sipround(b, vv2, scratch); sipround(b, vv2, scratch)
    sipround(b, vv2, scratch); sipround(b, vv2, scratch)
    return r


def _exec_core(b, op, dl, dh, sl, sh, imm, ol, oh, result, scratch):
    """Compute one non-branch op into (ol,oh); `result` gets the low word for
    the two mulhi ops. All b-operands may be Imm."""
    if op == UMULH_R:
        umulh64(b, ol, oh, dl, dh, sl, sh, scratch)
        b.mov(result, ol)
    elif op == SMULH_R:
        smulh64(b, ol, oh, dl, dh, sl, sh, scratch)
        b.mov(result, ol)
    elif op == MUL_R:
        mul64(b, ol, oh, dl, dh, sl, sh, scratch)
    elif op == SUB_R:
        sub64(b, ol, oh, dl, dh, sl, sh, scratch)
    elif op == XOR_R:
        xor64(b, ol, oh, dl, dh, sl, sh)
    elif op == ADD_RS:
        # dst += src << (imm & 63)
        tl = b._scratch(); th = b._scratch()
        _shiftl64(b, tl, th, sl, sh, imm & 63, scratch)
        add64(b, ol, oh, dl, dh, tl, th, scratch)
        b._unscratch(tl); b._unscratch(th)
    elif op == ROR_C:
        _rotr64(b, ol, oh, dl, dh, imm & 63, scratch)
    elif op == ADD_C:
        v = _signext(imm)
        add64(b, ol, oh, dl, dh, Imm(v & U32), Imm((v >> 32) & U32), scratch)
    elif op == XOR_C:
        v = _signext(imm)
        xor64(b, ol, oh, dl, dh, Imm(v & U32), Imm((v >> 32) & U32))
    else:
        raise ValueError(f"unsupported opcode {op}")


def exec_op(b, prog, idx, r, result, scratch):
    """one non-branch instruction, unpredicated (first pass), in place."""
    op = prog[4 * idx]; dst = prog[4 * idx + 1]; src = prog[4 * idx + 2]; imm = prog[4 * idx + 3]
    if op == TARGET or op == BRANCH:
        return
    dl, dh = r[dst]
    sl, sh = r[src] if 0 <= src < len(r) else (Imm(0), Imm(0))
    _exec_core(b, op, dl, dh, sl, sh, imm, dl, dh, result, scratch)
    r[dst] = (dl, dh)


def exec_op_pred(b, prog, idx, r, result, take, scratch):
    """one non-branch instruction, replayed in place and predicated on `take`.

    Lanes with take=1 evolve through the pass-2 body; lanes with take=0 keep
    their pass-1 value (the write becomes `dst = take ? new : dst`).
    """
    op = prog[4 * idx]; dst = prog[4 * idx + 1]; src = prog[4 * idx + 2]; imm = prog[4 * idx + 3]
    if op == TARGET or op == BRANCH:
        return
    dl, dh = r[dst]
    sl, sh = r[src] if 0 <= src < len(r) else (Imm(0), Imm(0))
    ol = b._scratch(); oh = b._scratch()
    _exec_core(b, op, dl, dh, sl, sh, imm, ol, oh, result, scratch)
    b.vsel_mask(dl, take, ol, dl)
    b.vsel_mask(dh, take, oh, dh)
    if op in (UMULH_R, SMULH_R):
        b.vsel_mask(result, take, ol, result)
    b._unscratch(ol); b._unscratch(oh)
    r[dst] = (dl, dh)


def _signext(imm):
    imm &= U32
    v = imm - (1 << 32) if imm & 0x80000000 else imm
    return v & ((1 << 64) - 1)        # sign-extend i32 -> u64


def jit(keys, prog, count, out_lo=None, out_hi=None):
    """Emit slot-IR for the HashX program `prog` (4*count u32) with SipHash
    keys `keys`. `nonce` is read per-lane from register `nonce_lo` (an input
    vreg); nonce_hi is always 0 and is an immediate.

    Returns JitResult.
    """
    b = PfBuilder()
    nonce_lo = b.alloc()
    n_vreg = {"nonce_lo": nonce_lo, "nonce_hi": None}

    # r0..r7 (lo,hi); only r0..r3 exist while init_state runs
    r = [(b.alloc(), b.alloc()) for _ in range(4)]

    scratch = []   # 64-bit helpers allocate their own scratch from builder
    init_state(b, keys, nonce_lo, r, scratch)

    result = b.alloc(); b.mov_imm(result, 0)
    # masks live in the separate vm0..vm7 file; vsel_vmskN only addresses 0..7
    enable = MReg(0)
    b.vmask_eq(enable, nonce_lo, nonce_lo)       # all lanes true

    nblocks = count // 32
    for kblock in range(nblocks):
        b0 = kblock * 32

        exec_op(b, prog, b0 + 0, r, result, scratch)
        for i in range(b0 + 2, b0 + 17):
            exec_op(b, prog, i, r, result, scratch)

        # branch: (enable && (result & imm) == 0)
        imm = prog[4 * (b0 + 17) + 3]
        masked = b._scratch()
        b.land(masked, result, Imm(imm))
        iszero = MReg(1)
        b.vmask_eq(iszero, masked, Imm(0))       # vm1 = (masked == 0)
        take = MReg(2)
        b.vmask_and(take, iszero, enable)
        b._unscratch(masked)

        # replay the body IN PLACE on r, predicated per lane on `take`
        for i in range(b0 + 2, b0 + 17):
            exec_op_pred(b, prog, i, r, result, take, scratch)

        # enable = take ? 0 : enable  ->  enable &= ~take  (mask ALU)
        b.vmask_not(MReg(3), take)
        b.vmask_and(enable, enable, MReg(3))

        for i in range(b0 + 18, b0 + 32):
            exec_op(b, prog, i, r, result, scratch)

    # finalization: r0 += k0 ; r1 += k1 ; r6 += k2 ; r7 += k3
    add64(b, r[0][0], r[0][1], r[0][0], r[0][1],
          Imm(keys[0] & U32), Imm(keys[0] >> 32), scratch)
    add64(b, r[1][0], r[1][1], r[1][0], r[1][1],
          Imm(keys[1] & U32), Imm(keys[1] >> 32), scratch)
    add64(b, r[6][0], r[6][1], r[6][0], r[6][1],
          Imm(keys[2] & U32), Imm(keys[2] >> 32), scratch)
    add64(b, r[7][0], r[7][1], r[7][0], r[7][1],
          Imm(keys[3] & U32), Imm(keys[3] >> 32), scratch)

    vA = [r[0], r[1], r[2], r[3]]
    vB = [r[4], r[5], r[6], r[7]]
    sipround(b, vA, scratch); sipround(b, vB, scratch)
    # w0..w3 = xor halves, written back over vA (no extra output registers)
    for i in range(4):
        xor64(b, vA[i][0], vA[i][1], vA[i][0], vA[i][1], vB[i][0], vB[i][1])
    b.halt()

    outs = [r[0][0], r[0][1], r[1][0], r[1][1],
            r[2][0], r[2][1], r[3][0], r[3][1]]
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

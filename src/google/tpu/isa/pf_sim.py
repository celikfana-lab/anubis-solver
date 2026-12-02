#!/usr/bin/env python3
"""Reference simulator for the Pufferfish slot-IR used by the HashX JIT.

8x128 vectors: a register is 8 independent u32 lanes (Pufferfish runs 8x128;
HashX uses every lane for an independent nonce). Semantics here are *my*
specification of the emitted ops; they are checked for internal consistency
against hashx.c, and the pxc encodings are checked byte-exactly against
libtpu's own encoders. What this can NOT prove without TPU silicon is that
pxc hardware scheduling behaves identically -- see PENDING_ON_SILICON in
gen_hashx_pf.py.
"""
MASK = 0xFFFFFFFF
LANES = 8

# op kinds
VADD = "vadd"
VSUB = "vsub"
VAND = "vand"
VOR = "vor"
VXOR = "vxor"
VNOT = "vnot"
VMOV = "vmov"
VZERO = "vzero"
VSHLL = "vshll"
VSHRL = "vshrl"
VSHRA = "vshra"
VEQ32 = "veq32"
VNE32 = "vne32"
VSEL = "vsel"
BCONST = "bconst"
HALT = "halt"


class Insn:
    __slots__ = ("op", "dst", "a", "b", "imm", "note")

    def __init__(self, op, dst=None, a=None, b=None, imm=None, note=""):
        self.op = op
        self.dst = dst
        self.a = a
        self.b = b
        self.imm = imm
        self.note = note

    def __repr__(self):
        parts = [x for x in (self.dst, self.a, self.b, self.imm) if x is not None]
        return f"{self.op} " + " ".join(str(p) for p in parts)


def s32(x):
    x &= MASK
    return x - (1 << 32) if x & 0x80000000 else x


def _lane_op(op, x, y, shift):
    if op == VADD:
        return (x + y) & MASK
    if op == VSUB:
        return (x - y) & MASK
    if op == VAND:
        return x & y
    if op == VOR:
        return x | y
    if op == VXOR:
        return x ^ y
    if op == VSHLL:
        return (x << shift) & MASK
    if op == VSHRL:
        return (x & MASK) >> shift
    if op == VSHRA:
        return (s32(x) >> shift) & MASK
    raise ValueError(op)


def simulate(program, regs, lanes=LANES):
    """regs: dict vreg -> list[int] (length lanes) u32. Returns regs."""
    regs = {k: [v & MASK for v in vs] for k, vs in regs.items()}

    def vec(r, width):
        v = regs.get(r, [0] * width)
        return v + [0] * (width - len(v))

    for insn in program:
        if insn.op == HALT:
            break
        w = len(vec(insn.dst if insn.dst is not None else 0, lanes)) or lanes
        n = len(vec(insn.a, lanes)) if insn.a is not None else lanes
        n = max(n, len(vec(insn.b, lanes)) if insn.b is not None else 0, lanes)
        if insn.op == BCONST:
            regs[insn.dst] = [insn.imm & MASK] * n
            continue
        if insn.op == VZERO:
            regs[insn.dst] = [0] * n
            continue
        if insn.op == VMOV:
            regs[insn.dst] = list(vec(insn.a, n))
            continue
        if insn.op == VNOT:
            regs[insn.dst] = [(~x) & MASK for x in vec(insn.a, n)]
            continue
        if insn.op in (VSHLL, VSHRL, VSHRA):
            # shift amount read from register `vy`, uniform (lane 0). pxc
            # reads `vy`; we synthesize a const into it. (SILICON-VERIFY:
            # whether pxc reads shift as imm or per-lane register.)
            vy = vec(insn.b, n)
            sh = vy[0] & 63
            regs[insn.dst] = [_lane_op(insn.op, x, 0, sh) for x in vec(insn.a, n)]
            continue
        if insn.op in (VEQ32, VNE32):
            a = vec(insn.a, n)
            b = vec(insn.b, n)
            out = []
            for i in range(n):
                eq = a[i] == b[i]
                bit = eq if insn.op == VEQ32 else (not eq)
                out.append(MASK if bit else 0)
            regs[insn.dst] = out
            continue
        if insn.op == VSEL:
            # VSEL dst, maskreg, treg, freg ; mask 0xFFFFFFFF/0 per lane
            m = vec(insn.a, n)
            t = vec(insn.b, n)
            f = vec(insn.imm, n)
            regs[insn.dst] = [t[i] if (m[i] & MASK) else f[i] for i in range(n)]
            continue
        # binary
        a = vec(insn.a, n)
        b = vec(insn.b, n)
        regs[insn.dst] = [_lane_op(insn.op, a[i], b[i], 0) for i in range(n)]
    return regs

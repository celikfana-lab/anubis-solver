#!/usr/bin/env python3
"""Reference simulator for the Pufferfish slot-IR used by the HashX JIT.

8x128 vectors: a register is 8 independent u32 lanes (Pufferfish runs 8x128;
HashX uses every lane for an independent nonce). Semantics here are *my*
specification of the emitted ops; they are checked for internal consistency
against hashx.c, and the pxc encodings are checked byte-exactly against
libtpu's own encoders. What this can NOT prove without TPU silicon is that
pxc hardware scheduling behaves identically -- see PENDING_ON_SILICON in
gen_hashx_pf.py.

Immediate operands
------------------
`Imm(value)` may be used as the `b` operand of a binary/shift/compare op.
It lowers to the pxc `VectorY` immediate form (y_src = VECTOR_Y_IMM1_IMM0,
imm0/imm1 = the two 16-bit halves), so no register is consumed. This is the
whole reason the HashX kernel can fit the 32-entry vector register file.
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
# mask-register ops (pxc `vm0..vm7`; a separate register file from the vregs)
VMASK_EQ = "vmask_eq"      # mreg = (a == b) per lane
VMASK_AND = "vmask_and"    # mreg = mreg & mreg
VMASK_OR = "vmask_or"
VMASK_NOT = "vmask_not"
VSELM = "vselm"            # vreg = mreg ? t : f


class Imm:
    """A per-lane 32-bit immediate operand (no register)."""

    __slots__ = ("value",)

    def __init__(self, value):
        self.value = int(value) & MASK

    def __repr__(self):
        return f"Imm(0x{self.value:08x})"

    def __eq__(self, other):
        return isinstance(other, Imm) and other.value == self.value

    def __hash__(self):
        return hash(("Imm", self.value))


class MReg:
    """A pxc mask register (the `vm0..vm7` file used by vsel/veq/vmand)."""

    __slots__ = ("index",)

    def __init__(self, index):
        self.index = int(index) & 31

    def __repr__(self):
        return f"m{self.index}"

    def __eq__(self, other):
        return isinstance(other, MReg) and other.index == self.index

    def __hash__(self):
        return hash(("MReg", self.index))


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
    """regs: dict vreg -> list[int] (length lanes) u32. Returns regs.

    Mask registers are internal (a separate file); they are not returned.
    """
    regs = {k: [v & MASK for v in vs] for k, vs in regs.items()}
    mregs = {}

    def vec(r, width):
        if isinstance(r, Imm):
            return [r.value] * width
        table = mregs if isinstance(r, MReg) else regs
        v = table.get(r, [0] * width)
        return v + [0] * (width - len(v))

    def mvec(r, width):
        v = mregs.get(r, [0] * width)
        return v + [0] * (width - len(v))

    for insn in program:
        if insn.op == HALT:
            break
        if insn.op == VMASK_EQ:
            a = vec(insn.a, lanes); b = vec(insn.b, lanes)
            mregs[insn.dst] = [1 if a[i] == b[i] else 0 for i in range(lanes)]
            continue
        if insn.op in (VMASK_AND, VMASK_OR):
            a = mvec(insn.a, lanes); b = mvec(insn.b, lanes)
            fn = (lambda x, y: x & y) if insn.op == VMASK_AND else (lambda x, y: x | y)
            mregs[insn.dst] = [fn(a[i], b[i]) & 1 for i in range(lanes)]
            continue
        if insn.op == VMASK_NOT:
            a = mvec(insn.a, lanes)
            mregs[insn.dst] = [1 - (a[i] & 1) for i in range(lanes)]
            continue
        if insn.op == VSELM:
            m = mvec(insn.a, lanes)
            t = vec(insn.b, lanes)
            f = vec(insn.imm, lanes)
            regs[insn.dst] = [t[i] if (m[i] & 1) else f[i] for i in range(lanes)]
            continue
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
            # shift amount: an Imm, or a register read uniformly (lane 0).
            if isinstance(insn.b, Imm):
                sh = insn.b.value & 63
            else:
                sh = vec(insn.b, n)[0] & 63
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

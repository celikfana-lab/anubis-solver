#!/usr/bin/env python3
"""Pufferfish (pxc) slot emission.

Lowers the verified slot-IR (pf_sim) to 51-byte pxc bundles by calling
libtpu's own per-slot `EncodeImpl`, exactly like pfisa_runtime. Each IR op
becomes one slot instruction in its own bundle -- "one instruction per bundle
is a valid (slow) schedule" (HANDOFF §9.2). No co-issue packing is attempted
because intra-bundle hazards are not verified on silicon.

Operand order (recovered from libtpu's encoders, verified by bit-probing the
51-byte bundles and by `pf_schema.txt`):

  TensorCoreVectorAlu0/1 (binary/shift/compare), proto field order:
    operand 0  vx          (5 bits)
    operand 1  y_src       (5 bits; VECTOR_Y_VREG = 0)
    operand 2  dest        (5 bits)
    operand 3  y_src_vreg  (5 bits)
    operands 4..6  vs0..vs2
    operands 7..12 imm0..imm5, each 16 bits: y = (imm1<<16)|imm0 for
                   VECTOR_Y_IMM1_IMM0

  TensorCoreVectorAlu0 case 17 = vector_move (the `vimm` mnemonic):
    operand 0  y_src
    operand 1  dest
    operand 2  y_src_vreg
    operands 3..5 vs0..vs2
    operands 6,7  imm0 low16/high16

So `Imm(v)` is encoded as `y_src = VECTOR_Y_IMM1_IMM0 (26)` with imm0/imm1
holding the two halves -- **no register is consumed**. This is what lets the
HashX kernel fit the 32-entry vector register file.

The presence mask is explicit (it is not `(1<<n)-1` for immediate forms).
Bit packing is libtpu's own output; semantic assumptions that still require
silicon are listed in gen_hashx_pf.PENDING_ON_SILICON.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pfisa_runtime import Lib  # noqa: E402
from pf_sim import (  # noqa: E402
    Insn, Imm, MReg, VADD, VSUB, VAND, VOR, VXOR, VNOT, VMOV, VZERO,
    VSHLL, VSHRL, VSHRA, VEQ32, VNE32, VSEL, BCONST, HALT, MASK,
    VMASK_EQ, VMASK_AND, VMASK_OR, VMASK_NOT, VSELM,
)

HERE = os.path.dirname(os.path.abspath(__file__))
_OPS = None

# pxc VectorY enum: y comes from the imm0/imm1 pair.
Y_IMM1_IMM0 = 26

# IR op -> (pxc slot, proto oneof case, mnemonic)
_LOWER = {
    VADD:   ("VectorAlu0", 6,  "vadd.8x128.s32"),
    VSUB:   ("VectorAlu0", 7,  "vsub.8x128.s32"),
    VAND:   ("VectorAlu0", 8,  "vand.8x128.u32"),
    VOR:    ("VectorAlu0", 9,  "vor.8x128.u32"),
    VXOR:   ("VectorAlu0", 10, "vxor.8x128.u32"),
    VSHLL:  ("VectorAlu1", 30, "vshll.8x128.s32"),
    VSHRL:  ("VectorAlu1", 31, "vshrl.8x128.s32"),
    VSHRA:  ("VectorAlu1", 32, "vshra.8x128.s32"),
    VEQ32:  ("VectorAlu0", 38, "veq.8x128.s32"),
    VNE32:  ("VectorAlu0", 39, "vne.8x128.s32"),
}
_MOVE_CASE = 17          # TensorCoreVectorAlu0.vector_move
_MOVE_SLOT = "VectorAlu0"

# explicit operand presence masks (proto field order)
_M_VX_YS_DEST_VREG = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3)
_M_VX_YS_DEST_IMM = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 7) | (1 << 8)
_M_YS_DEST_VREG = (1 << 0) | (1 << 1) | (1 << 2)
_M_YS_DEST_IMM = (1 << 0) | (1 << 1) | (1 << 6) | (1 << 7)


def ops_json():
    global _OPS
    if _OPS is None:
        _OPS = json.load(open(os.path.join(HERE, "pfisa_ops.json")))
    return _OPS


def find_case(slot, mnemonic):
    for k, v in ops_json().get(slot, {}).get("cases", {}).items():
        if mnemonic in v.get("mnemonics", []):
            return int(k)
    return None


def _imm_halves(value):
    v = int(value) & MASK
    return v & 0xFFFF, (v >> 16) & 0xFFFF


def _alu_operands(dest, vx, y):
    """(values, mask) for one VectorAlu0/1 binary op.

    Operand order is proto field order -- verified against libtpu's own
    ProtoToEnv converter by round-tripping through the TensorCoreProgram
    wire format (pf_build.py --check-only): [vx, y_src, dest, y_src_vreg,
    vs0, vs1, vs2, imm0, imm1, ...].
    """
    if isinstance(y, Imm):
        lo, hi = _imm_halves(y.value)
        vals = [vx, Y_IMM1_IMM0, dest, 0, 0, 0, 0, lo, hi]
        return vals, _M_VX_YS_DEST_IMM
    return [vx, 0, dest, y], _M_VX_YS_DEST_VREG


def _move_operands(dest, src):
    """(values, mask) for VectorMove (case 17), proto field order:
    [y_src, dest, y_src_vreg, vs0..2, imm0, imm1, ...]."""
    if isinstance(src, Imm):
        lo, hi = _imm_halves(src.value)
        vals = [Y_IMM1_IMM0, dest, 0, 0, 0, 0, lo, hi]
        return vals, _M_YS_DEST_IMM
    return [0, dest, src], _M_YS_DEST_VREG


class PfEmitter:
    """Collect slot-IR, then encode to pxc bundles."""

    def __init__(self, lib=None):
        self.lib = lib or Lib()
        self.program = []          # list[Insn]

    def emit(self, insn):
        self.program.append(insn)
        return insn.dst

    def _encode(self, slot, case, mask, values):
        ok, bundle = self.lib.encode(slot, case, mask=mask,
                                     values=[v & MASK for v in values])
        if not ok:
            raise RuntimeError(f"libtpu encoder failed: {slot} case {case}")
        return bundle

    # ---- one IR op -> one (slot, case, values, mask) ------------------
    def parts_for(self, insn):
        op = insn.op
        if op == HALT:
            case = find_case("Scalar0", "shalt")
            return [("Scalar0", 6 if case is None else case, [], 0)]
        if op in (BCONST, VMOV) and isinstance(insn.a, Imm):
            vals, mask = _move_operands(insn.dst & MASK, insn.a)
            return [(_MOVE_SLOT, _MOVE_CASE, vals, mask)]
        if op == BCONST:
            vals, mask = _move_operands(insn.dst & MASK, Imm(insn.imm or 0))
            return [(_MOVE_SLOT, _MOVE_CASE, vals, mask)]
        if op == VMOV:
            if isinstance(insn.a, Imm):
                vals, mask = _move_operands(insn.dst & MASK, insn.a)
            else:
                vals, mask = _move_operands(insn.dst & MASK, insn.a & MASK)
            return [(_MOVE_SLOT, _MOVE_CASE, vals, mask)]
        if op == VMASK_EQ:
            vals, mask = _alu_operands(insn.dst.index, insn.a & MASK, insn.b)
            return [("VectorAlu0", 38, vals, mask)]
        if op == VSELM:
            # dest = mask ? y : vx  (pxc vsel_vmsk0..7, case 21 + mask index)
            vals, mask = _alu_operands(insn.dst & MASK, insn.imm, insn.b)
            return [("VectorAlu0", 21 + insn.a.index, vals, mask)]
        if op in (VMASK_AND, VMASK_OR):
            case = 18 if op == VMASK_AND else 19
            # Misc: vmsrc1(1), vmdest(2), vmsrc2(3) -- proto order
            return [("Misc", case, [insn.a.index, insn.dst.index,
                                    insn.b.index], 0b111)]
        if op == VMASK_NOT:
            return [("Misc", 17, [insn.a.index, insn.dst.index], 0b11)]
        if op in (VNOT, VZERO):
            raise ValueError(f"{op} must be lowered before encoding")
        if op not in _LOWER:
            raise ValueError(f"no pxc lowering for {op}")
        slot, case, _mnemonic = _LOWER[op]
        vals, mask = _alu_operands(insn.dst & MASK, insn.a & MASK, insn.b)
        return [(slot, case, vals, mask)]

    def bundle_for(self, insn):
        slot, case, vals, mask = self.parts_for(insn)[0]
        return self._encode(slot, case, mask, vals)

    def regs_for(self, insn):
        """(reads, writes) of one IR op, as vreg numbers; Imm is not a read."""
        reads = set()
        writes = set()
        if insn.op in (HALT, BCONST):
            return reads, writes
        for x in (insn.a, insn.b):
            if isinstance(x, int):
                reads.add(x)
        if insn.op == VSEL and isinstance(insn.imm, int):
            reads.add(insn.imm)
        if isinstance(insn.dst, int):
            writes.add(insn.dst)
        return reads, writes

    # ---- multi-slot packing -------------------------------------------
    def packed_bundles(self):
        """Pack adjacent, register-disjoint ops into multi-slot bundles.

        A bundle may hold one op per slot. Two ops share a bundle only when
        their register sets are disjoint, so the order inside the bundle does
        not matter and no intra-bundle RAW/WAR/WAW hazard is created. Ops stay
        in program order (only adjacent ops are grouped).

        Intra-bundle hazards are NOT verified on silicon: this is opt-in and
        must be A/B'd against the one-op-per-bundle schedule.
        """
        import pf_bundle

        bundler = pf_bundle.Bundler(self.lib)
        out = []
        cur = []
        cur_slots = set()
        cur_regs = set()

        def flush():
            if cur:
                out.append(bundler.make(cur).bytes)

        for insn in self.program:
            parts = self.parts_for(insn)
            slot = parts[0][0]
            reads, writes = self.regs_for(insn)
            regs = reads | writes
            if insn.op == HALT:
                # keep the terminator alone: a halt next to a vector op could
                # retire before the vector result commits
                flush()
                cur, cur_slots, cur_regs = [], set(), set()
                out.append(bundler.make(parts).bytes)
                continue
            if cur and slot not in cur_slots and not (regs & cur_regs):
                cur += parts
                cur_slots.add(slot)
                cur_regs |= regs
                continue
            flush()
            cur = list(parts)
            cur_slots = {slot}
            cur_regs = set(regs)
        flush()
        return out

    def bundles(self):
        return [self.bundle_for(i) for i in self.program]

    def raw_image(self):
        """Concatenated 51-byte bundles (one instruction per bundle)."""
        return b"".join(self.bundles())

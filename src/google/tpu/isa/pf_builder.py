#!/usr/bin/env python3
"""PfBuilder: ergonomic emission of the verified slot-IR + pxc immediates.

Constants are **operands**, not registers. libtpu's pxc `TensorCoreVectorAlu0/1`
messages carry a `VectorY` selector: `VECTOR_Y_IMM1_IMM0` makes the y operand a
32-bit value assembled from the two 16-bit `imm0`/`imm1` bundle fields. So

    vadd dest, vx, y=Imm(0x9e3779b9)

is one instruction and consumes no vector register. `vector_move` (the `vimm`
mnemonic, VectorAlu0 case 17) loads an immediate into a register the same way.

This replaced the old `vsub/veq/vshll/vor` constant-synthesis ladder, whose
cached shift-amount registers were the bulk of the HashX kernel's live set.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pf_sim import (  # noqa: E402
    Insn, Imm, MReg, VADD, VSUB, VAND, VOR, VXOR, VSHLL, VSHRL, VSHRA,
    VEQ32, VNE32, VMOV, HALT, MASK,
    VMASK_EQ, VMASK_AND, VMASK_OR, VMASK_NOT, VSELM,
)


class PfBuilder:
    def __init__(self, num_scratch=0, base=0):
        self.program = []
        self._next = base
        self.peak = base

    # ---- register management (monotonic; pf_alloc rewrites it) --------
    def alloc(self):
        r = self._next
        self._next += 1
        self.peak = max(self.peak, self._next)
        return r

    def _scratch(self):
        return self.alloc()

    def _unscratch(self, r):
        pass                      # liveness-based pf_alloc does the reuse

    def release(self, r):
        pass

    # ---- raw emit -----------------------------------------------------
    def emit(self, op, dst, a=None, b=None, imm=None, note=""):
        self.program.append(Insn(op, dst, a, b, imm, note))
        return dst

    # ---- moves --------------------------------------------------------
    def mov(self, d, a):
        """register-to-register move, one pxc `vector_move`."""
        return self.emit(VMOV, d, a)

    def mov_imm(self, d, value):
        """d = value (per lane), one pxc `vimm`."""
        return self.emit(VMOV, d, Imm(value))

    # kept for older callers: still one instruction, still no synthesis
    def const(self, d, value):
        return self.mov_imm(d, value)

    def const64(self, dlo, dhi, value):
        value &= (1 << 64) - 1
        self.mov_imm(dlo, value & MASK)
        self.mov_imm(dhi, (value >> 32) & MASK)
        return (dlo, dhi)

    # ---- arithmetic ---------------------------------------------------
    def add(self, d, a, b): return self.emit(VADD, d, a, b)
    def sub(self, d, a, b): return self.emit(VSUB, d, a, b)
    def land(self, d, a, b): return self.emit(VAND, d, a, b)
    def lor(self, d, a, b): return self.emit(VOR, d, a, b)
    def lxor(self, d, a, b): return self.emit(VXOR, d, a, b)

    def not32(self, d, a):
        """one vxor with 0xffffffff."""
        return self.emit(VXOR, d, a, Imm(MASK))

    def _shift(self, op, d, a, n):
        return self.emit(op, d, a, n if isinstance(n, Imm) else Imm(int(n) & 63))

    def shll(self, d, a, n): return self._shift(VSHLL, d, a, n)
    def shrl(self, d, a, n): return self._shift(VSHRL, d, a, n)
    def shra(self, d, a, n): return self._shift(VSHRA, d, a, n)

    def eq32(self, d, a, b): return self.emit(VEQ32, d, a, b)
    def ne32(self, d, a, b): return self.emit(VNE32, d, a, b)

    def mask_of(self, d, pred):
        """normalise a 0/1 or 0/all-ones compare result to 0/all-ones."""
        t = self._scratch()
        self.emit(VSUB, t, pred, Imm(1))      # pred-1 -> 0xffffffff/0
        self.emit(VXOR, t, t, Imm(MASK))      # ~ -> allones/0
        self.emit(VOR, d, pred, t)            # pred | -pred
        self._unscratch(t)
        return d

    def eqmask(self, d, a, b):
        t = self._scratch()
        self.emit(VEQ32, t, a, b)
        self.mask_of(d, t)
        self._unscratch(t)
        return d

    def nemask(self, d, a, b):
        t = self._scratch()
        self.emit(VNE32, t, a, b)
        self.mask_of(d, t)
        self._unscratch(t)
        return d

    def vsel(self, d, m, t, f):
        """d = m ? t : f ; d = f ^ (m & (t ^ f))."""
        s0 = self._scratch(); s1 = self._scratch()
        self.emit(VXOR, s0, t, f)
        self.emit(VAND, s1, m, s0)
        self.emit(VXOR, d, f, s1)
        self._unscratch(s0); self._unscratch(s1)
        return d

    # ---- mask-register file (vm0..vm7) --------------------------------
    def vmask_eq(self, d, a, b):
        """d (MReg) = (a == b) per lane."""
        return self.emit(VMASK_EQ, d, a, b)

    def vmask_and(self, d, a, b):
        return self.emit(VMASK_AND, d, a, b)

    def vmask_or(self, d, a, b):
        return self.emit(VMASK_OR, d, a, b)

    def vmask_not(self, d, a):
        return self.emit(VMASK_NOT, d, a)

    def vsel_mask(self, d, m, t, f):
        """d = m ? t : f, one native pxc vsel (`vm` must be 0..7)."""
        return self.emit(VSELM, d, m, t, f)

    def vsel_inplace(self, d, m, t):
        """d = m ? t : d (in place); one temp, three ops."""
        s0 = self._scratch()
        self.emit(VXOR, s0, t, d)
        self.emit(VAND, s0, m, s0)
        self.emit(VXOR, d, d, s0)
        self._unscratch(s0)
        return d

    def halt(self):
        self.program.append(Insn(HALT))

#!/usr/bin/env python3
"""PfBuilder: ergonomic emission of my verified slot-IR + constant synthesis.

CORRECTNESS-FIRST register allocation: a single monotonic allocator, NO
register reuse. `_scratch` == `alloc`. This avoids all aliasing hazards; peak
grows but is reported. (A later pass can shrink it; pxc hardware reg count
must be >= peak, which is PENDING_ON_SILICON anyway.)

Constant materialization needs NO external mechanism: `zero`, `one`, `allones`
from vsub/veq, and any u32 constant built recursion-free from `one` +
vshll(by 1) + vor, CACHED. Shift amounts read from a `vy` register matching
pxc `vshll.8x128.s32 dest,vx,vy`. Verified in pf_sim + byte-exact in pf_emit.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pf_sim import (  # noqa: E402
    Insn, VADD, VSUB, VAND, VOR, VXOR, VSHLL, VSHRL, VSHRA,
    VEQ32, VNE32, VMOV, HALT, MASK,
)

U32 = 0xFFFFFFFF


class PfBuilder:
    def __init__(self, num_scratch=0, base=0):
        self.program = []
        self._next = base
        self.peak = base
        self._zero = None
        self._one = None
        self._shift_cache = {}     # n -> dedicated reg holding n (never overwritten)

    # ---- register management (monotonic, no reuse) -------------------
    def alloc(self):
        r = self._next
        self._next += 1
        self.peak = max(self.peak, self._next)
        return r

    def _scratch(self):
        return self.alloc()

    def _unscratch(self, r):
        pass                      # no reuse

    def release(self, r):
        pass

    # ---- raw emit -----------------------------------------------------
    def emit(self, op, dst, a=None, b=None, imm=None, note=""):
        self.program.append(Insn(op, dst, a, b, imm, note))
        return dst

    # ---- constants ----------------------------------------------------
    def zero(self, d):
        a = self.alloc()
        self.emit(VSUB, d, a, a)
        return d

    def _ensure_zero(self):
        if self._zero is None:
            self._zero = self.alloc()
            self.zero(self._zero)
        return self._zero

    def _ensure_one(self):
        if self._one is None:
            z = self._ensure_zero()
            m = self.alloc(); neg = self.alloc()
            self.emit(VEQ32, m, z, z)
            self.emit(VSUB, neg, z, m)
            self.emit(VOR, m, m, neg)        # 0xFFFFFFFF
            self.emit(VSUB, m, z, m)         # 1
            self._one = m
        return self._one

    def const(self, d, value):
        """d = `value` (u32/lane), verified, cached, recursion-free."""
        value &= U32
        z = self._ensure_zero()
        if value == 0:
            self.emit(VSUB, d, z, z); return d
        one = self._ensure_one()
        if value == 1:
            self.emit(VMOV, d, one, z); return d
        first = True
        k = 0
        v = value
        tmp = self.alloc()
        while v:
            if v & 1:
                if k == 0:
                    src = one
                else:
                    self.emit(VMOV, tmp, one, z)
                    for _ in range(k):
                        self.emit(VSHLL, tmp, tmp, one)
                    src = tmp
                if first:
                    self.emit(VMOV, d, src, z); first = False
                else:
                    self.emit(VOR, d, d, src)
            v >>= 1
            k += 1
        return d

    def const64(self, dlo, dhi, value):
        value &= (1 << 64) - 1
        self.const(dlo, value & U32); self.const(dhi, (value >> 32) & U32)
        return (dlo, dhi)

    # ---- arithmetic ---------------------------------------------------
    def add(self, d, a, b): return self.emit(VADD, d, a, b)
    def sub(self, d, a, b): return self.emit(VSUB, d, a, b)
    def land(self, d, a, b): return self.emit(VAND, d, a, b)
    def lor(self, d, a, b): return self.emit(VOR, d, a, b)
    def lxor(self, d, a, b): return self.emit(VXOR, d, a, b)
    def mov(self, d, a): return self.emit(VMOV, d, a, self._ensure_zero())

    def not32(self, d, a):
        z = self._ensure_zero(); one = self._ensure_one(); allones = self.alloc()
        self.emit(VSUB, allones, z, one)
        self.emit(VXOR, d, a, allones)
        return d

    def _shift(self, op, d, a, n):
        n &= 63
        vy = self._shift_cache.get(n)
        if vy is None:
            vy = self.alloc(); self.const(vy, n); self._shift_cache[n] = vy
        self.emit(op, d, a, vy); return d

    def shll(self, d, a, n): return self._shift(VSHLL, d, a, n)
    def shrl(self, d, a, n): return self._shift(VSHRL, d, a, n)
    def shra(self, d, a, n): return self._shift(VSHRA, d, a, n)

    def eq32(self, d, a, b): return self.emit(VEQ32, d, a, b)
    def ne32(self, d, a, b): return self.emit(VNE32, d, a, b)

    def mask_of(self, d, pred):
        z = self._ensure_zero(); t = self.alloc()
        self.emit(VSUB, t, z, pred); self.emit(VOR, d, pred, t); return d

    def eqmask(self, d, a, b):
        t = self.alloc(); self.emit(VEQ32, t, a, b); self.mask_of(d, t); return d

    def nemask(self, d, a, b):
        t = self.alloc(); self.emit(VNE32, t, a, b); self.mask_of(d, t); return d

    def vsel(self, d, m, t, f):
        """d = m ? t : f ; d = f ^ (m & (t ^ f))."""
        s0 = self.alloc(); s1 = self.alloc()
        self.emit(VXOR, s0, t, f); self.emit(VAND, s1, m, s0); self.emit(VXOR, d, f, s1)
        return d

    def halt(self):
        self.program.append(Insn(HALT))

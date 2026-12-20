#!/usr/bin/env python3
"""Generate the hand-written gen12lp SHA-256 and HashX kernels for raw i915.

Three SIMD16 kernels are emitted as IGA assembly and assembled to the C arrays
embedded in src/i915/i915_kernel.h.  The program-specialized HashX JIT's
preassembled units are generated into src/i915/hashx_jit_templates.h by the
sibling gen_i915_hashx_jit.py:

  * sha256_pow_sha.asm  (mode 1) - prefix || u32 nonce (LE/BE)
  * sha256_pow_fast.asm (mode 0) - prefix || decimal(nonce)
  * hashx_pow.asm                - SIMD16 HashX interpreter

Target: Intel Xe-LP / gen12lp (Tiger Lake, DG1, Alder Lake-P), 96 EU.
The assembly uses the gen12lp ISA (IGA platform 12p1): 128 GRFs, SIMD16,
per-thread local IDs, surface BTI 0 for the parameter block and BTI 1 for
the result block.  The kernels were developed and verified on an Iris Xe
iGPU; see src/i915/README.md for the ABI, register map and references.

The checked-in header/sources mean a normal build needs neither IGA nor
IGC.  Regenerate with `make i915-kernel` (requires `iga64`, e.g. from
libigc2-tools) or run with --selftest for the pure-Python checks.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_i915_hashx  # noqa: E402  (sibling generator)
import gen_i915_hashx_jit  # noqa: E402  (sibling generator)

K = [
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]

def D(r): return f"r{r}.0<1>:d"
def U(r): return f"r{r}.0<1>:ud"
def VS(r): return f"r{r}.0<8;8,1>:d"
def VSU(r): return f"r{r}.0<8;8,1>:ud"
def SC(r, idx=0, ty='d'): return f"r{r}.{idx}<0;1,0>:{ty}"

class E:
    def __init__(self):
        self.lines=[]
    def raw(self,s): self.lines.append(s)
    def ins(self,s): self.lines.append("    "+s)
    def lab(self,s): self.lines.append(s+":")
    def text(self): return "\n".join(self.lines)+"\n"
    # common vector ops (dst int, sources int or raw string)
    def movv(self,d,a,ty='ud'):
        a = VS(a) if isinstance(a,int) else a
        self.ins(f"mov (16|M0) {D(d) if ty=='d' else U(d)} {a}")
    def movimm(self,d,imm,ty='ud'):
        self.ins(f"mov (16|M0) {D(d) if ty=='d' else U(d)} {imm}:{ty}")
    def movs(self,d,idx,a,aidx=0,ty='ud'):
        self.ins(f"mov (1|M0) r{d}.{idx}<1>:{ty} r{a}.{aidx}<0;1,0>:{ty}")
    def add(self,d,a,b):
        a = VS(a) if isinstance(a,int) else a
        b = VS(b) if isinstance(b,int) else b
        self.ins(f"add (16|M0) {D(d)} {a} {b}")
    def xor(self,d,a,b):
        a = VS(a) if isinstance(a,int) else a
        b = VS(b) if isinstance(b,int) else b
        self.ins(f"xor (16|M0) {D(d)} {a} {b}")
    def and_(self,d,a,b):
        a = VS(a) if isinstance(a,int) else a
        b = VS(b) if isinstance(b,int) else b
        self.ins(f"and (16|M0) {D(d)} {a} {b}")
    def or_(self,d,a,b):
        a = VS(a) if isinstance(a,int) else a
        b = VS(b) if isinstance(b,int) else b
        self.ins(f"or (16|M0) {D(d)} {a} {b}")
    def rol(self,d,a,imm):
        a = VSU(a) if isinstance(a,int) else a
        self.ins(f"rol (16|M0) {U(d)} {a} {imm}:uw")
    def shr_imm(self,d,a,imm):
        a = VSU(a) if isinstance(a,int) else a
        self.ins(f"shr (16|M0) {U(d)} {a} {imm}:w")
    def shl_imm(self,d,a,imm):
        a = VS(a) if isinstance(a,int) else a
        self.ins(f"shl (16|M0) {D(d)} {a} {imm}:w")
    def shr_reg(self,d,a,cnt):
        a = VSU(a) if isinstance(a,int) else a
        cnt = VS(cnt) if isinstance(cnt,int) else cnt
        self.ins(f"shr (16|M0) {U(d)} {a} {cnt}")
    def shl_reg(self,d,a,cnt):
        a = VS(a) if isinstance(a,int) else a
        cnt = VS(cnt) if isinstance(cnt,int) else cnt
        self.ins(f"shl (16|M0) {D(d)} {a} {cnt}")

# GRF allocation
F0, F1, MASKS, MID, PAR = 96, 97, 98, 99, 100
KB0, KB1 = 101, 102
CNT, KOFF, ADDR = 103, 104, 105
TMP_S0, TMP_S1, TMP_S2 = 106, 107, 108
SAVE_LO, SAVE_HI = 120, 121
EOTREG = 112

# vector slots
def slot(n): return 64 + 2*n
# block construction fixed slots
T0, T1, T2, DLEN = slot(2), slot(3), slot(4), slot(5)
O0, O1, O2, O3 = slot(0), slot(1), slot(6), slot(7)
VSH, VRSH, VMASK, TMPA, TMPB, TMPW = slot(8), slot(9), slot(10), slot(11), slot(12), slot(13)
# decimal temps
QHI, DIGIT, S0, S1, S2 = slot(0), slot(1), slot(2), slot(3), slot(4)
# NOTE: during decimal QHI/DIGIT share O0/O1; S0/S1/S2 are T0/T1/T2 final slots reuse

def prologue(e):
    e.ins("mov (8|M0) r3.0<1>:ud r0.0<1;1,0>:ud")
    e.ins("or (1|M0) cr0.0<1>:ud cr0.0<0;1,0>:ud 0x4C0:uw")
    # save arg1 (res) pointer from payload header base r4.0: offset 56 = r5.6/r5.7
    e.ins(f"mov (1|M0) r{SAVE_LO}.0<1>:ud r5.6<0;1,0>:ud")
    e.ins(f"mov (1|M0) r{SAVE_HI}.0<1>:ud r5.7<0;1,0>:ud")
    # gid -> r8/r9
    e.ins("mul (1|M0) acc0.0<1>:d r5.0<0;1,0>:d r3.2<0;1,0>:uw")
    e.ins("mach (1|M0) r7.0<1>:d r5.0<0;1,0>:d r3.1<0;1,0>:d")
    e.ins("add (16|M0) r8.0<1>:d r7.0<0;1,0>:d r1.0<16;16,1>:uw")
    e.ins("add (16|M0) r8.0<1>:d r8.0<8;8,1>:d r4.0<0;1,0>:d")
    # lane*4 vector for per-lane surface read addresses (r4/r5); r4/r5 are free now
    e.ins("mov (16|M0) r4.0<1>:d r1.0<16;16,1>:uw")
    e.ins("and (16|M0) r4.0<1>:d r4.0<8;8,1>:d 15:ud")
    e.ins("shl (16|M0) r4.0<1>:d r4.0<8;8,1>:d 2:w")
    # read payload areas via BTI0 (8 dwords each)
    for off, dst in ((0, MID), (32, PAR), (128, F0), (160, F1), (192, MASKS)):
        e.ins(f"add (16|M0) r{ADDR}.0<1>:d r4.0<8;8,1>:d {off}:ud")
        e.ins(f"send.dc0 (8|M0) r{dst} r{ADDR} null 0x0 0x02110800")
    # nonce = base_nonce + gid  (r10/r11)
    e.add(10, 8, SC(PAR, 5))

def broadcast_w_and_state(e):
    # W from F
    for i in range(8):
        e.movv(32+2*i, SC(F0, i))
    for i in range(8):
        e.movv(48+2*i, SC(F1, i))
    # state a..h from mid
    for i in range(8):
        e.movv(16+2*i, SC(MID, i))

def place_block(e):
    # requires T0/T1/T2 (slot2/3/4), DLEN (slot5)
    # scalar: b = pre_len & 3; sh = b << 3
    e.ins(f"and (1|M0) r{TMP_S0}.0<1>:d r{PAR}.7<0;1,0>:d 3:w")
    e.ins(f"shl (1|M0) r{TMP_S0}.0<1>:d r{TMP_S0}.0<0;1,0>:d 3:w")
    e.movv(VSH, SC(TMP_S0,0,'d'))
    # rsh = (32 - sh) & 31
    e.ins(f"add (16|M0) {D(VRSH)} -{VS(VSH)} 32:ud")
    e.and_(VRSH, VRSH, "31:ud")
    # mask = (sh != 0) ? -1 : 0
    e.ins(f"cmp (16|M0) (ne)f0.0 null<1>:d {VS(VSH)} 0:ud")
    e.movimm(VMASK, "0", 'ud')
    e.ins(f"(f0.0) mov (16|M0) {U(VMASK)} 0xFFFFFFFF:ud")
    # O0 = T0 >> sh
    e.shr_reg(O0, VSU(T0), VSH)
    # O1 = ((T0 << rsh) & mask) | (T1 >> sh)
    e.shl_reg(TMPA, T0, VRSH)
    e.and_(TMPA, TMPA, VMASK)
    e.shr_reg(TMPB, VSU(T1), VSH)
    e.or_(O1, TMPA, TMPB)
    # O2 = ((T1 << rsh) & mask) | (T2 >> sh)
    e.shl_reg(TMPA, T1, VRSH)
    e.and_(TMPA, TMPA, VMASK)
    e.shr_reg(TMPB, VSU(T2), VSH)
    e.or_(O2, TMPA, TMPB)
    # O3 = (T2 << rsh) & mask
    e.shl_reg(TMPA, T2, VRSH)
    e.and_(O3, TMPA, VMASK)
    # a0 = 0x400 + (pre_len >> 2) * 64
    e.ins(f"shr (1|M0) r{TMP_S1}.0<1>:ud r{PAR}.7<0;1,0>:ud 2:w")
    e.ins(f"shl (1|M0) r{TMP_S1}.0<1>:d r{TMP_S1}.0<0;1,0>:d 6:w")
    e.ins(f"add (1|M0) r{TMP_S1}.0<1>:d r{TMP_S1}.0<0;1,0>:d 0x400:ud")
    e.ins(f"mov (1|M0) r{TMP_S2}.0<1>:ud 0:ud")
    e.ins(f"add (16|M0) a0.0<1>:uw r{TMP_S2}.0<0;1,0>:uw r{TMP_S1}.0<0;1,0>:uw")
    # W[q] |= O0, then O1, O2, O3 at +64
    e.ins(f"mov (16|M0) {D(TMPW)} r[a0.0]<1;1,0>:d")
    e.or_(TMPW, TMPW, O0)
    e.ins(f"mov (16|M0) r[a0.0]<1>:d {VS(TMPW)}")
    e.ins(f"add (16|M0) a0.0<1>:uw a0.0<16;16,1>:uw 64:uw")
    e.ins(f"mov (16|M0) r[a0.0]<1>:d {VS(O1)}")
    e.ins(f"add (16|M0) a0.0<1>:uw a0.0<16;16,1>:uw 64:uw")
    e.ins(f"mov (16|M0) r[a0.0]<1>:d {VS(O2)}")
    e.ins(f"add (16|M0) a0.0<1>:uw a0.0<16;16,1>:uw 64:uw")
    e.ins(f"mov (16|M0) r[a0.0]<1>:d {VS(O3)}")
    # W14 = 0, W15 = (prefix_len + DLEN) * 8
    e.add(DLEN, DLEN, SC(PAR, 0))
    e.shl_imm(DLEN, DLEN, 3)
    e.movimm(60, "0", 'ud')  # W14 base 32+28=60
    e.movv(62, DLEN)

def mode1_block(e):
    # use_le predicate: f0.0 = (use_le != 0)
    e.ins(f"cmp (16|M0) (ne)f0.0 null<1>:d {SC(PAR, 2, 'ud')} 0:ud")
    # bswap(nonce r10) -> TMPA
    e.and_(TMPA, 10, "0xFF:ud")
    e.shl_imm(TMPA, TMPA, 24)
    e.and_(TMPB, 10, "0xFF00:ud")
    e.shl_imm(TMPB, TMPB, 8)
    e.or_(TMPA, TMPA, TMPB)
    e.and_(TMPB, 10, "0xFF0000:ud")
    e.shr_imm(TMPB, TMPB, 8)
    e.or_(TMPA, TMPA, TMPB)
    e.shr_imm(TMPB, 10, 24)
    e.or_(TMPA, TMPA, TMPB)
    # T0 = use_le ? bswap : nonce
    e.movv(T0, 10)
    e.ins(f"(f0.0) mov (16|M0) {D(T0)} {VS(TMPA)}")
    e.movimm(T1, "0x80000000", 'ud')
    e.movimm(T2, "0", 'ud')
    e.movimm(DLEN, "4", 'ud')

def mode0_block(e):
    # dlen = 1 + count(nonce >= 10^k), nonce in r10
    e.movimm(DLEN, "1", 'ud')
    for th in (10,100,1000,10000,100000,1000000,10000000,100000000,1000000000):
        # unsigned: nonces >= 2^31 must compare as large positive values
        e.ins(f"cmp (16|M0) (ge)f0.0 null<1>:ud {VSU(10)} {th}:ud")
        e.ins(f"(f0.0) add (16|M0) {D(DLEN)} {VS(DLEN)} 1:ud")
    # S0=0,S1=0,S2=0x8000
    e.movimm(S0, "0", 'ud')
    e.movimm(S1, "0", 'ud')
    e.movimm(S2, "0x8000", 'ud')
    # Split nonce into low = x % 10000 (r12) and high = x / 10000 (r6):
    # high = ((x >> 4) * 0xd1b71759) >> 41.
    X4 = slot(8)
    QHI_H = slot(7)
    e.movv(12, 10)
    e.shr_imm(X4, 12, 4)
    e.ins(f"mul (8|M0) acc0.0<1>:ud {VSU(X4)} 0x1759:uw")
    e.ins(f"mach (8|M0) {U(QHI_H)} {VSU(X4)} 0xd1b71759:ud {{AccWrEn}}")
    e.ins(f"mul (8|M0) acc0.0<1>:ud r{X4+1}.0<8;8,1>:ud 0x1759:uw")
    e.ins(f"mach (8|M8) r{QHI_H+1}.0<1>:ud r{X4+1}.0<8;8,1>:ud 0xd1b71759:ud {{AccWrEn}}")
    e.shr_imm(6, QHI_H, 9)          # high in r6
    e.ins(f"mad (16|M0) {D(12)} r12.0<8;1>:d r6.0<8;1>:d -10000:w")  # low in r12
    # two parallel /10 chains: 4 digits from low (d0..d3), 6 from high (d4..d9)
    QHI_L = slot(0)
    DIG_L = slot(1)
    DIG_H = slot(6)
    low_dest = [(S2,16),(S2,24),(S1,0),(S1,8)]
    high_dest = [(S1,16),(S1,24),(S0,0),(S0,8),(S0,16),(S0,24)]
    low_in, low_out = 12, 14
    high_in, high_out = 6, 4
    for k in range(6):
        do_low = k < 4
        if do_low:
            e.ins(f"mul (8|M0) acc0.0<1>:ud {VSU(low_in)} 0xCCCD:uw")
            e.ins(f"mach (8|M0) {U(QHI_L)} {VSU(low_in)} 0xCCCCCCCD:ud {{AccWrEn}}")
            e.ins(f"mul (8|M0) acc0.0<1>:ud r{low_in+1}.0<8;8,1>:ud 0xCCCD:uw")
            e.ins(f"mach (8|M8) r{QHI_L+1}.0<1>:ud r{low_in+1}.0<8;8,1>:ud 0xCCCCCCCD:ud {{AccWrEn}}")
        e.ins(f"mul (8|M0) acc0.0<1>:ud {VSU(high_in)} 0xCCCD:uw")
        e.ins(f"mach (8|M0) {U(QHI_H)} {VSU(high_in)} 0xCCCCCCCD:ud {{AccWrEn}}")
        e.ins(f"mul (8|M0) acc0.0<1>:ud r{high_in+1}.0<8;8,1>:ud 0xCCCD:uw")
        e.ins(f"mach (8|M8) r{QHI_H+1}.0<1>:ud r{high_in+1}.0<8;8,1>:ud 0xCCCCCCCD:ud {{AccWrEn}}")
        if do_low:
            e.shr_imm(low_out, QHI_L, 3)
        e.shr_imm(high_out, QHI_H, 3)
        if do_low:
            e.ins(f"mad (16|M0) {D(DIG_L)} r{low_in}.0<8;1>:d r{low_out}.0<8;1>:d -10:w")
            e.ins(f"add (16|M0) {D(DIG_L)} {VS(DIG_L)} 0x30:ud")
            sw, sh = low_dest[k]
            if sh:
                e.shl_imm(DIG_L, DIG_L, sh)
            e.or_(sw, sw, DIG_L)
        e.ins(f"mad (16|M0) {D(DIG_H)} r{high_in}.0<8;1>:d r{high_out}.0<8;1>:d -10:w")
        e.ins(f"add (16|M0) {D(DIG_H)} {VS(DIG_H)} 0x30:ud")
        sw, sh = high_dest[k]
        if sh:
            e.shl_imm(DIG_H, DIG_H, sh)
        e.or_(sw, sw, DIG_H)
        if do_low:
            low_in, low_out = low_out, low_in
        high_in, high_out = high_out, high_in
    # variable left shift S by s=10-dlen bytes -> T0/T1/T2
    S_s = slot(6); S_qw = slot(7); S_bsh = slot(8); S_rsh = slot(9); S_mask = slot(10)
    S_A0 = slot(11); S_A1 = slot(12); S_A2 = slot(13)
    e.ins(f"add (16|M0) {D(S_s)} -{VS(DLEN)} 10:ud")
    e.shr_imm(S_qw, S_s, 2)
    e.and_(S_bsh, S_s, "3:ud")
    e.shl_imm(S_bsh, S_bsh, 3)
    e.ins(f"add (16|M0) {D(S_rsh)} -{VS(S_bsh)} 32:ud")
    e.and_(S_rsh, S_rsh, "31:ud")
    e.ins(f"cmp (16|M0) (ne)f0.0 null<1>:d {VS(S_bsh)} 0:ud")
    e.movimm(S_mask, "0", 'ud')
    e.ins(f"(f0.0) mov (16|M0) {U(S_mask)} 0xFFFFFFFF:ud")
    # A0 = (S0 << bsh) | ((S1 >> rsh) & mask)
    S_TMP = slot(14)
    e.shl_reg(S_A0, S0, S_bsh)
    e.shr_reg(S_TMP, VSU(S1), S_rsh)
    e.and_(S_TMP, S_TMP, S_mask)
    e.or_(S_A0, S_A0, S_TMP)
    # A1 = (S1 << bsh) | ((S2 >> rsh) & mask)
    e.shl_reg(S_A1, S1, S_bsh)
    e.shr_reg(S_TMP, VSU(S2), S_rsh)
    e.and_(S_TMP, S_TMP, S_mask)
    e.or_(S_A1, S_A1, S_TMP)
    # A2 = S2 << bsh
    e.shl_reg(S_A2, S2, S_bsh)
    # select T0/T1/T2 based on qw (0,1,2)
    e.ins(f"cmp (16|M0) (eq)f0.0 null<1>:d {VS(S_qw)} 1:ud")
    e.ins(f"cmp (16|M0) (eq)f0.1 null<1>:d {VS(S_qw)} 2:ud")
    e.ins(f"cmp (16|M0) (eq)f1.0 null<1>:d {VS(S_qw)} 0:ud")
    e.movv(T0, S_A0)
    e.ins(f"(f0.0) mov (16|M0) {D(T0)} {VS(S_A1)}")
    e.ins(f"(f0.1) mov (16|M0) {D(T0)} {VS(S_A2)}")
    e.movv(T1, S_A1)
    e.ins(f"(f0.0) mov (16|M0) {D(T1)} {VS(S_A2)}")
    e.ins(f"(f0.1) mov (16|M0) {D(T1)} 0:ud")
    e.movimm(T2, "0", 'ud')
    e.ins(f"(f1.0) mov (16|M0) {D(T2)} {VS(S_A2)}")

def emit_round(e, i, phys, with_schedule, k_operand):
    a,b,c,d,ee,f,g,h = [phys[x] for x in 'abcdefgh']
    # 16 vector temp slots (r64..r94): four 3-term chains, ch, maj, plus 2 free
    A,B,C = slot(0), slot(1), slot(2)       # S1 terms/results
    D,E,F = slot(3), slot(4), slot(5)       # S0 terms/results
    G,H,I = slot(6), slot(7), slot(8)       # s0 terms/results
    J,K,L = slot(9), slot(10), slot(11)     # s1 terms/results
    M,N = slot(12), slot(13)                # ch terms
    O,P = slot(14), slot(15)                # maj terms
    W = [32+2*j for j in range(16)]
    # issue all independent rotate/shift terms first
    e.rol(A, ee, 26)
    e.rol(D, a, 30)
    e.rol(B, ee, 21)
    e.rol(E, a, 19)
    e.rol(C, ee, 7)
    e.rol(F, a, 10)
    if with_schedule:
        x = W[(i+1) % 16]; y = W[(i+14) % 16]; w9 = W[(i+9) % 16]
        e.rol(G, x, 25)
        e.rol(J, y, 15)
        e.rol(H, x, 14)
        e.rol(K, y, 13)
        e.shr_imm(I, x, 3)
        e.shr_imm(L, y, 10)
    # ch: (e & f) | (g & ~e)
    e.and_(M, ee, f)
    e.and_(N, g, f"~{VS(ee)}")
    # maj: (a & b) | (c & (a | b))
    e.and_(O, a, b)
    e.or_(P, a, b)
    e.and_(P, P, c)
    # combine the four XOR chains with interleaved ops
    e.xor(A, A, B)
    e.xor(D, D, E)
    if with_schedule:
        e.xor(G, G, H)
        e.xor(J, J, K)
    e.xor(A, A, C)
    e.xor(D, D, F)
    if with_schedule:
        e.xor(G, G, I)
        e.xor(J, J, L)
    e.or_(M, M, N)   # ch, frees N (slot13)
    e.or_(O, O, P)   # maj, frees P (slot15)
    # t1 = (h + S1) + (ch + W[i]) + K ; t2 = S0 + maj
    T1, TCHW, T2 = B, C, N
    e.add(T1, h, A)
    e.add(TCHW, M, W[i])
    e.add(T2, D, O)
    e.add(T1, T1, TCHW)
    e.add(T1, T1, k_operand)
    # new e into old d register, new a into old h register
    e.add(d, d, T1)
    e.add(h, T1, T2)
    if with_schedule:
        # new W[i] = W[i] + s0 + w9 + s1
        e.add(T1, G, w9)
        e.add(T1, T1, W[i])
        e.add(W[i], T1, J)
    # rotate mapping
    new = {}
    new['a'] = h; new['b'] = a; new['c'] = b; new['d'] = c
    new['e'] = d; new['f'] = ee; new['g'] = f; new['h'] = g
    return new

def emit_sha(e, mode):
    # Rebuild lane*4 vector in r4/r5 for the K-load addresses.  The mode 0
    # block construction reuses r4/r6/r12/r14 as decimal chain registers.
    e.ins("mov (16|M0) r4.0<1>:d r1.0<16;16,1>:uw")
    e.ins("and (16|M0) r4.0<1>:d r4.0<8;8,1>:d 15:ud")
    e.ins("shl (16|M0) r4.0<1>:d r4.0<8;8,1>:d 2:w")
    # state physical registers (a..h) start at r16/r18/.../r30
    phys = {x: 16+2*j for j,x in enumerate('abcdefgh')}
    # rounds 0..47: three 16-round iterations, K loaded from the parameter
    # surface, message schedule folded into each round
    e.ins(f"mov (1|M0) r{CNT}.0<1>:ud 3:ud")
    e.ins(f"mov (1|M0) r{KOFF}.0<1>:ud 224:ud")
    e.lab("L_loop")
    e.ins(f"add (16|M0) r{ADDR}.0<1>:d r4.0<8;8,1>:d r{KOFF}.0<0;1,0>:d")
    e.ins(f"send.dc0 (8|M0) r{KB0} r{ADDR} null 0x0 0x02110800")
    e.ins(f"add (16|M0) r{ADDR}.0<1>:d r{ADDR}.0<8;8,1>:d 32:ud")
    e.ins(f"send.dc0 (8|M0) r{KB1} r{ADDR} null 0x0 0x02110800")
    for i in range(16):
        if i < 8:
            k = SC(KB0, i, 'd')
        else:
            k = SC(KB1, i-8, 'd')
        phys = emit_round(e, i, phys, True, k)
    e.ins(f"add (1|M0) r{KOFF}.0<1>:ud r{KOFF}.0<0;1,0>:ud 64:ud")
    e.ins(f"add (1|M0) r{CNT}.0<1>:ud r{CNT}.0<0;1,0>:ud -1:ud")
    e.ins(f"cmp (16|M0) (gt)f0.0 null<1>:d r{CNT}.0<0;1,0>:d 0:ud")
    e.ins("(f0.0) while (16|M0) L_loop")
    # rounds 48..63: fully unrolled with K immediates, no message schedule
    for i in range(16):
        k = f"{K[48+i]}:ud"
        phys = emit_round(e, i, phys, False, k)

def hit_path(e):
    # digest out[0..7] into W[0..7] (r32..r46)
    for i in range(8):
        e.add(32+2*i, 16+2*i, SC(MID, i))
    # bad = OR (out_i & mask_i)
    e.movimm(slot(0), "0", 'ud')
    for i in range(8):
        e.and_(slot(1), 32+2*i, SC(MASKS, i))
        e.or_(slot(0), slot(0), slot(1))
    # invalid gid -> bad |= 1
    e.ins(f"cmp (16|M0) (ge)f0.1 null<1>:d r8.0<8;8,1>:ud r{PAR}.6<0;1,0>:ud")
    e.ins(f"(f0.1) or (16|M0) {D(slot(0))} {VS(slot(0))} 1:ud")
    # hit predicate f0.0 = (bad == 0); capture per-lane hit mask before atomic
    e.ins(f"cmp (16|M0) (eq)f0.0 null<1>:d {VS(slot(0))} 0:ud")
    e.movimm(slot(0), "0", 'ud')
    e.ins(f"(f0.0) mov (16|M0) {D(slot(0))} 1:ud")
    # atomic if any lane hit
    e.ins("mov (1|M0) r4.0<1>:ud 1:ud")
    e.ins(f"(f0.0.any16h) mov (1|M0) r{TMP_S0}.0<1>:ud r{SAVE_LO}.0<0;1,0>:ud")
    e.ins(f"(f0.0.any16h) mov (1|M0) r{TMP_S0}.1<1>:ud r{SAVE_HI}.0<0;1,0>:ud")
    e.ins(f"(f0.0.any16h) send.dc1 (1|M0) r4 r{TMP_S0} r4 0x40 0x0414A7FF")
    # combine hit mask with slot < 8
    e.ins(f"cmp (16|M0) (lt)f0.1 null<1>:d r4.0<0;1,0>:ud 8:ud")
    e.ins(f"(~f0.1) mov (16|M0) {D(slot(0))} 0:ud")
    e.ins(f"cmp (16|M0) (ne)f0.0 null<1>:d {VS(slot(0))} 0:ud")
    # nonce offset = 16 + slot*4 (untyped surface write with x, writes all SIMD16 lanes)
    e.ins(f"shl (1|M0) r{TMP_S0}.0<1>:d r4.0<0;1,0>:d 2:w")
    e.ins(f"add (1|M0) r{TMP_S0}.0<1>:d r{TMP_S0}.0<0;1,0>:d 16:ud")
    e.movv(slot(1), SC(TMP_S0, 0, 'd'))
    e.ins(f"(f0.0) send.dc1 (16|M0) null r{slot(1)} r10 0x80 0x04025E01")
    # hash offset = 48 + slot*32; xyzw writes 4 dwords per lane (8 dwords = two sends)
    e.ins(f"shl (1|M0) r{TMP_S1}.0<1>:d r4.0<0;1,0>:d 5:w")
    e.ins(f"add (1|M0) r{TMP_S1}.0<1>:d r{TMP_S1}.0<0;1,0>:d 48:ud")
    e.movv(slot(2), SC(TMP_S1, 0, 'd'))
    e.ins(f"(f0.0) send.dc1 (16|M0) null r{slot(2)} r32 0x200 0x04025001")
    e.ins(f"add (1|M0) r{TMP_S1}.0<1>:d r{TMP_S1}.0<0;1,0>:d 16:ud")
    e.movv(slot(2), SC(TMP_S1, 0, 'd'))
    e.ins(f"(f0.0) send.dc1 (16|M0) null r{slot(2)} r40 0x200 0x04025001")

def epilogue(e):
    e.ins(f"mov (8|M0) r{EOTREG}.0<1>:f r3.0<8;8,1>:f")
    e.ins("send.dc0 (8|M0) r4 r3 null 0x0 0x0219E000")
    e.ins("mov (8|M0) null<1>:ud r4.0<8;8,1>:ud")
    e.ins("mov (16|M0) acc0.0<1>:f 0.0:f")
    e.ins(f"send.ts (1|M0) null r{EOTREG} null 0x0 0x02000010 {{EOT}}")
    e.ins("nop")

ASM_HEADER = {
    1: """// sha256_pow_sha.asm - gen12lp (Xe-LP) SHA-256 PoW kernel, mode 1.
//
// Hand-written Intel GEN assembly for the raw i915 backend.
// Generated by tools/gen_i915_asm.py.  Do not edit by hand.
//
// mode 1 message: prefix || u32 nonce (LE if use_le else BE) || 0x80 || length
// One thread = SIMD16 = 16 candidate nonces.  The host supplies the fixed
// prefix words (p+128), the digest masks (p+192) and the K table (p+224).
// Rounds 0..47 run in a three-iteration 16-round loop; rounds 48..63 are
// unrolled with K immediates.  The hit path uses one atomic increment per
// thread and untyped surface writes for SIMD16-safe result stores.
//
// Assemble: iga64 -p 12p1 -Xauto-deps -Xautocompact -a sha256_pow_sha.asm -o sha256_pow_sha.krn
""",
    0: """// sha256_pow_fast.asm - gen12lp (Xe-LP) SHA-256 PoW kernel, mode 0.
//
// Hand-written Intel GEN assembly for the raw i915 backend.
// Generated by tools/gen_i915_asm.py.  Do not edit by hand.
//
// mode 0 message: prefix || decimal(nonce) || 0x80 || length
// One thread = SIMD16 = 16 candidate nonces.  Decimal conversion splits the
// nonce at 10^4 into two parallel division-by-10 chains (4 and 6 digits).
// Rounds 0..47 run in a three-iteration 16-round loop; rounds 48..63 are
// unrolled with K immediates.  The hit path uses one atomic increment per
// thread and untyped surface writes for SIMD16-safe result stores.
//
// Assemble: iga64 -p 12p1 -Xauto-deps -Xautocompact -a sha256_pow_fast.asm -o sha256_pow_fast.krn
""",
}

def build(mode):
    e = E()
    e.raw(ASM_HEADER[mode])
    e.lab("L0")
    prologue(e)
    broadcast_w_and_state(e)
    if mode == 1:
        mode1_block(e)
    else:
        mode0_block(e)
    place_block(e)
    emit_sha(e, mode)
    hit_path(e)
    epilogue(e)
    return e.text()

def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

def _ref_block_words(pre_bytes, prefix_len, mode, nonce, use_le):
    pre_len = prefix_len % 64
    blk = bytearray(64)
    blk[:pre_len] = pre_bytes[:pre_len]
    if mode == 0:
        tail = str(nonce).encode()
    else:
        v = nonce & 0xFFFFFFFF
        tail = v.to_bytes(4, 'little' if use_le else 'big')
    blk[pre_len:pre_len + len(tail)] = tail
    blk[pre_len + len(tail)] = 0x80
    bits = (prefix_len + len(tail)) * 8
    blk[56:64] = bits.to_bytes(8, 'big')
    return [int.from_bytes(blk[4*i:4*i+4], 'big') for i in range(16)]

def _sim_block_words(pre_bytes, prefix_len, mode, nonce, use_le):
    """Model the kernel's fast block construction (F + T placement + length)."""
    pre_len = prefix_len % 64
    blk = bytearray(64)
    blk[:pre_len] = pre_bytes[:pre_len]
    w = [int.from_bytes(blk[4*i:4*i+4], 'big') for i in range(16)]
    if mode == 0:
        dlen = 1
        for th in (10, 100, 1000, 10000, 100000, 1000000, 10000000,
                   100000000, 1000000000):
            if nonce >= th:
                dlen += 1
        low = nonce % 10000
        high = nonce // 10000
        digits = [0]*10
        v = low
        for k in range(4):
            digits[k] = v % 10
            v //= 10
        v = high
        for k in range(6):
            digits[4+k] = v % 10
            v //= 10
        sbytes = bytes([(digits[9-i] + 0x30) for i in range(10)] + [0x80, 0])
        S = int.from_bytes(sbytes, 'big')
        T = (S << (8 * (10 - dlen))) & ((1 << 96) - 1)
        T0, T1, T2 = (T >> 64) & 0xFFFFFFFF, (T >> 32) & 0xFFFFFFFF, T & 0xFFFFFFFF
        bits = (prefix_len + dlen) * 8
    else:
        v = nonce & 0xFFFFFFFF
        nw = int.from_bytes(v.to_bytes(4, 'little' if use_le else 'big'), 'big')
        T0, T1, T2 = nw, 0x80000000, 0
        bits = (prefix_len + 4) * 8
    sh = 8 * (pre_len & 3)
    rsh = (32 - sh) & 31
    mask = 0xFFFFFFFF if sh else 0
    O0 = (T0 >> sh) & 0xFFFFFFFF
    O1 = (((T0 << rsh) & 0xFFFFFFFF) & mask) | ((T1 >> sh) & 0xFFFFFFFF)
    O2 = (((T1 << rsh) & 0xFFFFFFFF) & mask) | ((T2 >> sh) & 0xFFFFFFFF)
    O3 = ((T2 << rsh) & 0xFFFFFFFF) & mask
    q = pre_len >> 2
    w[q] |= O0
    w[q+1] = O1
    w[q+2] = O2
    w[q+3] = O3
    w[14] = 0
    w[15] = bits & 0xFFFFFFFF
    return w

def _ring_sha_words(block_words, iv):
    """Model the kernel's 3x16-round loop + 16-round final block."""
    w = list(block_words)
    st = list(iv)
    def do_round(k, wi):
        a, b, c, d, e, f, g, h = st
        s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ ((~e) & g)
        t1 = (h + s1 + ch + k + wi) & 0xFFFFFFFF
        s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) | (c & (a | b))
        t2 = (s0 + maj) & 0xFFFFFFFF
        st[:] = [(t1 + t2) & 0xFFFFFFFF, a, b, c,
                 (d + t1) & 0xFFFFFFFF, e, f, g]
    for it in range(3):
        for i in range(16):
            do_round(K[16*it + i], w[i])
            x = w[(i + 1) % 16]
            y = w[(i + 14) % 16]
            w9 = w[(i + 9) % 16]
            s0 = _rotr(x, 7) ^ _rotr(x, 18) ^ (x >> 3)
            s1 = _rotr(y, 17) ^ _rotr(y, 19) ^ (y >> 10)
            w[i] = (w[i] + s0 + w9 + s1) & 0xFFFFFFFF
    for i in range(16):
        do_round(K[48 + i], w[i])
    return [(st[j] + iv[j]) & 0xFFFFFFFF for j in range(8)]

def selftest():
    rng = random.Random(0x5A17)
    # 32-bit division magic checks
    for x in ([0, 1, 9, 10, 99, 100, 999999999, 0x7FFFFFFF,
               0x80000000, 0xFFFFFFFF] + [rng.getrandbits(32) for _ in range(20000)]):
        if ((x * 0xCCCCCCCD) >> 35) != x // 10:
            raise SystemExit("selftest: /10 magic failed for %#x" % x)
        if (((x >> 4) * 0xD1B71759) >> 41) != x // 10000:
            raise SystemExit("selftest: /10000 magic failed for %#x" % x)
    # block construction, including 10-digit nonces and all pre_len positions
    for trial in range(3000):
        mode = rng.choice((0, 1))
        pre_len = rng.randint(0, 35 if mode == 0 else 51)
        prefix_len = pre_len + 64 * rng.randint(0, 4)
        pre = bytes(rng.getrandbits(8) for _ in range(pre_len))
        if rng.random() < 0.3:
            nonce = rng.choice((0, 1, 9999, 10000, 999999, 1000000,
                                1234567890, 0xFFFFFFFF))
        else:
            nonce = rng.getrandbits(32)
        use_le = rng.randint(0, 1)
        ref = _ref_block_words(pre, prefix_len, mode, nonce, use_le)
        got = _sim_block_words(pre, prefix_len, mode, nonce, use_le)
        if got != ref:
            raise SystemExit("selftest: block mismatch mode=%d nonce=%#x pre_len=%d"
                             % (mode, nonce, pre_len))
    # SHA round loop + message-schedule ring against hashlib
    import hashlib
    iv = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
          0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
    for mode in (0, 1):
        for use_le in (0, 1):
            for nonce in (0, 1, 85, 999999, 1000000, 1234567890, 0xFFFFFFFF):
                if mode == 0:
                    msg = str(nonce).encode()
                else:
                    v = nonce & 0xFFFFFFFF
                    msg = v.to_bytes(4, 'little' if use_le else 'big')
                words = _sim_block_words(b'', 0, mode, nonce, use_le)
                got = _ring_sha_words(words, iv)
                d = hashlib.sha256(msg).digest()
                want = [int.from_bytes(d[4*i:4*i+4], 'big') for i in range(8)]
                if got != want:
                    raise SystemExit("selftest: SHA digest mismatch mode=%d "
                                     "use_le=%d nonce=%#x" % (mode, use_le, nonce))
    print("selftest OK: block construction, /10 and /10000 magic, SHA-256 ring")
    gen_i915_hashx.selftest()
    gen_i915_hashx_jit.selftest()

def c_array(data, name, per_line=16):
    lines = []
    for i in range(0, len(data), per_line):
        chunk = data[i:i + per_line]
        lines.append("    " + ", ".join("0x%02x" % b for b in chunk) + ",")
    return ("static const unsigned char %s[%d] = {\n%s\n};\n"
            % (name, len(data), "\n".join(lines)))

def emit_header(out_dir, sha_text, fast_text, hashx_text):
    const_bytes = b"".join(struct.pack("<I", k) for k in K)
    hdr = """/*
 * i915_kernel.h - GENERATED by tools/gen_i915_asm.py.  Do not edit.
 *
 * Hand-written Intel gen12lp assembly kernels for the raw i915 backend:
 *   anubis_i915_kernel_sha_text  - mode 1, raw 4-byte nonce
 *   anubis_i915_kernel_fast_text - mode 0, decimal nonce
 *   anubis_i915_kernel_hashx_text - SIMD16 HashX interpreter
 * The bytes were assembled with iga64 -p 12p1 -Xauto-deps -Xautocompact.
 * The library embeds them, so no IGA/IGC/OpenCL/Mesa dependency is needed
 * at build or run time; only `make i915-kernel` needs iga64.
 */
#ifndef ANUBIS_I915_KERNEL_H
#define ANUBIS_I915_KERNEL_H

#define ANUBIS_I915_KERNEL_SHA_TEXT_SIZE %d
#define ANUBIS_I915_KERNEL_FAST_TEXT_SIZE %d
#define ANUBIS_I915_KERNEL_HASHX_TEXT_SIZE %d
#define ANUBIS_I915_CONST_SIZE %d
#define ANUBIS_I915_SIMD 16
#define ANUBIS_I915_GRF_COUNT 128
#define ANUBIS_I915_GRF_SIZE 32
#define ANUBIS_I915_NUM_LOCAL_ID_CHANNELS 3
#define ANUBIS_I915_PER_THREAD_DATA_SIZE 96
#define ANUBIS_I915_CROSS_THREAD_DATA_SIZE 96
#define ANUBIS_I915_LOCAL_SIZE 256
#define ANUBIS_I915_THREADS_PER_GROUP 16
#define ANUBIS_I915_INDIRECT_DATA_LENGTH 0x680
#define ANUBIS_I915_PAYLOAD_LOCAL_ID_OFFSET 96
#define ANUBIS_I915_PAYLOAD_GLOBAL_ID_OFFSET 0
#define ANUBIS_I915_PAYLOAD_LOCAL_SIZE_OFFSET 12
#define ANUBIS_I915_PAYLOAD_ENQUEUED_LOCAL_SIZE_OFFSET 32
#define ANUBIS_I915_PAYLOAD_ARG0_OFFSET 48
#define ANUBIS_I915_PAYLOAD_ARG1_OFFSET 56
#define ANUBIS_I915_PAYLOAD_CONST_BASE_OFFSET 64
#define ANUBIS_I915_PAYLOAD_PRIVATE_BASE_OFFSET 72
#define ANUBIS_I915_PAYLOAD_BUFFER_OFFSET_OFFSET 80
#define ANUBIS_I915_BTI_ARG0 0
#define ANUBIS_I915_BTI_ARG1 1

""" % (len(sha_text), len(fast_text), len(hashx_text), len(const_bytes))
    hdr += c_array(sha_text, "anubis_i915_kernel_sha_text")
    hdr += "\n"
    hdr += c_array(fast_text, "anubis_i915_kernel_fast_text")
    hdr += "\n"
    hdr += c_array(hashx_text, "anubis_i915_kernel_hashx_text")
    hdr += "\n"
    hdr += c_array(const_bytes, "anubis_i915_kernel_const")
    hdr += "\n#endif\n"
    (out_dir / "i915_kernel.h").write_text(hdr)

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", default=str(ROOT / "src" / "i915"),
                    help="directory for the .asm sources and i915_kernel.h")
    ap.add_argument("--iga", default=os.environ.get("IGA64") or shutil.which("iga64"),
                    help="path to iga64 (default: $IGA64 or iga64 on PATH)")
    ap.add_argument("--asm-only", action="store_true",
                    help="only write the .asm sources, do not assemble")
    ap.add_argument("--selftest", action="store_true",
                    help="run Python self-checks and exit")
    args = ap.parse_args(argv)
    if args.selftest:
        selftest()
        return 0
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    asm_sha = out_dir / "sha256_pow_sha.asm"
    asm_fast = out_dir / "sha256_pow_fast.asm"
    asm_hashx = out_dir / "hashx_pow.asm"
    asm_sha.write_text(build(1))
    asm_fast.write_text(build(0))
    asm_hashx.write_text(gen_i915_hashx.build())
    print("wrote %s" % asm_sha)
    print("wrote %s" % asm_fast)
    print("wrote %s" % asm_hashx)
    if args.asm_only:
        return 0
    if not args.iga:
        raise SystemExit("gen_i915_asm: iga64 not found; install libigc2-tools "
                         "(or set IGA64 / --iga) to assemble the kernels")
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        sha_krn = td / "sha256_pow_sha.krn"
        fast_krn = td / "sha256_pow_fast.krn"
        hashx_krn = td / "hashx_pow.krn"
        for asm, krn in ((asm_sha, sha_krn), (asm_fast, fast_krn),
                         (asm_hashx, hashx_krn)):
            subprocess.run([args.iga, "-p", "12p1", "-Xauto-deps",
                            "-Xautocompact", "-a", str(asm), "-o", str(krn)],
                           check=True)
        sha_text = sha_krn.read_bytes()
        fast_text = fast_krn.read_bytes()
        hashx_text = hashx_krn.read_bytes()
    if not sha_text or not fast_text or not hashx_text:
        raise SystemExit("gen_i915_asm: assembler produced empty output")
    emit_header(out_dir, sha_text, fast_text, hashx_text)
    print("wrote %s (%d + %d + %d kernel bytes, %d const bytes)"
          % (out_dir / "i915_kernel.h", len(sha_text), len(fast_text),
             len(hashx_text), 256))
    gen_i915_hashx_jit.main(["--iga", args.iga,
                             "--out", str(out_dir / "hashx_jit_templates.h")])
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

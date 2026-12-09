#!/usr/bin/env python3
"""Model the generated EE MMI assembly in Python and check it against hashlib.

This does not replace running on a PS2, but it executes every instruction in
src/sony/ps2/sha256_mmi.S with 128-bit registers modelled as four 32-bit lanes. It
catches schedule/rotation/offset mistakes in the generated code before the
ELF ever reaches a console.

    python3 tools/test_ps2_mmi_asm.py   (from the repo root)
"""

import hashlib
import os
import re
import sys

ASM = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                   "..", "src", "sony", "ps2", "sha256_mmi.S")

K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]
IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

M32 = 0xFFFFFFFF


def parse_reg(tok):
    tok = tok.strip()
    names = {
        "$zero": 0, "$at": 1, "$v0": 2, "$v1": 3,
        "$a0": 4, "$a1": 5, "$a2": 6, "$a3": 7,
        # n32 aliases, matching the assembler's own mapping
        "$a4": 8, "$a5": 9, "$a6": 10, "$a7": 11,
        "$t0": 12, "$t1": 13, "$t2": 14, "$t3": 15,
        "$t8": 24, "$t9": 25, "$s0": 16, "$s1": 17, "$s2": 18,
        "$s3": 19, "$s4": 20, "$s5": 21, "$s6": 22, "$s7": 23,
        "$gp": 28, "$sp": 29, "$fp": 30, "$ra": 31,
    }
    if tok in names:
        return names[tok]
    if tok.startswith("$") and tok[1:].isdigit():
        return int(tok[1:])
    raise ValueError(f"register {tok}")


class Machine:
    def __init__(self, code):
        self.mem = bytearray(1 << 22)
        self.sp0 = None
        self.regs = [[0, 0, 0, 0] for _ in range(32)]
        self.lines = []
        self.jump = None

        label = None
        for raw in code.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if line.endswith(":"):
                label = line[:-1]
                self.lines.append(("label", label))
                continue
            if line.startswith("."):
                continue
            self.lines.append(("ins", line))
        self.labels = {}
        for i, (kind, val) in enumerate(self.lines):
            if kind == "label":
                self.labels[val] = i

    def lane(self, r):
        return self.regs[parse_reg(r)]

    def set_lane(self, r, lanes):
        self.regs[parse_reg(r)] = [x & M32 for x in lanes]

    def addr(self, base, off):
        return (self.regs[parse_reg(base)][0] | (self.regs[parse_reg(base)][1] << 32)) + off

    def load(self, addr, size):
        return int.from_bytes(self.mem[addr:addr + size], "little")

    def store(self, addr, size, value):
        self.mem[addr:addr + size] = (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little")

    def run(self, wvec, kvec, ivvec, out_addr=0x21000, max_steps=100000):
        # memory maps
        waddr, kaddr, iaddr = 0x20000, 0x22000, 0x23000
        for i in range(16):
            for lane in range(4):
                self.store(waddr + i * 16 + lane * 4, 4, wvec[i][lane])
        for i, k in enumerate(kvec):
            for lane in range(4):
                self.store(kaddr + i * 16 + lane * 4, 4, k)
        for i, v in enumerate(ivvec):
            for lane in range(4):
                self.store(iaddr + i * 16 + lane * 4, 4, v)

        self.sp0 = 0x001ff458          # a real EE stack: high, not 16-aligned
        self.set_lane("$sp", [self.sp0, 0, 0, 0])
        self.set_lane("$a0", [waddr, 0, 0, 0])
        self.set_lane("$a1", [out_addr, 0, 0, 0])
        self.set_lane("$a2", [kaddr, 0, 0, 0])
        self.set_lane("$a3", [iaddr, 0, 0, 0])
        self.set_lane("$ra", [0x1234, 0, 0, 0])

        pc = 0
        steps = 0
        while pc < len(self.lines):
            steps += 1
            if steps > max_steps:
                raise RuntimeError("step limit")
            kind, val = self.lines[pc]
            if kind == "label":
                pc += 1
                continue
            pc += 1
            self.jump = None
            self.exec(val)
            if self.jump is not None:
                pc = self.jump
            if self.regs[31][0] == 0x1234 and val.startswith("jr"):
                sp = self.regs[29][0] | (self.regs[29][1] << 32)
                if sp != self.sp0:
                    raise AssertionError(f"sp not restored: {sp:#x} != {self.sp0:#x}")
                break
        return [[self.load(out_addr + i * 16 + lane * 4, 4) for lane in range(4)]
                for i in range(8)]

    def exec(self, text):
        m = re.match(r"(\w+)\s+(.*)$", text)
        if not m:
            return
        op, rest = m.group(1), m.group(2)
        args = [a.strip() for a in rest.split(",")]

        if op in ("psrlw", "psllw"):
            d, s, sa = parse_reg(args[0]), parse_reg(args[1]), int(args[2], 0)
            a = self.regs[s]
            self.regs[d] = [((x >> sa) if op == "psrlw" else (x << sa)) & M32 for x in a]
            return
        if op in ("por", "pxor", "pand", "paddw"):
            d, s, t = parse_reg(args[0]), parse_reg(args[1]), parse_reg(args[2])
            a, b = self.regs[s], self.regs[t]
            if op == "por":
                self.regs[d] = [x | y for x, y in zip(a, b)]
            elif op == "pxor":
                self.regs[d] = [x ^ y for x, y in zip(a, b)]
            elif op == "pand":
                self.regs[d] = [x & y for x, y in zip(a, b)]
            else:
                self.regs[d] = [(x + y) & M32 for x, y in zip(a, b)]
            return
        if op in ("lq", "sq", "ld", "sd", "lw", "sw"):
            d = parse_reg(args[0])
            mm = re.match(r"(-?\w+)\((\$\w+|\$\d+)\)", args[1])
            if not mm:
                raise ValueError(f"operand {args[1]}")
            off = int(mm.group(1), 0)
            a = self.addr(mm.group(2), off)
            if mm.group(2) in ("$sp", "$29"):
                need = 15 if op in ("lq", "sq") else 7   # lq/sq 16, ld/sd 8
                if a & need:
                    raise AssertionError(
                        f"{op} at {a:#x} is not {need + 1}-byte aligned")
                if not (self.sp0 - 4096 <= a < self.sp0 + 16):
                    raise AssertionError(
                        f"{op} at {a:#x} is outside the stack frame below {self.sp0:#x}")
            if op == "lq":
                self.regs[d] = [self.load(a + i * 4, 4) for i in range(4)]
            elif op == "sq":
                for i in range(4):
                    self.store(a + i * 4, 4, self.regs[d][i])
            elif op in ("ld", "sd"):
                if op == "ld":
                    v = self.load(a, 8)
                    self.regs[d] = [v & M32, (v >> 32) & M32, 0, 0]
                else:
                    self.store(a, 8, self.regs[d][0] | (self.regs[d][1] << 32))
            else:
                if op == "lw":
                    self.regs[d] = [self.load(a, 4), 0, 0, 0]
                else:
                    self.store(a, 4, self.regs[d][0])
            return
        if op in ("dsll", "dsrl", "dsra"):
            d, s, sa = parse_reg(args[0]), parse_reg(args[1]), int(args[2], 0)
            v = self.regs[s][0] | (self.regs[s][1] << 32)
            if op == "dsll":
                v = (v << sa) & 0xFFFFFFFFFFFFFFFF
            elif op == "dsrl":
                v = v >> sa
            else:
                v = (v >> sa) | (((1 << sa) - 1) << (64 - sa)) if sa else v
            self.regs[d] = [v & M32, (v >> 32) & M32, 0, 0]
            return

        if op in ("daddiu", "addiu", "andi"):
            d, s, imm = parse_reg(args[0]), parse_reg(args[1]), int(args[2], 0)
            v = self.regs[s][0] | (self.regs[s][1] << 32)
            if op == "daddiu":
                v = (v + imm) & 0xFFFFFFFFFFFFFFFF
                self.regs[d] = [v & M32, (v >> 32) & M32, 0, 0]
            elif op == "addiu":
                v = (v + imm) & M32
                self.regs[d] = [v, 0, 0, 0]
            else:
                self.regs[d] = [(self.regs[s][0] & imm) & M32, 0, 0, 0]
            return
        if op == "bne":
            s, t = parse_reg(args[0]), parse_reg(args[1])
            target = args[2]
            a = self.regs[s][0] | (self.regs[s][1] << 32)
            b = self.regs[t][0] | (self.regs[t][1] << 32)
            if a != b:
                self.jump = self.labels[target]
            return
        if op == "nop":
            return
        if op == "jr":
            return
        raise ValueError(f"instruction {op}")


def bswap32(x):
    return int.from_bytes(x.to_bytes(4, "little"), "big")


def make_wvec(raw, nonce0, use_le):
    # Same construction as ps2_sha_setup()/ps2_sha_scan_mmi().
    block = bytearray(64)
    block[:len(raw)] = raw
    total = len(raw) + 4
    block[total] = 0x80
    block[60:64] = ((total * 8) & 0xFFFFFFFF).to_bytes(4, "big")
    words = [int.from_bytes(block[i * 4:i * 4 + 4], "big") for i in range(16)]
    nw = len(raw) // 4
    wvec = [[w] * 4 for w in words]
    for lane in range(4):
        n = (nonce0 + lane) & M32
        wvec[nw][lane] = bswap32(n) if use_le else n
    return wvec


def digest_bytes(words):
    out = bytearray(32)
    for i, w in enumerate(words):
        out[i * 4:i * 4 + 4] = w.to_bytes(4, "big")
    return bytes(out)


def main():
    code = open(ASM).read()
    machine = Machine(code)
    # The machine is stateful; rebuild for each vector.
    tests = 0
    for use_le in (0, 1):
        for raw_len in (32, 40):
            for nonce0 in (0, 0xFFFF, 0xFFFFFFFC):
                raw = bytes((i * 37 + raw_len) & 0xFF for i in range(raw_len))
                wvec = make_wvec(raw, nonce0, use_le)
                m = Machine(code)
                raw_out = m.run(wvec, K, IV)
                # run() returns vectors (memory order); transpose to per-lane words.
                got_words = [[raw_out[j][lane] for j in range(8)]
                             for lane in range(4)]
                for lane in range(4):
                    n = (nonce0 + lane) & M32
                    msg = raw + n.to_bytes(4, "little" if use_le else "big")
                    want = hashlib.sha256(msg).digest()
                    got = digest_bytes(got_words[lane])
                    tests += 1
                    if got != want:
                        print(f"FAIL raw_len={raw_len} le={use_le} "
                              f"nonce={n} lane={lane}")
                        print(" want", want.hex())
                        print(" got ", got.hex())
                        return 1
    print(f"ok   {tests} four-lane MMI vectors match hashlib")
    return 0


if __name__ == "__main__":
    sys.exit(main())

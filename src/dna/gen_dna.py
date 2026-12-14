#!/usr/bin/env python3
"""Generate sha256.dna: SHA-256 as a DNA strand-displacement threshold circuit.

Every wire is a *signal strand* encoded by a unique 20-nt domain.  A bit is
dual-rail: wire pair (T, F) with exactly one of the two signal strands present.
NOT is therefore free (swap the rails).  Logic is done by seesaw threshold
gates: a gate with threshold k and n input strands releases its output strand
when at least k of its inputs are present.

The file written here is the gate netlist consumed by `simdna`:

    magic "DNA1"                   4 bytes
    u32 n_input_bytes (= 68)
    u32 n_gates
    u32 n_output_bits (= 256)
    u32 gate_record_size (= 16)
    n_gates x 16 bytes:            u8 threshold, u8 n_inputs, u16 pad,
                                   u32 input[3]
    n_output_bits x u32            wire ids of the digest bits (MSB-first)

Wire numbering:
    0 = constant FALSE (0)
    1 = constant TRUE  (all lanes 1)
    2..1089 = 68 input bytes, byte j bit b (LSB-first):
              true rail at 2 + (j*8 + b)*2, false rail next to it
    gates x 16= output i is wire 1090 + i

Each wire's DNA domain is `dna_domain(wire_id)`; run `python3 gen_dna.py
--strand N` to print it and its Watson-Crick complement.
"""
from __future__ import annotations

import argparse
import struct
import sys

MAGIC = b"DNA1"
CONST_F = 0
CONST_T = 1
N_INPUT_BYTES = 68
N_INPUT_WIRES = 2 + N_INPUT_BYTES * 8 * 2  # 1090
BASE = N_INPUT_WIRES

# SHA-256 constants
K_HEX = """
428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5
d807aa98 12835b01 243185be 550c7dc3 72be5d74 80deb1fe 9bdc06a7 c19bf174
e49b69c1 efbe4786 0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da
983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147 06ca6351 14292967
27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85
a2bfe8a1 a81a664b c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070
19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3
748f82ee 78a5636f 84c87814 8cc70208 90befffa a4506ceb bef9a3f7 c67178f2
"""
IV_HEX = """
6a09e667 bb67ae85 3c6ef372 a54ff53a 510e527f 9b05688c 1f83d9ab 5be0cd19
"""
K = [int(w, 16) for w in K_HEX.split()]
IV = [int(w, 16) for w in IV_HEX.split()]
assert len(K) == 64 and len(IV) == 8

# A domain is 2 fixed nt followed by nine 2-nt codons, 20 nt total.  The first
# base of every codon is A or C, so no domain contains the substring GT.  All
# domains start with AC, whose reverse complement is GT at the end of the
# reverse strand.  Therefore no domain can equal another domain's reverse
# complement (or its own), and the nine 3-bit codon digits make every wire id
# unique.  All four bases are used.
DOMAIN_PREFIX = "AC"
DOMAIN_CODONS = ("AC", "CA", "AG", "AT", "CC", "CG", "CT", "AA")
DOMAIN_LEN = 20


def dna_domain(wire_id: int) -> str:
    if not 0 <= wire_id < 8**9:
        raise ValueError("wire id does not fit in nine 3-bit codons")
    n = wire_id
    chars = []
    for _ in range(9):
        chars.append(DOMAIN_CODONS[n & 7])
        n >>= 3
    return DOMAIN_PREFIX + "".join(reversed(chars))


_COMP = str.maketrans("ACGT", "TGCA")


def revcomp(seq: str) -> str:
    return seq.translate(_COMP)[::-1]


# A bit is a pair (true_wire, false_wire).
ZERO = (CONST_F, CONST_T)
ONE = (CONST_T, CONST_F)


class Circuit:
    def __init__(self):
        # each gate: (threshold, (input wires...))
        self.gates: list[tuple[int, tuple[int, ...]]] = []

    # ---- raw gates -----------------------------------------------------
    def gate(self, threshold: int, inputs: tuple[int, ...]) -> int:
        idx = len(self.gates)
        self.gates.append((threshold, inputs))
        return BASE + idx

    # ---- helpers -------------------------------------------------------
    @staticmethod
    def is_zero(b):
        return b[0] == CONST_F and b[1] == CONST_T

    @staticmethod
    def is_one(b):
        return b[0] == CONST_T and b[1] == CONST_F

    @staticmethod
    def notb(b):
        return (b[1], b[0])

    def and2(self, a, b):
        if self.is_zero(a) or self.is_zero(b):
            return ZERO
        if self.is_one(a):
            return b
        if self.is_one(b):
            return a
        if a == b:
            return a
        if a == self.notb(b):
            return ZERO
        t = self.gate(2, (a[0], b[0]))
        f = self.gate(1, (a[1], b[1]))
        return (t, f)

    def or2(self, a, b):
        if self.is_one(a) or self.is_one(b):
            return ONE
        if self.is_zero(a):
            return b
        if self.is_zero(b):
            return a
        if a == b:
            return a
        if a == self.notb(b):
            return ONE
        t = self.gate(1, (a[0], b[0]))
        f = self.gate(2, (a[1], b[1]))
        return (t, f)

    def xor2(self, a, b):
        if self.is_zero(a):
            return b
        if self.is_zero(b):
            return a
        if self.is_one(a):
            return self.notb(b)
        if self.is_one(b):
            return self.notb(a)
        if a == b:
            return ZERO
        if a == self.notb(b):
            return ONE
        # T = (aT & bF) | (aF & bT); F = (aT & bT) | (aF & bF)
        g1 = self.gate(2, (a[0], b[1]))
        g2 = self.gate(2, (a[1], b[0]))
        t = self.gate(1, (g1, g2))
        g3 = self.gate(2, (a[0], b[0]))
        g4 = self.gate(2, (a[1], b[1]))
        f = self.gate(1, (g3, g4))
        return (t, f)

    def xor3(self, a, b, c):
        return self.xor2(self.xor2(a, b), c)

    def xor_word(self, a, b):
        return [self.xor2(x, y) for x, y in zip(a, b)]

    def xor3_word(self, a, b, c):
        return self.xor_word(self.xor_word(a, b), c)

    def maj3(self, a, b, c):
        if self.is_zero(a):
            return self.and2(b, c)
        if self.is_zero(b):
            return self.and2(a, c)
        if self.is_zero(c):
            return self.and2(a, b)
        if self.is_one(a):
            return self.or2(b, c)
        if self.is_one(b):
            return self.or2(a, c)
        if self.is_one(c):
            return self.or2(a, b)
        if a == b or a == c:
            return a
        if b == c:
            return b
        # majority T = at least 2 T; F = at least 2 F
        t = self.gate(2, (a[0], b[0], c[0]))
        f = self.gate(2, (a[1], b[1], c[1]))
        return (t, f)

    def ch(self, e, f, g):
        if self.is_one(e):
            return f
        if self.is_zero(e):
            return g
        # (e & f) | (~e & g) on each rail
        p = self.gate(2, (e[0], f[0]))
        q = self.gate(2, (e[1], g[0]))
        t = self.gate(1, (p, q))
        r = self.gate(2, (e[0], f[1]))
        s = self.gate(2, (e[1], g[1]))
        ff = self.gate(1, (r, s))
        return (t, ff)

    def add(self, a, b):
        out = []
        carry = ZERO
        for i in range(32):
            p = self.xor2(a[i], b[i])
            s = self.xor2(p, carry)
            c = self.maj3(a[i], b[i], carry)
            out.append(s)
            carry = c
        return out

    def add_many(self, *words):
        out = words[0]
        for w in words[1:]:
            out = self.add(out, w)
        return out

    # ---- SHA-256 operations -------------------------------------------
    @staticmethod
    def rotr(w, n):
        return w[n:] + w[:n]

    @staticmethod
    def shr(w, n):
        return w[n:] + [ZERO] * n

    def sigma0(self, x):
        return self.xor3_word(self.rotr(x, 2), self.rotr(x, 13), self.rotr(x, 22))

    def sigma1(self, x):
        return self.xor3_word(self.rotr(x, 6), self.rotr(x, 11), self.rotr(x, 25))

    def small_sigma0(self, x):
        return self.xor3_word(self.rotr(x, 7), self.rotr(x, 18), self.shr(x, 3))

    def small_sigma1(self, x):
        return self.xor3_word(self.rotr(x, 17), self.rotr(x, 19), self.shr(x, 10))


def const_bit(v: int):
    return ONE if v else ZERO


def const_word(v: int):
    return [const_bit((v >> k) & 1) for k in range(32)]


def input_bit(byte_idx: int, bit_in_byte: int):
    pair = 2 + (byte_idx * 8 + bit_in_byte) * 2
    return (pair, pair + 1)


def padding_byte(byte_idx: int) -> int:
    """Byte ``byte_idx`` of the padded 68-byte message (128 bytes total)."""
    assert 0 <= byte_idx < 128
    if byte_idx < 68:
        raise AssertionError("input byte")
    if byte_idx == 68:
        return 0x80
    if byte_idx >= 120:
        length = (68 * 8).to_bytes(8, "big")
        return length[byte_idx - 120]
    return 0


def block_word(c, block: int, wi: int):
    """32 bits of padded message block ``block`` word ``wi``, LSB-first."""
    bits = []
    for k in range(32):
        byte_in_word = 3 - k // 8
        bit_in_byte = k % 8
        byte_global = block * 64 + wi * 4 + byte_in_word
        if byte_global < 68:
            bits.append(input_bit(byte_global, bit_in_byte))
        else:
            bits.append(const_bit((padding_byte(byte_global) >> bit_in_byte) & 1))
    return bits


def compress(c, block_words, state):
    W = list(block_words)
    for t in range(16, 64):
        s0 = c.small_sigma0(W[t - 15])
        s1 = c.small_sigma1(W[t - 2])
        W.append(c.add_many(W[t - 16], s0, W[t - 7], s1))
    a, b, d, e, f, g, h = (None,) * 7
    a, b, cc, d, e, f, g, h = state
    for t in range(64):
        S1 = c.sigma1(e)
        ch = [c.ch(e[i], f[i], g[i]) for i in range(32)]
        t1 = c.add_many(h, S1, ch, const_word(K[t]), W[t])
        S0 = c.sigma0(a)
        maj = [c.maj3(a[i], b[i], cc[i]) for i in range(32)]
        t2 = c.add(S0, maj)
        h, g, f, e, d, cc, b, a = g, f, e, c.add(d, t1), cc, b, a, c.add(t1, t2)
    working = [a, b, cc, d, e, f, g, h]
    return [c.add(state[i], working[i]) for i in range(8)]


def build() -> Circuit:
    c = Circuit()
    state = [const_word(v) for v in IV]
    # block 0: the 64 randomData bytes
    words0 = [block_word(c, 0, i) for i in range(16)]
    state = compress(c, words0, state)
    # block 1: 4 nonce bytes || 0x80 || zeros || 0x220 length
    words1 = [block_word(c, 1, i) for i in range(16)]
    state = compress(c, words1, state)
    outputs = []
    for wi in range(8):
        for j in range(4):          # byte inside the big-endian word
            for b in range(7, -1, -1):
                k = (3 - j) * 8 + b
                outputs.append(state[wi][k][0])
    assert len(outputs) == 256
    return c, outputs


def write_circuit(path: str, c: Circuit, outputs: list[int]) -> None:
    with open(path, "wb") as fh:
        fh.write(MAGIC)
        fh.write(struct.pack("<IIII", N_INPUT_BYTES, len(c.gates), len(outputs), 16))
        buf = bytearray()
        for threshold, ins in c.gates:
            assert 1 <= len(ins) <= 3
            padded = list(ins) + [0] * (3 - len(ins))
            buf += struct.pack("<BBHIII", threshold, len(ins), 0, *padded)
        fh.write(buf)
        fh.write(struct.pack(f"<{len(outputs)}I", *outputs))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out", nargs="?", default="sha256.dna")
    ap.add_argument("--strand", type=int, metavar="WIRE", help="print one wire's DNA domain and exit")
    args = ap.parse_args(argv)
    if args.strand is not None:
        s = dna_domain(args.strand)
        print(f"wire {args.strand}:")
        print(f"  5'-{s}-3'")
        print(f"  3'-{revcomp(s)}-5'")
        return 0
    c, outputs = build()
    write_circuit(args.out, c, outputs)
    print(f"{args.out}: {len(c.gates)} DNA threshold gates, {len(outputs)} digest bits, "
          f"{BASE + len(c.gates)} wires")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

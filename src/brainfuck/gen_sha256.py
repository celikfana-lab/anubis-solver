#!/usr/bin/env python3
"""Generate sha256.b: SHA-256 over the 68-byte Anubis message, in Brainfuck.

The message is `randomData || nonce` (64 + 4 bytes), exactly what Anubis's
`sha256` tier hashes.  A word is 32 cells, one bit per cell, LSB first; that
makes rotations free (the generator just indexes a different cell) and turns
XOR into addition modulo two.

There is no bitwise NOT anywhere: `~e & g` is written `g ^ (e & g)`, so every
bit is either a sum of bits reduced modulo two or an AND done with a BF loop.

The generated program reads 68 bytes from stdin and writes the 32 raw digest
bytes on stdout.  Run this file to regenerate sha256.b.
"""

import sys

# --------------------------------------------------------------------------
# Constants (the same ones every SHA-256 uses)
# --------------------------------------------------------------------------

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


# --------------------------------------------------------------------------
# Cell layout.  A "word" is 32 consecutive cells (bit 0 = LSB), so bit i of a
# word at `base` is cell `base + i`.
#
# The state lives first, next to the ALU cells, because every bit of a round
# touches it; the W ring is last so that copies from it are the only long
# walks, and the input bytes sit after that.
# --------------------------------------------------------------------------

STATE = 0               # 8 words, a..h (rotating slot assignment)
ALU = 256               # ferry/flag cells
SCRATCH = ALU + 0
COND = ALU + 1
CARRY = ALU + 2
ACC = ALU + 3
FLAG = ALU + 4
TMPB = ALU + 5
V = ALU + 6             # byte being split into bits
Q = ALU + 7             # v / 2
R0 = ALU + 8            # one-hot parity, 0 side
R1 = ALU + 9            # one-hot parity, 1 side
TBIT = ALU + 10         # one extracted bit
OUTB = ALU + 11         # byte assembled for '.'

TEMPS = 320             # 8 words
T_S1 = TEMPS + 0
T_S0 = TEMPS + 32
T_CH = TEMPS + 64
T_MAJ = TEMPS + 96
T_T1B = TEMPS + 128
T_KW = TEMPS + 160
T_WT = TEMPS + 192
T_TMP2 = TEMPS + 224

RING = 576              # 16 words, W[t % 16]
IN = RING + 16 * 32     # 68 input bytes
SAVE = IN + 68          # 8 words: the state at the start of the block

assert ALU + 16 <= TEMPS
assert TEMPS + 8 * 32 <= RING


# --------------------------------------------------------------------------
# The macro assembler.  Everything is emitted as BF text; runs of + - < > are
# run-length encoded for free by emitting the same character.
# --------------------------------------------------------------------------

class BF:
    def __init__(self):
        self.out = []
        self.pos = 0
        self.n = 0

    def s(self, text):
        self.out.append(text)
        self.n += len(text)

    def goto(self, idx):
        d = idx - self.pos
        if d > 0:
            self.s(">" * d)
        elif d < 0:
            self.s("<" * -d)
        self.pos = idx

    # -- single cells ------------------------------------------------------
    def add(self, idx, n):
        if n == 0:
            return
        self.goto(idx)
        self.s("+" * n if n > 0 else "-" * -n)

    def clear(self, idx):
        self.goto(idx)
        self.s("[-]")

    def move_add(self, src, dst):
        """dst += src, src = 0."""
        self.goto(src)
        self.s("[")
        self.s("-")
        self.goto(dst)
        self.s("+")
        self.goto(src)
        self.s("]")

    def add_from(self, src, dst):
        """dst += src, src preserved.  SCRATCH must be zero on entry."""
        self.goto(src)
        self.s("[")
        self.s("-")
        self.goto(dst)
        self.s("+")
        self.goto(SCRATCH)
        self.s("+")
        self.goto(src)
        self.s("]")
        self.goto(SCRATCH)
        self.s("[")
        self.s("-")
        self.goto(src)
        self.s("+")
        self.goto(SCRATCH)
        self.s("]")

    def copy(self, src, dst):
        self.clear(dst)
        self.add_from(src, dst)

    # -- control -----------------------------------------------------------
    def if_nz(self, cell, body):
        """Run body once if cell != 0.  cell is preserved; COND is scratch."""
        self.clear(COND)
        self.add_from(cell, COND)
        self.goto(COND)
        self.s("[")
        self.s("[-]")
        body()
        self.goto(COND)
        self.s("]")

    def reduce2(self, cell):
        """cell = cell mod 2, for cell <= 3; FLAG = 1 iff cell was >= 2.

        TMPB is consumed.  No restoration pass: a failed test only walks a
        cell that is discarded.
        """
        self.copy(cell, TMPB)
        self.clear(FLAG)

        def inner():
            self.add(TMPB, -1)

            def hit():
                self.add(FLAG, 1)
                self.add(cell, -2)

            self.if_nz(TMPB, hit)

        self.if_nz(TMPB, inner)

    # -- words -------------------------------------------------------------
    def clear_word(self, base):
        for i in range(32):
            self.clear(base + i)

    def set_word_bits(self, base, value):
        self.clear_word(base)
        for i in range(32):
            if value >> i & 1:
                self.add(base + i, 1)

    def move_word(self, dst, src):
        for i in range(32):
            self.move_add(src + i, dst + i)

    def copy_word(self, dst, src):
        for i in range(32):
            self.copy(src + i, dst + i)

    def output(self, cell):
        self.goto(cell)
        self.s(".")

    def input_(self, cell):
        self.goto(cell)
        self.s(",")


# --------------------------------------------------------------------------
# Bit operations
# --------------------------------------------------------------------------

def xor_bits(g, dst, srcs):
    """dst = XOR of the src bits (0/1); sources preserved."""
    g.clear(dst)
    for src in srcs:
        g.add_from(src, dst)
    g.reduce2(dst)


def and_bit(g, dst, a, b):
    """dst = a & b, a and b preserved."""
    g.clear(dst)
    g.if_nz(b, lambda: g.add_from(a, dst))


def rotshift_word(g, dst, base, rots, shr):
    """dst = XOR of rotated copies of word at base, plus a logical right shift."""
    for i in range(32):
        srcs = [base + (i + r) % 32 for r in rots]
        if i + shr < 32:
            srcs.append(base + i + shr)
        xor_bits(g, dst + i, srcs)


def add_words(g, dst, src):
    """dst = dst + src mod 2^32; consumes both dst and src."""
    g.clear(CARRY)
    for i in range(32):
        g.clear(ACC)
        g.move_add(dst + i, ACC)
        g.move_add(src + i, ACC)
        g.move_add(CARRY, ACC)
        g.reduce2(ACC)
        g.move_add(ACC, dst + i)
        g.move_add(FLAG, CARRY)


# --------------------------------------------------------------------------
# Input: 68 raw bytes -> W[0..15] for a 64-byte block, and the SHA-256 padding.
# --------------------------------------------------------------------------

def split_byte(g, src, word_base, byte_in_word):
    """Read byte `src` into the 8 bit cells of W, big-endian within the word."""
    g.copy(src, V)
    for b in range(8):
        g.clear(Q)
        g.clear(R0)
        g.add(R0, 1)
        g.clear(R1)

        # v[-> swap the one-hot parity cells r0/r1; if r0: q++ <]
        g.goto(V)
        g.s("[")
        g.s("-")
        g.move_add(R0, SCRATCH)
        g.move_add(R1, R0)
        g.move_add(SCRATCH, R1)
        g.if_nz(R0, lambda: g.add(Q, 1))
        g.goto(V)
        g.s("]")

        g.clear(TBIT)
        g.move_add(R1, TBIT)
        g.clear(V)
        g.move_add(Q, V)

        # bit j (LSB index) of the big-endian word is message bit b of byte
        # 3 - byte_in_word, i.e. j = 8 * (3 - byte_in_word) + b
        j = 8 * (3 - byte_in_word) + b
        g.move_add(TBIT, word_base + j)


def build_block0(g):
    for t in range(16):
        for bi in range(4):
            split_byte(g, IN + 4 * t + bi, RING + t * 32, bi)


def build_block1(g):
    for s in range(16):
        g.clear_word(RING + s * 32)
    for bi in range(4):
        split_byte(g, IN + 64 + bi, RING + 0 * 32, bi)
    # 0x80 pad byte is the first byte of W[1]; 68 * 8 = 544 = 0x220 in W[15].
    g.add(RING + 1 * 32 + 31, 1)
    g.add(RING + 15 * 32 + 5, 1)
    g.add(RING + 15 * 32 + 9, 1)


# --------------------------------------------------------------------------
# Compression
# --------------------------------------------------------------------------

def schedule_word(g, t):
    w2 = RING + ((t - 2) % 16) * 32
    w7 = RING + ((t - 7) % 16) * 32
    w15 = RING + ((t - 15) % 16) * 32
    w16 = RING + ((t - 16) % 16) * 32
    slot = RING + (t % 16) * 32

    # sigma1(W[t-2]), sigma0(W[t-15])
    rotshift_word(g, T_S1, w2, (17, 19), 10)
    rotshift_word(g, T_S0, w15, (7, 18), 3)

    # W[t] = sigma1 + W[t-7] + sigma0 + W[t-16]; W[t-16] is dead after this.
    g.move_word(T_WT, w16)
    g.copy_word(T_TMP2, w7)
    add_words(g, T_WT, T_TMP2)
    add_words(g, T_WT, T_S1)
    add_words(g, T_WT, T_S0)
    g.move_word(slot, T_WT)


def compress_round(g, t, st):
    a, b, c, d, e, f, g_, h = st

    # S1 = Sigma1(e)
    rotshift_word(g, T_S1, e, (6, 11, 25), 32)   # shr 32 => no shift term
    # Ch = (e & f) ^ (e & g) ^ g
    for i in range(32):
        and_bit(g, T_MAJ + i, e + i, f + i)       # scratch: e&f
        and_bit(g, T_TMP2 + i, e + i, g_ + i)     # scratch: e&g
        xor_bits(g, T_CH + i, [T_MAJ + i, T_TMP2 + i, g_ + i])

    # T1 = h + S1 + Ch + K[t] + W[t]; h is dead, so it becomes T1 in place.
    add_words(g, h, T_S1)
    add_words(g, h, T_CH)
    g.set_word_bits(T_KW, K[t])
    add_words(g, h, T_KW)
    g.copy_word(T_WT, RING + (t % 16) * 32)
    add_words(g, h, T_WT)

    # e' = d + T1; d's slot becomes the new e.  Keep T1 for a'.
    g.copy_word(T_T1B, h)
    add_words(g, d, T_T1B)

    # T2 = Sigma0(a) + Maj(a,b,c)
    rotshift_word(g, T_S0, a, (2, 13, 22), 32)
    for i in range(32):
        and_bit(g, T_MAJ + i, a + i, b + i)
        and_bit(g, T_KW + i, a + i, c + i)
        and_bit(g, T_CH + i, b + i, c + i)
        xor_bits(g, T_TMP2 + i, [T_MAJ + i, T_KW + i, T_CH + i])
    add_words(g, T_S0, T_TMP2)

    # a' = T1 + T2, written into h's (now free) slot.
    add_words(g, h, T_S0)

    # New names: (T1+T2, a, b, c, d+T1, e, f, g)
    return [h, a, b, c, d, e, f, g_]


def compress_block(g, st):
    # SHA-256 feeds the block's input state forward: H' = H + working.
    for i in range(8):
        g.copy_word(SAVE + i * 32, st[i])
    for t in range(64):
        if t >= 16:
            schedule_word(g, t)
        st = compress_round(g, t, st)
    for i in range(8):
        add_words(g, st[i], SAVE + i * 32)
    return st


# --------------------------------------------------------------------------
# Program
# --------------------------------------------------------------------------

def build_program():
    g = BF()

    # 68 bytes of message
    for k in range(68):
        g.input_(IN + k)

    # IV into the eight rotating state slots
    for i, v in enumerate(IV):
        g.set_word_bits(STATE + i * 32, v)
    st = [STATE + i * 32 for i in range(8)]

    build_block0(g)
    st = compress_block(g, st)

    build_block1(g)
    st = compress_block(g, st)

    # big-endian digest: byte bi of a word is bits 8*(3-bi) .. +7
    for w in range(8):
        slot = st[w]
        for bi in range(4):
            g.clear(OUTB)
            for b in range(8):
                j = 8 * (3 - bi) + b
                g.if_nz(slot + j, lambda b=b: g.add(OUTB, 1 << b))
            g.output(OUTB)
    return g


def main():
    out = "sha256.b"
    args = sys.argv[1:]
    if args:
        if args[0] in ("-h", "--help"):
            print("usage: gen_sha256.py [OUT.b]")
            return 0
        out = args[0]

    g = build_program()
    text = "".join(g.out)
    with open(out, "w", encoding="ascii") as f:
        f.write(text)
    print(f"{out}: {len(text)} bytes, tape {SAVE + 8 * 32} cells")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

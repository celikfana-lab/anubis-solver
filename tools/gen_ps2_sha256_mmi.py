#!/usr/bin/env python3
"""Generate the EE MMI four-lane SHA-256 compression for the PS2 port.

The EE's MMI unit gives 128-bit integer registers with four 32-bit lanes.
SHA-256 is a natural fit when four nonces are hashed at once: the state,
the message schedule and the round function are identical in every lane,
and `paddw` gives the mod-2^32 adds for free.

This emits src/sony/ps2/sha256_mmi.S. The generated function is

    void ps2_sha4_mmi(const uint32_t wvec[16][4],   // a0, block words, 4 lanes
                      uint32_t out[4][8],            // a1, 8 digest words x 4
                      const uint32_t kvec[64][4],    // a2
                      const uint32_t ivvec[8][4]);   // a3

The first 16 rounds are emitted once; the remaining 48 rounds are three
executions of one 16-round block, because both the state-register rotation
and the 16-word schedule ring return to the same names after 16 rounds.
That keeps the hot code around 7 KB, inside the EE's 16 KB I-cache.

Run from the repository root:

    python3 tools/gen_ps2_sha256_mmi.py
"""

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

# W0..W9 in t0..t9, W10,W11 in v0,v1, W12..W15 in a1..a0. The four argument
# registers are free after the prologue has saved the pointers it still needs.
# This binutils uses the n32 register aliases: $a4..$a7 are registers 8..11
# and $t0..$t3 are 12..15 (not 8..11), and $t4..$t7 do not exist under those
# names. Use the distinct physical registers explicitly.
WREGS = (["$a4", "$a5", "$a6", "$a7",
          "$t0", "$t1", "$t2", "$t3",
          "$t8", "$t9", "$v0", "$v1",
          "$a1", "$a2", "$a3", "$a0"])
ST = [f"$s{i}" for i in range(8)]

T1 = "$fp"     # scratch for Sigma/Ch/T1, and the schedule's first sigma
T2 = "$ra"     # scratch for Ch/Sigma0/T2, and the schedule's second sigma
TMP = "$at"    # K vector and shift scratch

lines = []


def emit(s=""):
    lines.append("\t" + s if s else "")


def rotr(dst, src, n):
    """dst = rotate-right(src, n); tmp is clobbered."""
    emit(f"psrlw {dst}, {src}, {n}")
    emit(f"psllw {TMP}, {src}, {32 - n}")
    emit(f"por {dst}, {dst}, {TMP}")


def shr(dst, src, n):
    emit(f"psrlw {dst}, {src}, {n}")


def sched(t):
    """W[t] = W[t] + sigma0(W[t+1]) + W[t+9] + sigma1(W[t+14])."""
    w = WREGS[t % 16]
    x = WREGS[(t + 1) % 16]
    y = WREGS[(t + 14) % 16]
    w9 = WREGS[(t + 9) % 16]

    # sigma0(x) = rotr7 ^ rotr18 ^ shr3
    rotr(T1, x, 7)
    rotr(T2, x, 18)
    emit(f"pxor {T1}, {T1}, {T2}")
    shr(T2, x, 3)
    emit(f"pxor {T1}, {T1}, {T2}")
    emit(f"paddw {w}, {w}, {T1}")
    emit(f"paddw {w}, {w}, {w9}")

    # sigma1(y) = rotr17 ^ rotr19 ^ shr10
    rotr(T1, y, 17)
    rotr(T2, y, 19)
    emit(f"pxor {T1}, {T1}, {T2}")
    shr(T2, y, 10)
    emit(f"pxor {T1}, {T1}, {T2}")
    emit(f"paddw {w}, {w}, {T1}")


def rnd(t, koff, st):
    """One round; st is the current A..H register list."""
    A, B, C, D, E, F, G, H = st
    w = WREGS[t % 16]

    # Sigma1(E) -> T1
    rotr(T1, E, 6)
    rotr(T2, E, 11)
    emit(f"pxor {T1}, {T1}, {T2}")
    rotr(T2, E, 25)
    emit(f"pxor {T1}, {T1}, {T2}")

    # Ch(E,F,G) = G ^ (E & (F ^ G)) -> T2
    emit(f"pxor {T2}, {F}, {G}")
    emit(f"pand {T2}, {E}, {T2}")
    emit(f"pxor {T2}, {G}, {T2}")

    emit(f"paddw {T1}, {T1}, {T2}")
    emit(f"lq {TMP}, {koff}($gp)")
    emit(f"paddw {T1}, {T1}, {TMP}")
    emit(f"paddw {T1}, {T1}, {w}")
    emit(f"paddw {T1}, {T1}, {H}")

    # The schedule ring still needs W[t] until round t+16, so T1 is spilled
    # while Sigma0 and Maj borrow the registers.
    emit(f"sq {T1}, 192($sp)")

    # Sigma0(A) -> T2
    rotr(T2, A, 2)
    rotr(T1, A, 13)
    emit(f"pxor {T2}, {T2}, {T1}")
    rotr(T1, A, 22)
    emit(f"pxor {T2}, {T2}, {T1}")

    # Maj(A,B,C) = (A&B) | (C & (A|B)) -> T1
    emit(f"pand {T1}, {A}, {B}")
    emit(f"por {TMP}, {A}, {B}")
    emit(f"pand {TMP}, {TMP}, {C}")
    emit(f"por {T1}, {T1}, {TMP}")
    emit(f"paddw {T2}, {T2}, {T1}")

    emit(f"lq {T1}, 192($sp)")
    emit(f"paddw {D}, {D}, {T1}")        # new E lives in old D
    emit(f"paddw {H}, {T1}, {T2}")       # new A lives in old H

    # Rotate the logical names, not the registers.
    return [st[7], st[0], st[1], st[2], st[3], st[4], st[5], st[6]]


def block(t0, with_schedule, kbase):
    st = list(ST)
    for t in range(t0, t0 + 16):
        if with_schedule:
            sched(t)
        st = rnd(t, (t - kbase) * 16, st)


emit("# Generated by tools/gen_ps2_sha256_mmi.py - do not edit.")
emit("# Four-lane SHA-256 compression for the PS2 Emotion Engine (MMI).")
emit("")
emit("\t.text")
emit("\t.align 4")
emit("\t.globl ps2_sha4_mmi")
emit("\t.ent ps2_sha4_mmi")
emit("")
emit("ps2_sha4_mmi:")
emit("\t.set noreorder")
emit("\t.set noat")
emit("\tdaddiu $at, $sp, 0")
emit("\tdaddiu $sp, $sp, -288")
emit("\tdsrl  $sp, $sp, 4                # align the frame down to 16 bytes for")
emit("\tdsll  $sp, $sp, 4                # lq/sq; andi would truncate it to 16 bits")
emit("\tsd    $at, 240($sp)              # original sp")
emit("\tsq    $ra, 0($sp)")
emit("\tsq    $fp, 16($sp)")
emit("\tsq    $gp, 32($sp)")
for i in range(8):
    emit(f"\tsq    $s{i}, {48 + i * 16}($sp)")
emit("\tsd    $a1, 176($sp)              # out")
emit("\tsd    $a3, 184($sp)              # iv")
emit("")
emit("\tdaddiu $gp, $a2, 0               # K table")
emit("\t# IV -> state")
for i in range(8):
    emit(f"\tlq    $s{i}, {i * 16}($a3)")
emit("\t# block words -> W ring")
for i in range(12):
    emit(f"\tlq    {WREGS[i]}, {i * 16}($a0)")
for i in range(12, 16):
    emit(f"\tlq    {WREGS[i]}, {i * 16}($a0)")
emit("")
emit("\t# rounds 0..15 (no schedule update yet)")
block(0, False, 0)
emit("")
emit("\tdaddiu $gp, $gp, 256            # K[16]")
emit("\taddiu $at, $zero, 3")
emit("\tsw    $at, 208($sp)             # three more 16-round blocks")
emit(".Lmmi_loop:")
emit("\t# rounds 16..31, 32..47, 48..63 (same code, K advanced)")
block(16, True, 16)
emit("\tdaddiu $gp, $gp, 256")
emit("\tlw    $at, 208($sp)")
emit("\taddiu $at, $at, -1")
emit("\tsw    $at, 208($sp)")
emit("\tbne   $at, $zero, .Lmmi_loop")
emit("\tnop")
emit("")
emit("\t# final h = working + IV")
emit("\tld    $at, 184($sp)")
for i in range(8):
    emit(f"\tlq    {T1}, {i * 16}($at)")
    emit(f"\tpaddw $s{i}, $s{i}, {T1}")
emit("")
emit("\tld    $at, 176($sp)")
for i in range(8):
    emit(f"\tsq    $s{i}, {i * 16}($at)")
emit("")
emit("\tlq    $ra, 0($sp)")
emit("\tlq    $fp, 16($sp)")
emit("\tlq    $gp, 32($sp)")
for i in range(8):
    emit(f"\tlq    $s{i}, {48 + i * 16}($sp)")
emit("\tld    $at, 240($sp)")
emit("\tdaddiu $sp, $at, 0")
emit("\tjr    $ra")
emit("\tnop")
emit("\t.set reorder")
emit("\t.end ps2_sha4_mmi")
emit("")

with open("src/sony/ps2/sha256_mmi.S", "w") as f:
    f.write("\n".join(lines))

print(f"wrote src/sony/ps2/sha256_mmi.S ({len(lines)} lines)")
print("K vectors are in sha256_ps2_mmi.c; this file only reads them through $gp.")

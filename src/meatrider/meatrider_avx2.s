/*
 * meatrider_avx2.s — 8-way AVX2 SHA-256 compression, for the `meatrider` tier.
 *
 * Re-emitted from tools/gen_avx2_s.py by tools/gen_meatrider_s.py, so this is
 * the same hand-written instruction sequence the `sha256` tier runs, under the
 * meatrider symbol. One hash of the tier is two compressions -- the header's
 * block 1 from the shared midstate, then block 2 built from the first digest
 * and the SHA-256 IV -- and meatrider_hash8_avx2() in meatrider_simd.c calls
 * this once for each pass.
 *
 *   void meatrider_compress8_avx2(const uint32_t mid[8],
 *                                 const uint8_t tails[8][64],
 *                                 uint8_t out[8][32]);
 *
 * Each lane compresses one padded 64-byte block from a shared midstate and
 * writes the 32-byte big-endian digest.
 *
 * The copy exists so the two tiers can diverge: fusing both compressions of a
 * Bitcoin hash into one kernel is a meatrider change, and the `sha256` tier's
 * kernel must not move under it.
 */

    .section .rodata
    .align 32
.Lavx2_kb:
    .long 0x428a2f98, 0x428a2f98, 0x428a2f98, 0x428a2f98, 0x428a2f98, 0x428a2f98, 0x428a2f98, 0x428a2f98
    .long 0x71374491, 0x71374491, 0x71374491, 0x71374491, 0x71374491, 0x71374491, 0x71374491, 0x71374491
    .long 0xb5c0fbcf, 0xb5c0fbcf, 0xb5c0fbcf, 0xb5c0fbcf, 0xb5c0fbcf, 0xb5c0fbcf, 0xb5c0fbcf, 0xb5c0fbcf
    .long 0xe9b5dba5, 0xe9b5dba5, 0xe9b5dba5, 0xe9b5dba5, 0xe9b5dba5, 0xe9b5dba5, 0xe9b5dba5, 0xe9b5dba5
    .long 0x3956c25b, 0x3956c25b, 0x3956c25b, 0x3956c25b, 0x3956c25b, 0x3956c25b, 0x3956c25b, 0x3956c25b
    .long 0x59f111f1, 0x59f111f1, 0x59f111f1, 0x59f111f1, 0x59f111f1, 0x59f111f1, 0x59f111f1, 0x59f111f1
    .long 0x923f82a4, 0x923f82a4, 0x923f82a4, 0x923f82a4, 0x923f82a4, 0x923f82a4, 0x923f82a4, 0x923f82a4
    .long 0xab1c5ed5, 0xab1c5ed5, 0xab1c5ed5, 0xab1c5ed5, 0xab1c5ed5, 0xab1c5ed5, 0xab1c5ed5, 0xab1c5ed5
    .long 0xd807aa98, 0xd807aa98, 0xd807aa98, 0xd807aa98, 0xd807aa98, 0xd807aa98, 0xd807aa98, 0xd807aa98
    .long 0x12835b01, 0x12835b01, 0x12835b01, 0x12835b01, 0x12835b01, 0x12835b01, 0x12835b01, 0x12835b01
    .long 0x243185be, 0x243185be, 0x243185be, 0x243185be, 0x243185be, 0x243185be, 0x243185be, 0x243185be
    .long 0x550c7dc3, 0x550c7dc3, 0x550c7dc3, 0x550c7dc3, 0x550c7dc3, 0x550c7dc3, 0x550c7dc3, 0x550c7dc3
    .long 0x72be5d74, 0x72be5d74, 0x72be5d74, 0x72be5d74, 0x72be5d74, 0x72be5d74, 0x72be5d74, 0x72be5d74
    .long 0x80deb1fe, 0x80deb1fe, 0x80deb1fe, 0x80deb1fe, 0x80deb1fe, 0x80deb1fe, 0x80deb1fe, 0x80deb1fe
    .long 0x9bdc06a7, 0x9bdc06a7, 0x9bdc06a7, 0x9bdc06a7, 0x9bdc06a7, 0x9bdc06a7, 0x9bdc06a7, 0x9bdc06a7
    .long 0xc19bf174, 0xc19bf174, 0xc19bf174, 0xc19bf174, 0xc19bf174, 0xc19bf174, 0xc19bf174, 0xc19bf174
    .long 0xe49b69c1, 0xe49b69c1, 0xe49b69c1, 0xe49b69c1, 0xe49b69c1, 0xe49b69c1, 0xe49b69c1, 0xe49b69c1
    .long 0xefbe4786, 0xefbe4786, 0xefbe4786, 0xefbe4786, 0xefbe4786, 0xefbe4786, 0xefbe4786, 0xefbe4786
    .long 0x0fc19dc6, 0x0fc19dc6, 0x0fc19dc6, 0x0fc19dc6, 0x0fc19dc6, 0x0fc19dc6, 0x0fc19dc6, 0x0fc19dc6
    .long 0x240ca1cc, 0x240ca1cc, 0x240ca1cc, 0x240ca1cc, 0x240ca1cc, 0x240ca1cc, 0x240ca1cc, 0x240ca1cc
    .long 0x2de92c6f, 0x2de92c6f, 0x2de92c6f, 0x2de92c6f, 0x2de92c6f, 0x2de92c6f, 0x2de92c6f, 0x2de92c6f
    .long 0x4a7484aa, 0x4a7484aa, 0x4a7484aa, 0x4a7484aa, 0x4a7484aa, 0x4a7484aa, 0x4a7484aa, 0x4a7484aa
    .long 0x5cb0a9dc, 0x5cb0a9dc, 0x5cb0a9dc, 0x5cb0a9dc, 0x5cb0a9dc, 0x5cb0a9dc, 0x5cb0a9dc, 0x5cb0a9dc
    .long 0x76f988da, 0x76f988da, 0x76f988da, 0x76f988da, 0x76f988da, 0x76f988da, 0x76f988da, 0x76f988da
    .long 0x983e5152, 0x983e5152, 0x983e5152, 0x983e5152, 0x983e5152, 0x983e5152, 0x983e5152, 0x983e5152
    .long 0xa831c66d, 0xa831c66d, 0xa831c66d, 0xa831c66d, 0xa831c66d, 0xa831c66d, 0xa831c66d, 0xa831c66d
    .long 0xb00327c8, 0xb00327c8, 0xb00327c8, 0xb00327c8, 0xb00327c8, 0xb00327c8, 0xb00327c8, 0xb00327c8
    .long 0xbf597fc7, 0xbf597fc7, 0xbf597fc7, 0xbf597fc7, 0xbf597fc7, 0xbf597fc7, 0xbf597fc7, 0xbf597fc7
    .long 0xc6e00bf3, 0xc6e00bf3, 0xc6e00bf3, 0xc6e00bf3, 0xc6e00bf3, 0xc6e00bf3, 0xc6e00bf3, 0xc6e00bf3
    .long 0xd5a79147, 0xd5a79147, 0xd5a79147, 0xd5a79147, 0xd5a79147, 0xd5a79147, 0xd5a79147, 0xd5a79147
    .long 0x06ca6351, 0x06ca6351, 0x06ca6351, 0x06ca6351, 0x06ca6351, 0x06ca6351, 0x06ca6351, 0x06ca6351
    .long 0x14292967, 0x14292967, 0x14292967, 0x14292967, 0x14292967, 0x14292967, 0x14292967, 0x14292967
    .long 0x27b70a85, 0x27b70a85, 0x27b70a85, 0x27b70a85, 0x27b70a85, 0x27b70a85, 0x27b70a85, 0x27b70a85
    .long 0x2e1b2138, 0x2e1b2138, 0x2e1b2138, 0x2e1b2138, 0x2e1b2138, 0x2e1b2138, 0x2e1b2138, 0x2e1b2138
    .long 0x4d2c6dfc, 0x4d2c6dfc, 0x4d2c6dfc, 0x4d2c6dfc, 0x4d2c6dfc, 0x4d2c6dfc, 0x4d2c6dfc, 0x4d2c6dfc
    .long 0x53380d13, 0x53380d13, 0x53380d13, 0x53380d13, 0x53380d13, 0x53380d13, 0x53380d13, 0x53380d13
    .long 0x650a7354, 0x650a7354, 0x650a7354, 0x650a7354, 0x650a7354, 0x650a7354, 0x650a7354, 0x650a7354
    .long 0x766a0abb, 0x766a0abb, 0x766a0abb, 0x766a0abb, 0x766a0abb, 0x766a0abb, 0x766a0abb, 0x766a0abb
    .long 0x81c2c92e, 0x81c2c92e, 0x81c2c92e, 0x81c2c92e, 0x81c2c92e, 0x81c2c92e, 0x81c2c92e, 0x81c2c92e
    .long 0x92722c85, 0x92722c85, 0x92722c85, 0x92722c85, 0x92722c85, 0x92722c85, 0x92722c85, 0x92722c85
    .long 0xa2bfe8a1, 0xa2bfe8a1, 0xa2bfe8a1, 0xa2bfe8a1, 0xa2bfe8a1, 0xa2bfe8a1, 0xa2bfe8a1, 0xa2bfe8a1
    .long 0xa81a664b, 0xa81a664b, 0xa81a664b, 0xa81a664b, 0xa81a664b, 0xa81a664b, 0xa81a664b, 0xa81a664b
    .long 0xc24b8b70, 0xc24b8b70, 0xc24b8b70, 0xc24b8b70, 0xc24b8b70, 0xc24b8b70, 0xc24b8b70, 0xc24b8b70
    .long 0xc76c51a3, 0xc76c51a3, 0xc76c51a3, 0xc76c51a3, 0xc76c51a3, 0xc76c51a3, 0xc76c51a3, 0xc76c51a3
    .long 0xd192e819, 0xd192e819, 0xd192e819, 0xd192e819, 0xd192e819, 0xd192e819, 0xd192e819, 0xd192e819
    .long 0xd6990624, 0xd6990624, 0xd6990624, 0xd6990624, 0xd6990624, 0xd6990624, 0xd6990624, 0xd6990624
    .long 0xf40e3585, 0xf40e3585, 0xf40e3585, 0xf40e3585, 0xf40e3585, 0xf40e3585, 0xf40e3585, 0xf40e3585
    .long 0x106aa070, 0x106aa070, 0x106aa070, 0x106aa070, 0x106aa070, 0x106aa070, 0x106aa070, 0x106aa070
    .long 0x19a4c116, 0x19a4c116, 0x19a4c116, 0x19a4c116, 0x19a4c116, 0x19a4c116, 0x19a4c116, 0x19a4c116
    .long 0x1e376c08, 0x1e376c08, 0x1e376c08, 0x1e376c08, 0x1e376c08, 0x1e376c08, 0x1e376c08, 0x1e376c08
    .long 0x2748774c, 0x2748774c, 0x2748774c, 0x2748774c, 0x2748774c, 0x2748774c, 0x2748774c, 0x2748774c
    .long 0x34b0bcb5, 0x34b0bcb5, 0x34b0bcb5, 0x34b0bcb5, 0x34b0bcb5, 0x34b0bcb5, 0x34b0bcb5, 0x34b0bcb5
    .long 0x391c0cb3, 0x391c0cb3, 0x391c0cb3, 0x391c0cb3, 0x391c0cb3, 0x391c0cb3, 0x391c0cb3, 0x391c0cb3
    .long 0x4ed8aa4a, 0x4ed8aa4a, 0x4ed8aa4a, 0x4ed8aa4a, 0x4ed8aa4a, 0x4ed8aa4a, 0x4ed8aa4a, 0x4ed8aa4a
    .long 0x5b9cca4f, 0x5b9cca4f, 0x5b9cca4f, 0x5b9cca4f, 0x5b9cca4f, 0x5b9cca4f, 0x5b9cca4f, 0x5b9cca4f
    .long 0x682e6ff3, 0x682e6ff3, 0x682e6ff3, 0x682e6ff3, 0x682e6ff3, 0x682e6ff3, 0x682e6ff3, 0x682e6ff3
    .long 0x748f82ee, 0x748f82ee, 0x748f82ee, 0x748f82ee, 0x748f82ee, 0x748f82ee, 0x748f82ee, 0x748f82ee
    .long 0x78a5636f, 0x78a5636f, 0x78a5636f, 0x78a5636f, 0x78a5636f, 0x78a5636f, 0x78a5636f, 0x78a5636f
    .long 0x84c87814, 0x84c87814, 0x84c87814, 0x84c87814, 0x84c87814, 0x84c87814, 0x84c87814, 0x84c87814
    .long 0x8cc70208, 0x8cc70208, 0x8cc70208, 0x8cc70208, 0x8cc70208, 0x8cc70208, 0x8cc70208, 0x8cc70208
    .long 0x90befffa, 0x90befffa, 0x90befffa, 0x90befffa, 0x90befffa, 0x90befffa, 0x90befffa, 0x90befffa
    .long 0xa4506ceb, 0xa4506ceb, 0xa4506ceb, 0xa4506ceb, 0xa4506ceb, 0xa4506ceb, 0xa4506ceb, 0xa4506ceb
    .long 0xbef9a3f7, 0xbef9a3f7, 0xbef9a3f7, 0xbef9a3f7, 0xbef9a3f7, 0xbef9a3f7, 0xbef9a3f7, 0xbef9a3f7
    .long 0xc67178f2, 0xc67178f2, 0xc67178f2, 0xc67178f2, 0xc67178f2, 0xc67178f2, 0xc67178f2, 0xc67178f2

    .align 32
.Lavx2_bswap:
    .byte 3,2,1,0,7,6,5,4,11,10,9,8,15,14,13,12
    .byte 3,2,1,0,7,6,5,4,11,10,9,8,15,14,13,12

    .text
    .globl meatrider_compress8_avx2
    .hidden meatrider_compress8_avx2
    .type meatrider_compress8_avx2, @function

/* Gather one message word across the eight lanes and byte-swap it. */
.macro LOADW off
    vmovd   \off+0(%rsi), %xmm7
    vpinsrd $1, \off+64(%rsi), %xmm7, %xmm7
    vpinsrd $2, \off+128(%rsi), %xmm7, %xmm7
    vpinsrd $3, \off+192(%rsi), %xmm7, %xmm7
    vmovd   \off+256(%rsi), %xmm0
    vpinsrd $1, \off+320(%rsi), %xmm0, %xmm0
    vpinsrd $2, \off+384(%rsi), %xmm0, %xmm0
    vpinsrd $3, \off+448(%rsi), %xmm0, %xmm0
    vinserti128 $1, %xmm0, %ymm7, %ymm7
    vpshufb %ymm6, %ymm7, %ymm7
.endm

/* w[i] = w[i-16] + sigma0(w[i-15]) + w[i-7] + sigma1(w[i-2]).
 * The destination is the same ring slot as w[i-16]. */
.macro SCHED w16,w15,w7,w2,dst
    vmovdqa \w15(%rsp), %ymm4
    vpsrld  $7, %ymm4, %ymm0
    vpslld  $25, %ymm4, %ymm1
    vpor    %ymm1, %ymm0, %ymm0
    vpsrld  $18, %ymm4, %ymm1
    vpslld  $14, %ymm4, %ymm2
    vpor    %ymm2, %ymm1, %ymm1
    vpxor   %ymm1, %ymm0, %ymm0
    vpsrld  $3, %ymm4, %ymm1
    vpxor   %ymm1, %ymm0, %ymm0
    vmovdqa \w2(%rsp), %ymm5
    vpsrld  $17, %ymm5, %ymm1
    vpslld  $15, %ymm5, %ymm2
    vpor    %ymm2, %ymm1, %ymm1
    vpsrld  $19, %ymm5, %ymm2
    vpslld  $13, %ymm5, %ymm3
    vpor    %ymm3, %ymm2, %ymm2
    vpxor   %ymm2, %ymm1, %ymm1
    vpsrld  $10, %ymm5, %ymm2
    vpxor   %ymm2, %ymm1, %ymm1
    vpaddd  \w16(%rsp), %ymm0, %ymm0
    vpaddd  \w7(%rsp), %ymm0, %ymm0
    vpaddd  %ymm1, %ymm0, %ymm7
    vmovdqa %ymm7, \dst(%rsp)
.endm

/* One SHA-256 round.  After it, \h holds the new a and \d the new e, so the
 * next round's arguments are rotated right by one. */
.macro ROUND a,b,c,d,e,f,g,h,w,ko
    vpsrld  $6, \e, %ymm0
    vpslld  $26, \e, %ymm1
    vpor    %ymm1, %ymm0, %ymm0
    vpsrld  $11, \e, %ymm1
    vpslld  $21, \e, %ymm2
    vpor    %ymm2, %ymm1, %ymm1
    vpxor   %ymm1, %ymm0, %ymm0
    vpsrld  $25, \e, %ymm1
    vpslld  $7, \e, %ymm2
    vpor    %ymm2, %ymm1, %ymm1
    vpxor   %ymm1, %ymm0, %ymm0           /* S1(e) */

    vpand   \e, \f, %ymm1
    vpandn  \g, \e, %ymm2
    vpxor   %ymm2, %ymm1, %ymm1           /* Ch(e,f,g) */

    vpaddd  \h, %ymm0, %ymm0
    vpaddd  %ymm1, %ymm0, %ymm0
    vpaddd  .Lavx2_kb+\ko(%rip), %ymm0, %ymm0
    vpaddd  \w, %ymm0, %ymm0              /* T1 */

    vpsrld  $2, \a, %ymm1
    vpslld  $30, \a, %ymm2
    vpor    %ymm2, %ymm1, %ymm1
    vpsrld  $13, \a, %ymm2
    vpslld  $19, \a, %ymm3
    vpor    %ymm3, %ymm2, %ymm2
    vpxor   %ymm2, %ymm1, %ymm1
    vpsrld  $22, \a, %ymm2
    vpslld  $10, \a, %ymm3
    vpor    %ymm3, %ymm2, %ymm2
    vpxor   %ymm2, %ymm1, %ymm1           /* S0(a) */

    vpxor   \a, \b, %ymm2
    vpand   \c, %ymm2, %ymm2
    vpand   \a, \b, %ymm3
    vpxor   %ymm3, %ymm2, %ymm2
    vpaddd  %ymm2, %ymm1, %ymm1           /* T2 = S0 + Maj */

    vpaddd  %ymm0, \d, \d                 /* new e */
    vpaddd  %ymm1, %ymm0, \h              /* new a */
.endm

meatrider_compress8_avx2:
    pushq   %rbp
    movq    %rsp, %rbp
    andq    $-32, %rsp
    subq    $512, %rsp

    vmovdqa .Lavx2_bswap(%rip), %ymm6
    vmovd   0(%rdi), %xmm0
    vpbroadcastd %xmm0, %ymm8
    vmovd   4(%rdi), %xmm0
    vpbroadcastd %xmm0, %ymm9
    vmovd   8(%rdi), %xmm0
    vpbroadcastd %xmm0, %ymm10
    vmovd   12(%rdi), %xmm0
    vpbroadcastd %xmm0, %ymm11
    vmovd   16(%rdi), %xmm0
    vpbroadcastd %xmm0, %ymm12
    vmovd   20(%rdi), %xmm0
    vpbroadcastd %xmm0, %ymm13
    vmovd   24(%rdi), %xmm0
    vpbroadcastd %xmm0, %ymm14
    vmovd   28(%rdi), %xmm0
    vpbroadcastd %xmm0, %ymm15
    LOADW 0
    vmovdqa %ymm7, 0(%rsp)
    ROUND %ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm7,0
    LOADW 4
    vmovdqa %ymm7, 32(%rsp)
    ROUND %ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm7,32
    LOADW 8
    vmovdqa %ymm7, 64(%rsp)
    ROUND %ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm7,64
    LOADW 12
    vmovdqa %ymm7, 96(%rsp)
    ROUND %ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm7,96
    LOADW 16
    vmovdqa %ymm7, 128(%rsp)
    ROUND %ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm7,128
    LOADW 20
    vmovdqa %ymm7, 160(%rsp)
    ROUND %ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm7,160
    LOADW 24
    vmovdqa %ymm7, 192(%rsp)
    ROUND %ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm7,192
    LOADW 28
    vmovdqa %ymm7, 224(%rsp)
    ROUND %ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm7,224
    LOADW 32
    vmovdqa %ymm7, 256(%rsp)
    ROUND %ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm7,256
    LOADW 36
    vmovdqa %ymm7, 288(%rsp)
    ROUND %ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm7,288
    LOADW 40
    vmovdqa %ymm7, 320(%rsp)
    ROUND %ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm7,320
    LOADW 44
    vmovdqa %ymm7, 352(%rsp)
    ROUND %ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm7,352
    LOADW 48
    vmovdqa %ymm7, 384(%rsp)
    ROUND %ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm7,384
    LOADW 52
    vmovdqa %ymm7, 416(%rsp)
    ROUND %ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm7,416
    LOADW 56
    vmovdqa %ymm7, 448(%rsp)
    ROUND %ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm7,448
    LOADW 60
    vmovdqa %ymm7, 480(%rsp)
    ROUND %ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm7,480
    SCHED 0,32,288,448,0
    ROUND %ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm7,512
    SCHED 32,64,320,480,32
    ROUND %ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm7,544
    SCHED 64,96,352,0,64
    ROUND %ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm7,576
    SCHED 96,128,384,32,96
    ROUND %ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm7,608
    SCHED 128,160,416,64,128
    ROUND %ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm7,640
    SCHED 160,192,448,96,160
    ROUND %ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm7,672
    SCHED 192,224,480,128,192
    ROUND %ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm7,704
    SCHED 224,256,0,160,224
    ROUND %ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm7,736
    SCHED 256,288,32,192,256
    ROUND %ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm7,768
    SCHED 288,320,64,224,288
    ROUND %ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm7,800
    SCHED 320,352,96,256,320
    ROUND %ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm7,832
    SCHED 352,384,128,288,352
    ROUND %ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm7,864
    SCHED 384,416,160,320,384
    ROUND %ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm7,896
    SCHED 416,448,192,352,416
    ROUND %ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm7,928
    SCHED 448,480,224,384,448
    ROUND %ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm7,960
    SCHED 480,0,256,416,480
    ROUND %ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm7,992
    SCHED 0,32,288,448,0
    ROUND %ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm7,1024
    SCHED 32,64,320,480,32
    ROUND %ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm7,1056
    SCHED 64,96,352,0,64
    ROUND %ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm7,1088
    SCHED 96,128,384,32,96
    ROUND %ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm7,1120
    SCHED 128,160,416,64,128
    ROUND %ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm7,1152
    SCHED 160,192,448,96,160
    ROUND %ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm7,1184
    SCHED 192,224,480,128,192
    ROUND %ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm7,1216
    SCHED 224,256,0,160,224
    ROUND %ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm7,1248
    SCHED 256,288,32,192,256
    ROUND %ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm7,1280
    SCHED 288,320,64,224,288
    ROUND %ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm7,1312
    SCHED 320,352,96,256,320
    ROUND %ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm7,1344
    SCHED 352,384,128,288,352
    ROUND %ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm7,1376
    SCHED 384,416,160,320,384
    ROUND %ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm7,1408
    SCHED 416,448,192,352,416
    ROUND %ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm7,1440
    SCHED 448,480,224,384,448
    ROUND %ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm7,1472
    SCHED 480,0,256,416,480
    ROUND %ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm7,1504
    SCHED 0,32,288,448,0
    ROUND %ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm7,1536
    SCHED 32,64,320,480,32
    ROUND %ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm7,1568
    SCHED 64,96,352,0,64
    ROUND %ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm7,1600
    SCHED 96,128,384,32,96
    ROUND %ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm7,1632
    SCHED 128,160,416,64,128
    ROUND %ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm7,1664
    SCHED 160,192,448,96,160
    ROUND %ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm7,1696
    SCHED 192,224,480,128,192
    ROUND %ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm7,1728
    SCHED 224,256,0,160,224
    ROUND %ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm7,1760
    SCHED 256,288,32,192,256
    ROUND %ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm7,1792
    SCHED 288,320,64,224,288
    ROUND %ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm7,1824
    SCHED 320,352,96,256,320
    ROUND %ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm7,1856
    SCHED 352,384,128,288,352
    ROUND %ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm12,%ymm7,1888
    SCHED 384,416,160,320,384
    ROUND %ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm11,%ymm7,1920
    SCHED 416,448,192,352,416
    ROUND %ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm10,%ymm7,1952
    SCHED 448,480,224,384,448
    ROUND %ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm9,%ymm7,1984
    SCHED 480,0,256,416,480
    ROUND %ymm9,%ymm10,%ymm11,%ymm12,%ymm13,%ymm14,%ymm15,%ymm8,%ymm7,2016
    vmovd   0(%rdi), %xmm0
    vpbroadcastd %xmm0, %ymm0
    vpaddd  %ymm0, %ymm8, %ymm8
    vmovd   4(%rdi), %xmm0
    vpbroadcastd %xmm0, %ymm0
    vpaddd  %ymm0, %ymm9, %ymm9
    vmovd   8(%rdi), %xmm0
    vpbroadcastd %xmm0, %ymm0
    vpaddd  %ymm0, %ymm10, %ymm10
    vmovd   12(%rdi), %xmm0
    vpbroadcastd %xmm0, %ymm0
    vpaddd  %ymm0, %ymm11, %ymm11
    vmovd   16(%rdi), %xmm0
    vpbroadcastd %xmm0, %ymm0
    vpaddd  %ymm0, %ymm12, %ymm12
    vmovd   20(%rdi), %xmm0
    vpbroadcastd %xmm0, %ymm0
    vpaddd  %ymm0, %ymm13, %ymm13
    vmovd   24(%rdi), %xmm0
    vpbroadcastd %xmm0, %ymm0
    vpaddd  %ymm0, %ymm14, %ymm14
    vmovd   28(%rdi), %xmm0
    vpbroadcastd %xmm0, %ymm0
    vpaddd  %ymm0, %ymm15, %ymm15

    /* 8x8 dword transpose of the final state (ymm8..ymm15) into lanes. */
    vpunpckldq %ymm9, %ymm8, %ymm0
    vpunpckhdq %ymm9, %ymm8, %ymm1
    vpunpckldq %ymm11, %ymm10, %ymm2
    vpunpckhdq %ymm11, %ymm10, %ymm3
    vpunpckldq %ymm13, %ymm12, %ymm4
    vpunpckhdq %ymm13, %ymm12, %ymm5
    vpunpckldq %ymm15, %ymm14, %ymm6
    vpunpckhdq %ymm15, %ymm14, %ymm7

    vpunpcklqdq %ymm2, %ymm0, %ymm8
    vpunpckhqdq %ymm2, %ymm0, %ymm9
    vpunpcklqdq %ymm3, %ymm1, %ymm10
    vpunpckhqdq %ymm3, %ymm1, %ymm11
    vpunpcklqdq %ymm6, %ymm4, %ymm12
    vpunpckhqdq %ymm6, %ymm4, %ymm13
    vpunpcklqdq %ymm7, %ymm5, %ymm14
    vpunpckhqdq %ymm7, %ymm5, %ymm15

    vperm2i128 $0x20, %ymm12, %ymm8, %ymm0
    vperm2i128 $0x31, %ymm12, %ymm8, %ymm4
    vperm2i128 $0x20, %ymm13, %ymm9, %ymm1
    vperm2i128 $0x31, %ymm13, %ymm9, %ymm5
    vperm2i128 $0x20, %ymm14, %ymm10, %ymm2
    vperm2i128 $0x31, %ymm14, %ymm10, %ymm6
    vperm2i128 $0x20, %ymm15, %ymm11, %ymm3
    vperm2i128 $0x31, %ymm15, %ymm11, %ymm7

    vmovdqa .Lavx2_bswap(%rip), %ymm8
    vpshufb %ymm8, %ymm0, %ymm0
    vpshufb %ymm8, %ymm1, %ymm1
    vpshufb %ymm8, %ymm2, %ymm2
    vpshufb %ymm8, %ymm3, %ymm3
    vpshufb %ymm8, %ymm4, %ymm4
    vpshufb %ymm8, %ymm5, %ymm5
    vpshufb %ymm8, %ymm6, %ymm6
    vpshufb %ymm8, %ymm7, %ymm7

    vmovdqu %ymm0, 0(%rdx)
    vmovdqu %ymm1, 32(%rdx)
    vmovdqu %ymm2, 64(%rdx)
    vmovdqu %ymm3, 96(%rdx)
    vmovdqu %ymm4, 128(%rdx)
    vmovdqu %ymm5, 160(%rdx)
    vmovdqu %ymm6, 192(%rdx)
    vmovdqu %ymm7, 224(%rdx)

    movq    %rbp, %rsp
    popq    %rbp
    vzeroupper
    ret
    .size meatrider_compress8_avx2, .-meatrider_compress8_avx2

    .section .note.GNU-stack,"",@progbits

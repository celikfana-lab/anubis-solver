/*
 * shani.s — SHA-256 compression with Intel SHA extensions.
 *
 *   void sha256_block_shani(uint32_t state[8], const uint8_t block[64]);
 *   void sha256_compress8_shani(const uint32_t mid[8],
 *                               const uint8_t tails[8][64],
 *                               uint8_t out[8][32]);
 *
 * The first function folds one 64-byte block into an existing midstate. This
 * is the hot path for `fast`/`slow`/`sha256` on CPUs that have the SHA
 * extension: one block costs roughly 80 cycles instead of ~600. It uses no
 * stack.
 *
 * The second function hashes eight independent padded tail blocks from a
 * shared midstate. It processes them as four pairs, interleaving two complete
 * SHA-256 states per pair so SHA256RNDS2 latency is hidden, and writes eight
 * big-endian digests in AoS form. The pair loop uses 64 bytes of stack for
 * the saved midstate.
 *
 * The state is kept in the layout the SHA instructions want:
 *     xmm = (A, B, E, F)      xmm = (C, D, G, H)
 * and every SHA256RNDS2 consumes two rounds with xmm0 holding W+K.
 *
 * Schedule interleaving follows OpenSSL's CRYPTOGAMS SHA-NI schedule: the
 * first msg1 runs during rounds 4-7, msg2/palignr/msg1 work is placed between
 * the two SHA256RNDS2 halves, and the byte-swap mask stays in a dedicated
 * register while the initial state is saved separately.
 */

    .section .rodata
    .align 16
.Lshani_bsmask:
    .byte 3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12

    .align 16
.Lshani_k:
    .long 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    .long 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    .long 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    .long 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    .long 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    .long 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    .long 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    .long 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    .long 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    .long 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    .long 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    .long 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    .long 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    .long 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    .long 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    .long 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2

    .text
    .globl sha256_block_shani
    .hidden sha256_block_shani
    .type sha256_block_shani, @function

/* A 4-round group with the steady-state schedule interleaving.  m0 is the
 * message vector used by this group; m1..m3 are the following vectors. */
.macro RNDS_GROUP m0, m1, m2, m3, koff
    movdqa  .Lshani_k+\koff(%rip), %xmm0
    paddd   \m0, %xmm0
    sha256msg2 \m0, \m1
    sha256rnds2 %xmm0, %xmm1, %xmm2
    pshufd  $0x0E, %xmm0, %xmm0
    movdqa  \m1, %xmm7
    palignr $4, \m0, %xmm7
    nop
    paddd   %xmm7, \m2
    sha256msg1 \m0, \m3
    sha256rnds2 %xmm0, %xmm2, %xmm1
.endm

.macro RNDS_GROUP_NOMSG2 m0, m1, m2, m3, koff
    movdqa  .Lshani_k+\koff(%rip), %xmm0
    paddd   \m0, %xmm0
    sha256rnds2 %xmm0, %xmm1, %xmm2
    pshufd  $0x0E, %xmm0, %xmm0
    movdqa  \m1, %xmm7
    palignr $4, \m0, %xmm7
    nop
    paddd   %xmm7, \m2
    sha256msg1 \m0, \m3
    sha256rnds2 %xmm0, %xmm2, %xmm1
.endm

.macro RNDS_TAIL13 m0, m1, m2, koff
    movdqa  .Lshani_k+\koff(%rip), %xmm0
    paddd   \m0, %xmm0
    sha256msg2 \m0, \m1
    sha256rnds2 %xmm0, %xmm1, %xmm2
    pshufd  $0x0E, %xmm0, %xmm0
    movdqa  \m1, %xmm7
    palignr $4, \m0, %xmm7
    sha256rnds2 %xmm0, %xmm2, %xmm1
    paddd   %xmm7, \m2
.endm

.macro RNDS_TAIL14 m1, m2, koff
    movdqa  .Lshani_k+\koff(%rip), %xmm0
    paddd   \m1, %xmm0
    sha256rnds2 %xmm0, %xmm1, %xmm2
    pshufd  $0x0E, %xmm0, %xmm0
    sha256msg2 \m1, \m2
    nop
    sha256rnds2 %xmm0, %xmm2, %xmm1
.endm

.macro RNDS_TAIL15 m2, koff
    movdqa  .Lshani_k+\koff(%rip), %xmm0
    paddd   \m2, %xmm0
    nop
    sha256rnds2 %xmm0, %xmm1, %xmm2
    pshufd  $0x0E, %xmm0, %xmm0
    nop
    sha256rnds2 %xmm0, %xmm2, %xmm1
.endm

sha256_block_shani:
    /* Load the midstate and reorder it into (ABEF, CDGH). */
    movdqu  (%rdi), %xmm1
    movdqu  16(%rdi), %xmm2
    movdqa  .Lshani_bsmask(%rip), %xmm8
    pshufd  $0x1B, %xmm1, %xmm0
    pshufd  $0xB1, %xmm1, %xmm1
    pshufd  $0x1B, %xmm2, %xmm2
    palignr $8, %xmm2, %xmm1
    punpcklqdq %xmm0, %xmm2

    /* Rounds 0-3: load all four message vectors and start the schedule. */
    movdqu  0(%rsi), %xmm3
    movdqu  16(%rsi), %xmm4
    movdqu  32(%rsi), %xmm5
    pshufb  %xmm8, %xmm3
    movdqu  48(%rsi), %xmm6

    movdqa  .Lshani_k+0(%rip), %xmm0
    paddd   %xmm3, %xmm0
    pshufb  %xmm8, %xmm4
    movdqa  %xmm2, %xmm10          /* CDGH_SAVE */
    sha256rnds2 %xmm0, %xmm1, %xmm2
    pshufd  $0x0E, %xmm0, %xmm0
    nop
    movdqa  %xmm1, %xmm9           /* ABEF_SAVE */
    sha256rnds2 %xmm0, %xmm2, %xmm1

    /* Rounds 4-7 */
    movdqa  .Lshani_k+16(%rip), %xmm0
    paddd   %xmm4, %xmm0
    pshufb  %xmm8, %xmm5
    sha256rnds2 %xmm0, %xmm1, %xmm2
    pshufd  $0x0E, %xmm0, %xmm0
    sha256msg1 %xmm4, %xmm3
    sha256rnds2 %xmm0, %xmm2, %xmm1

    /* Rounds 8-11 */
    movdqa  .Lshani_k+32(%rip), %xmm0
    paddd   %xmm5, %xmm0
    pshufb  %xmm8, %xmm6
    sha256rnds2 %xmm0, %xmm1, %xmm2
    pshufd  $0x0E, %xmm0, %xmm0
    movdqa  %xmm6, %xmm7
    palignr $4, %xmm5, %xmm7
    nop
    paddd   %xmm7, %xmm3
    sha256msg1 %xmm5, %xmm4
    sha256rnds2 %xmm0, %xmm2, %xmm1

    /* Rounds 12-15 */
    movdqa  .Lshani_k+48(%rip), %xmm0
    paddd   %xmm6, %xmm0
    sha256msg2 %xmm6, %xmm3
    sha256rnds2 %xmm0, %xmm1, %xmm2
    pshufd  $0x0E, %xmm0, %xmm0
    movdqa  %xmm3, %xmm7
    palignr $4, %xmm6, %xmm7
    nop
    paddd   %xmm7, %xmm4
    sha256msg1 %xmm6, %xmm5
    sha256rnds2 %xmm0, %xmm2, %xmm1

    /* Rounds 16-19 */
    RNDS_GROUP %xmm3, %xmm4, %xmm5, %xmm6, 64
    /* Rounds 20-23 */
    RNDS_GROUP %xmm4, %xmm5, %xmm6, %xmm3, 80
    /* Rounds 24-27 */
    RNDS_GROUP %xmm5, %xmm6, %xmm3, %xmm4, 96
    /* Rounds 28-31 */
    RNDS_GROUP %xmm6, %xmm3, %xmm4, %xmm5, 112
    /* Rounds 32-35 */
    RNDS_GROUP %xmm3, %xmm4, %xmm5, %xmm6, 128
    /* Rounds 36-39 */
    RNDS_GROUP %xmm4, %xmm5, %xmm6, %xmm3, 144
    /* Rounds 40-43 */
    RNDS_GROUP %xmm5, %xmm6, %xmm3, %xmm4, 160
    /* Rounds 44-47 */
    RNDS_GROUP %xmm6, %xmm3, %xmm4, %xmm5, 176
    /* Rounds 48-51 */
    RNDS_GROUP %xmm3, %xmm4, %xmm5, %xmm6, 192
    /* Rounds 52-55 */
    RNDS_TAIL13 %xmm4, %xmm5, %xmm6, 208
    /* Rounds 56-59 */
    RNDS_TAIL14 %xmm5, %xmm6, 224
    /* Rounds 60-63 */
    RNDS_TAIL15 %xmm6, 240

    /* Add the saved midstate and store in the original layout. */
    paddd   %xmm10, %xmm2
    paddd   %xmm9, %xmm1
    pshufd  $0xB1, %xmm2, %xmm2
    pshufd  $0x1B, %xmm1, %xmm7
    pshufd  $0xB1, %xmm1, %xmm1
    punpckhqdq %xmm2, %xmm1
    palignr $8, %xmm7, %xmm2
    movdqu  %xmm1, (%rdi)
    movdqu  %xmm2, 16(%rdi)
    ret
    .size sha256_block_shani, .-sha256_block_shani


/* ------------------------------------------------------------------ */
/* Eight independent blocks, processed as four interleaved SHA-NI      */
/* pairs.  Each pair keeps two complete SHA-256 states and schedules   */
/* live so the SHA unit sees independent work from both lanes.         */
/* ------------------------------------------------------------------ */

.macro LOAD_W2 m0, n0, koff
    movdqa  .Lshani_k+\koff(%rip), %xmm1
    paddd   \m0, %xmm1
    movdqa  .Lshani_k+\koff(%rip), %xmm2
    paddd   \n0, %xmm2
.endm

.macro RNDS2_FIRST2
    movdqa  %xmm1, %xmm0
    sha256rnds2 %xmm0, %xmm12, %xmm13
    pshufd  $0x0E, %xmm1, %xmm1
    movdqa  %xmm2, %xmm0
    sha256rnds2 %xmm0, %xmm14, %xmm15
    pshufd  $0x0E, %xmm2, %xmm2
.endm

.macro RNDS2_SECOND2
    movdqa  %xmm1, %xmm0
    sha256rnds2 %xmm0, %xmm13, %xmm12
    movdqa  %xmm2, %xmm0
    sha256rnds2 %xmm0, %xmm15, %xmm14
.endm

.macro GROUP2_G0 m0, n0, koff
    LOAD_W2 \m0, \n0, \koff
    RNDS2_FIRST2
    RNDS2_SECOND2
.endm

.macro GROUP2_G1 m0, n0, d0, dn0, koff
    LOAD_W2 \m0, \n0, \koff
    RNDS2_FIRST2
    sha256msg1 \m0, \d0
    sha256msg1 \n0, \dn0
    RNDS2_SECOND2
.endm

.macro GROUP2_NOMSG2 m0,m1,m2,m3, n0,n1,n2,n3, koff
    LOAD_W2 \m0, \n0, \koff
    RNDS2_FIRST2
    movdqa  \m1, %xmm3
    palignr $4, \m0, %xmm3
    paddd   %xmm3, \m2
    movdqa  \n1, %xmm3
    palignr $4, \n0, %xmm3
    paddd   %xmm3, \n2
    sha256msg1 \m0, \m3
    sha256msg1 \n0, \n3
    RNDS2_SECOND2
.endm

.macro GROUP2_STEADY m0,m1,m2,m3, n0,n1,n2,n3, koff
    LOAD_W2 \m0, \n0, \koff
    sha256msg2 \m0, \m1
    sha256msg2 \n0, \n1
    RNDS2_FIRST2
    movdqa  \m1, %xmm3
    palignr $4, \m0, %xmm3
    paddd   %xmm3, \m2
    movdqa  \n1, %xmm3
    palignr $4, \n0, %xmm3
    paddd   %xmm3, \n2
    sha256msg1 \m0, \m3
    sha256msg1 \n0, \n3
    RNDS2_SECOND2
.endm

.macro GROUP2_TAIL13 m0,m1,m2, n0,n1,n2, koff
    LOAD_W2 \m0, \n0, \koff
    sha256msg2 \m0, \m1
    sha256msg2 \n0, \n1
    RNDS2_FIRST2
    movdqa  \m1, %xmm3
    palignr $4, \m0, %xmm3
    paddd   %xmm3, \m2
    movdqa  \n1, %xmm3
    palignr $4, \n0, %xmm3
    paddd   %xmm3, \n2
    RNDS2_SECOND2
.endm

.macro GROUP2_TAIL14 m0,m1, n0,n1, koff
    LOAD_W2 \m0, \n0, \koff
    RNDS2_FIRST2
    sha256msg2 \m0, \m1
    sha256msg2 \n0, \n1
    RNDS2_SECOND2
.endm

.macro GROUP2_TAIL15 m0, n0, koff
    LOAD_W2 \m0, \n0, \koff
    RNDS2_FIRST2
    RNDS2_SECOND2
.endm

    .globl sha256_compress8_shani
    .hidden sha256_compress8_shani
    .type sha256_compress8_shani, @function
sha256_compress8_shani:
    pushq   %rbp
    movq    %rsp, %rbp
    andq    $-16, %rsp
    subq    $64, %rsp

    /* Convert the shared midstate once and keep both lane copies on the stack. */
    movdqu  0(%rdi), %xmm12
    movdqu  16(%rdi), %xmm13
    pshufd  $0x1B, %xmm12, %xmm0
    pshufd  $0xB1, %xmm12, %xmm12
    pshufd  $0x1B, %xmm13, %xmm13
    palignr $8, %xmm13, %xmm12
    punpcklqdq %xmm0, %xmm13
    movdqa  %xmm12, %xmm14
    movdqa  %xmm13, %xmm15
    movdqa  %xmm12, 0(%rsp)
    movdqa  %xmm13, 16(%rsp)
    movdqa  %xmm14, 32(%rsp)
    movdqa  %xmm15, 48(%rsp)

    movl    $4, %ecx
.Lshani_pair_loop:
    movdqa  0(%rsp), %xmm12
    movdqa  16(%rsp), %xmm13
    movdqa  32(%rsp), %xmm14
    movdqa  48(%rsp), %xmm15

    movdqa  .Lshani_bsmask(%rip), %xmm0
    movdqu  0(%rsi), %xmm4
    movdqu  64(%rsi), %xmm8
    movdqu  16(%rsi), %xmm5
    movdqu  80(%rsi), %xmm9
    movdqu  32(%rsi), %xmm6
    movdqu  96(%rsi), %xmm10
    movdqu  48(%rsi), %xmm7
    movdqu  112(%rsi), %xmm11
    pshufb  %xmm0, %xmm4
    pshufb  %xmm0, %xmm5
    pshufb  %xmm0, %xmm6
    pshufb  %xmm0, %xmm7
    pshufb  %xmm0, %xmm8
    pshufb  %xmm0, %xmm9
    pshufb  %xmm0, %xmm10
    pshufb  %xmm0, %xmm11

    GROUP2_G0 %xmm4,%xmm8,0
    GROUP2_G1 %xmm5,%xmm9,%xmm4,%xmm8,16
    GROUP2_NOMSG2 %xmm6,%xmm7,%xmm4,%xmm5,%xmm10,%xmm11,%xmm8,%xmm9,32
    GROUP2_STEADY %xmm7,%xmm4,%xmm5,%xmm6,%xmm11,%xmm8,%xmm9,%xmm10,48
    GROUP2_STEADY %xmm4,%xmm5,%xmm6,%xmm7,%xmm8,%xmm9,%xmm10,%xmm11,64
    GROUP2_STEADY %xmm5,%xmm6,%xmm7,%xmm4,%xmm9,%xmm10,%xmm11,%xmm8,80
    GROUP2_STEADY %xmm6,%xmm7,%xmm4,%xmm5,%xmm10,%xmm11,%xmm8,%xmm9,96
    GROUP2_STEADY %xmm7,%xmm4,%xmm5,%xmm6,%xmm11,%xmm8,%xmm9,%xmm10,112
    GROUP2_STEADY %xmm4,%xmm5,%xmm6,%xmm7,%xmm8,%xmm9,%xmm10,%xmm11,128
    GROUP2_STEADY %xmm5,%xmm6,%xmm7,%xmm4,%xmm9,%xmm10,%xmm11,%xmm8,144
    GROUP2_STEADY %xmm6,%xmm7,%xmm4,%xmm5,%xmm10,%xmm11,%xmm8,%xmm9,160
    GROUP2_STEADY %xmm7,%xmm4,%xmm5,%xmm6,%xmm11,%xmm8,%xmm9,%xmm10,176
    GROUP2_STEADY %xmm4,%xmm5,%xmm6,%xmm7,%xmm8,%xmm9,%xmm10,%xmm11,192
    GROUP2_TAIL13 %xmm5,%xmm6,%xmm7,%xmm9,%xmm10,%xmm11,208
    GROUP2_TAIL14 %xmm6,%xmm7,%xmm10,%xmm11,224
    GROUP2_TAIL15 %xmm7,%xmm11,240

    paddd   0(%rsp), %xmm12
    paddd   16(%rsp), %xmm13
    paddd   32(%rsp), %xmm14
    paddd   48(%rsp), %xmm15

    /* Lane 0: ABEF in xmm12, CDGH in xmm13. */
    pshufd  $0xB1, %xmm13, %xmm13
    pshufd  $0x1B, %xmm12, %xmm0
    pshufd  $0xB1, %xmm12, %xmm12
    punpckhqdq %xmm13, %xmm12
    palignr $8, %xmm0, %xmm13
    movdqa  .Lshani_bsmask(%rip), %xmm0
    pshufb  %xmm0, %xmm12
    pshufb  %xmm0, %xmm13
    movdqu  %xmm12, 0(%rdx)
    movdqu  %xmm13, 16(%rdx)

    /* Lane 1: ABEF in xmm14, CDGH in xmm15. */
    pshufd  $0xB1, %xmm15, %xmm15
    pshufd  $0x1B, %xmm14, %xmm2
    pshufd  $0xB1, %xmm14, %xmm14
    punpckhqdq %xmm15, %xmm14
    palignr $8, %xmm2, %xmm15
    pshufb  %xmm0, %xmm14
    pshufb  %xmm0, %xmm15
    movdqu  %xmm14, 32(%rdx)
    movdqu  %xmm15, 48(%rdx)

    addq    $128, %rsi
    addq    $64, %rdx
    decl    %ecx
    jnz     .Lshani_pair_loop

    movq    %rbp, %rsp
    popq    %rbp
    ret
    .size sha256_compress8_shani, .-sha256_compress8_shani

    .section .note.GNU-stack,"",@progbits

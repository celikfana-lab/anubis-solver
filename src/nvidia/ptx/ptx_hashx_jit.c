/*
 * ptx_hashx_jit.c -- emit the program-specialized HashX kernel in PTX.
 *
 * C port of gen_hashx_ptx_jit.py. A HashX program is fixed for a whole
 * challenge, so unrolling it removes the program array, the dispatch and the
 * 96-byte local frame the interpreter needs. Each `r[0..7]` becomes a real
 * 64-bit PTX register; a BRANCH target is a compile-time label and the
 * replayed body is emitted behind a per-thread predicate.
 *
 * The emitted story is the Python generator's, line for line, so the two can
 * be diffed (see test_hashx_ptx_jit_c.py) and the driver compiles either to
 * the same kernel.
 *
 * Entry point and ABI, identical to hashx_interp.ptx:
 *
 *   hashx_kernel(u64 k0..k3, u64 prog_ptr, u32 code_size, u32 difficulty,
 *                u32 base, u32 count, u64 results_ptr)
 *
 * prog_ptr and code_size are ignored (the program is baked in).
 */

#include "ptx_hashx_jit.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define JIT_MAX_INSTR 512

typedef struct {
    char  *p;
    size_t len;
    size_t cap;
    int    oom;
} sb;

static void sb_grow(sb *b, size_t need) {
    size_t cap;
    char *p;

    if (b->oom) {
        return;
    }
    if (b->len + need + 1 <= b->cap) {
        return;
    }
    cap = b->cap ? b->cap : 65536u;
    while (cap < b->len + need + 1) {
        cap *= 2u;
    }
    p = (char *)realloc(b->p, cap);
    if (p == NULL) {
        b->oom = 1;
        return;
    }
    b->p = p;
    b->cap = cap;
}

static void sb_puts(sb *b, const char *s) {
    size_t n = strlen(s);

    sb_grow(b, n);
    if (b->oom) {
        return;
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
}

static void sb_addf(sb *b, const char *fmt, ...) {
    va_list ap;
    va_list ap2;
    int n;

    va_start(ap, fmt);
    va_copy(ap2, ap);
    n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        b->oom = 1;
        va_end(ap2);
        return;
    }
    sb_grow(b, (size_t)n);
    if (b->oom) {
        va_end(ap2);
        return;
    }
    (void)vsnprintf(b->p + b->len, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    b->len += (size_t)n;
}

/* The 64-bit value the interpreter gets from sign_extend_2s_compl(imm). */
static uint64_t sext64(uint32_t imm) {
    int64_t v = (int64_t)(int32_t)imm;

    return (uint64_t)v;
}

static void sipround(sb *e, const char *const v[4],
                     const char *const t[2]) {
    /* rotl(dst, n) -> shl t0, dst, n; shr t1, dst, 64-n; or dst, t0, t1 */
#define ROTL(dst, n)                                                         \
    do {                                                                     \
        sb_addf(e, "    shl.b64 %s, %s, %d;\n", t[0], (dst), (n));           \
        sb_addf(e, "    shr.u64 %s, %s, %d;\n", t[1], (dst), 64 - (n));      \
        sb_addf(e, "    or.b64 %s, %s, %s;\n", (dst), t[0], t[1]);           \
    } while (0)

    sb_addf(e, "    add.u64 %s, %s, %s;\n", v[0], v[0], v[1]);
    sb_addf(e, "    add.u64 %s, %s, %s;\n", v[2], v[2], v[3]);
    ROTL(v[1], 13);
    ROTL(v[3], 16);
    sb_addf(e, "    xor.b64 %s, %s, %s;\n", v[1], v[1], v[0]);
    sb_addf(e, "    xor.b64 %s, %s, %s;\n", v[3], v[3], v[2]);
    ROTL(v[0], 32);
    sb_addf(e, "    add.u64 %s, %s, %s;\n", v[2], v[2], v[1]);
    sb_addf(e, "    add.u64 %s, %s, %s;\n", v[0], v[0], v[3]);
    ROTL(v[1], 17);
    ROTL(v[3], 21);
    sb_addf(e, "    xor.b64 %s, %s, %s;\n", v[1], v[1], v[2]);
    sb_addf(e, "    xor.b64 %s, %s, %s;\n", v[3], v[3], v[0]);
    ROTL(v[2], 32);
#undef ROTL
}

/* One HashX instruction. `replay` means branch_enable is already false. */
static int emit_op(sb *e, const uint32_t *ins, const char *const R[8],
                   const char *const H[8], const char *const t[2],
                   int replay) {
    uint32_t op = ins[0];
    uint32_t dst = ins[1];
    uint32_t src = ins[2];
    uint32_t imm32 = ins[3];
    const char *d = R[dst & 7u];
    const char *s = R[src & 7u];

    (void)H;
    (void)replay;

    switch (op) {
    case 0: /* UMULH_R */
        sb_addf(e, "    mul.hi.u64 %s, %s, %s;\n", d, d, s);
        sb_addf(e, "    cvt.u32.u64 %%res, %s;\n", d);
        return 0;
    case 1: /* SMULH_R */
        sb_addf(e, "    mul.hi.s64 %s, %s, %s;\n", d, d, s);
        sb_addf(e, "    cvt.u32.u64 %%res, %s;\n", d);
        return 0;
    case 2: /* MUL_R */
        sb_addf(e, "    mul.lo.u64 %s, %s, %s;\n", d, d, s);
        return 0;
    case 3: /* SUB_R */
        sb_addf(e, "    sub.u64 %s, %s, %s;\n", d, d, s);
        return 0;
    case 4: /* XOR_R */
        sb_addf(e, "    xor.b64 %s, %s, %s;\n", d, d, s);
        return 0;
    case 5: { /* ADD_RS */
        uint32_t sh = imm32 & 63u;

        if (sh == 0u) {
            sb_addf(e, "    add.u64 %s, %s, %s;\n", d, d, s);
        } else {
            sb_addf(e, "    shl.b64 %s, %s, %u;\n", t[0], s, sh);
            sb_addf(e, "    add.u64 %s, %s, %s;\n", d, d, t[0]);
        }
        return 0;
    }
    case 6: { /* ROR_C */
        uint32_t sh = imm32 & 63u;

        if (sh != 0u) {
            sb_addf(e, "    shr.u64 %s, %s, %u;\n", t[0], d, sh);
            sb_addf(e, "    shl.b64 %s, %s, %u;\n", t[1], d, 64u - sh);
            sb_addf(e, "    or.b64 %s, %s, %s;\n", d, t[0], t[1]);
        }
        return 0;
    }
    case 7: /* ADD_C */
        sb_addf(e, "    add.u64 %s, %s, 0x%016llx;\n", d, d,
                (unsigned long long)sext64(imm32));
        return 0;
    case 8: /* XOR_C */
        sb_addf(e, "    xor.b64 %s, %s, 0x%016llx;\n", d, d,
                (unsigned long long)sext64(imm32));
        return 0;
    case 9:  /* TARGET */
    case 10: /* BRANCH (replay: nothing to do) */
        return 0;
    default:
        return -1;
    }
}

int anubis_ptx_hashx_jit_generate(const uint64_t keys[4], const uint32_t *prog,
                                  uint32_t instructions, const char *target,
                                  const char *version, const char *name,
                                  char **out, size_t *out_len) {
    sb e;
    const char *V[4] = { "%v0", "%v1", "%v2", "%v3" };
    const char *R[8];
    const char *K[4] = { "%k0", "%k1", "%k2", "%k3" };
    const char *kn[4] = { "k0", "k1", "k2", "k3" };
    const char *H[8];
    const char *t[2] = { "%ta", "%tb" };
    char Rbuf[8][8];
    char Hbuf[8][8];
    uint32_t target_idx = 0;
    uint32_t i;
    int j;

    if (keys == NULL || prog == NULL || out == NULL || out_len == NULL) {
        return -1;
    }
    if (instructions == 0u || instructions > JIT_MAX_INSTR) {
        return -1;
    }
    if (target == NULL) {
        target = "sm_75";
    }
    if (version == NULL) {
        version = "7.5";
    }
    if (name == NULL) {
        name = "hashx_kernel";
    }

    for (i = 0; i < 8u; i++) {
        snprintf(Rbuf[i], sizeof(Rbuf[i]), "%%r%u", i);
        snprintf(Hbuf[i], sizeof(Hbuf[i]), "%%h%u", i);
        R[i] = Rbuf[i];
        H[i] = Hbuf[i];
    }

    memset(&e, 0, sizeof(e));

    sb_puts(&e, "/*\n");
    sb_puts(&e, " * hashx_jit.ptx -- HashX proof-of-work, program-specialized (complete).\n");
    sb_puts(&e, " *\n");
    sb_puts(&e, " * Generated by ptx_hashx_jit.c (C port of gen_hashx_ptx_jit.py);\n");
    sb_puts(&e, " * do not edit by hand.\n");
    sb_puts(&e, " *\n");
    sb_addf(&e, " * The %u-instruction HashX program is unrolled: r[0..7] are real\n",
            instructions);
    sb_puts(&e, " * 64-bit registers, the branch target is a compile-time label, and the\n");
    sb_puts(&e, " * second pass of a taken branch is emitted behind a predicate.\n");
    sb_puts(&e, " *\n");
    sb_puts(&e, " *   results: u32 count; u32 pad[3]; u32 nonces[8]; u32 hashes[8][8];\n");
    sb_puts(&e, " */\n");
    sb_puts(&e, "\n");
    sb_addf(&e, ".version %s\n", version);
    sb_addf(&e, ".target %s\n", target);
    sb_puts(&e, ".address_size 64\n");
    sb_puts(&e, "\n");
    sb_addf(&e, ".visible .entry %s(\n", name);
    sb_puts(&e, "    .param .u64 k0, .param .u64 k1, .param .u64 k2, .param .u64 k3,\n");
    sb_puts(&e, "    .param .u64 prog_ptr,\n");
    sb_puts(&e, "    .param .u32 code_size,\n");
    sb_puts(&e, "    .param .u32 difficulty,\n");
    sb_puts(&e, "    .param .u32 base,\n");
    sb_puts(&e, "    .param .u32 count,\n");
    sb_puts(&e, "    .param .u64 results_ptr\n");
    sb_puts(&e, ") {\n");
    sb_puts(&e, "    .reg .pred %p, %q, %pbe;\n");
    sb_puts(&e, "    .reg .u32 %nt, %ct, %tx, %idx, %nonce32, %difficulty;\n");
    sb_puts(&e, "    .reg .u32 %base, %count, %res, %slot, %total, %lz;\n");
    sb_puts(&e, "    .reg .u32 %h0, %h1, %h2, %h3, %h4, %h5, %h6, %h7, %zero;\n");
    sb_puts(&e, "    .reg .u32 %t0;\n");
    sb_puts(&e, "    .reg .u64 %k0, %k1, %k2, %k3, %results;\n");
    sb_puts(&e, "    .reg .u64 %v0, %v1, %v2, %v3, %ta, %tb;\n");
    sb_puts(&e, "    .reg .u64 %r0, %r1, %r2, %r3, %r4, %r5, %r6, %r7;\n");
    sb_puts(&e, "    .reg .u64 %nonce, %ad, %off;\n");
    sb_puts(&e, "    .reg .u64 %w0, %w1, %w2, %w3;\n");
    sb_puts(&e, "\n");
    for (i = 0; i < 4u; i++) {
        sb_addf(&e, "    ld.param.u64 %%%s, [%s];\n", kn[i], kn[i]);
    }
    sb_puts(&e, "    ld.param.u32 %difficulty, [difficulty];\n");
    sb_puts(&e, "    ld.param.u32 %base, [base];\n");
    sb_puts(&e, "    ld.param.u32 %count, [count];\n");
    sb_puts(&e, "    ld.param.u64 %results, [results_ptr];\n");
    sb_puts(&e, "\n");
    sb_puts(&e, "    mov.u32 %nt, %ntid.x;\n");
    sb_puts(&e, "    mov.u32 %ct, %ctaid.x;\n");
    sb_puts(&e, "    mov.u32 %tx, %tid.x;\n");
    sb_puts(&e, "    mad.lo.u32 %idx, %ct, %nt, %tx;\n");
    sb_puts(&e, "    setp.ge.u32 %p, %idx, %count;\n");
    sb_puts(&e, "    @%p bra BB_DONE;\n");
    sb_puts(&e, "    add.u32 %nonce32, %base, %idx;\n");
    sb_puts(&e, "    cvt.u64.u32 %nonce, %nonce32;\n");
    sb_puts(&e, "\n");
    sb_puts(&e, "    /* ---- expand r[0..7]: SipHash(key, nonce) ---- */\n");
    sb_puts(&e, "    mov.u64 %v0, %k0;\n");
    sb_puts(&e, "    mov.u64 %v1, %k1;\n");
    sb_puts(&e, "    mov.u64 %v2, %k2;\n");
    sb_puts(&e, "    mov.u64 %v3, %k3;\n");
    sb_puts(&e, "    xor.b64 %v1, %v1, 0xee;\n");
    sb_puts(&e, "    xor.b64 %v3, %v3, %nonce;\n");
    sipround(&e, V, t);
    sipround(&e, V, t);
    sb_puts(&e, "    xor.b64 %v0, %v0, %nonce;\n");
    sb_puts(&e, "    xor.b64 %v2, %v2, 0xee;\n");
    for (j = 0; j < 4; j++) {
        sipround(&e, V, t);
    }
    for (i = 0; i < 4u; i++) {
        sb_addf(&e, "    mov.u64 %s, %s;\n", R[i], V[i]);
    }
    sb_puts(&e, "    xor.b64 %v1, %v1, 0xdd;\n");
    for (j = 0; j < 4; j++) {
        sipround(&e, V, t);
    }
    for (i = 0; i < 4u; i++) {
        sb_addf(&e, "    mov.u64 %s, %s;\n", R[4 + i], V[i]);
    }
    sb_puts(&e, "\n");
    sb_puts(&e, "    mov.u32 %zero, 0;\n");
    sb_puts(&e, "    setp.eq.u32 %pbe, %zero, %zero;\n");
    sb_puts(&e, "    mov.u32 %res, 0;\n");
    sb_puts(&e, "\n");

    /* ---- the program, unrolled ------------------------------------- */
    /* The replay is a back-edge, not a second copy: a taken branch jumps to
     * the block start with %pbe true, and the clear-on-take makes the second
     * pass fall through. That removes the duplicated body and the
     * unconditional jump over it on every nonce. */
    if (instructions > 0u && prog[0] != 9u) {
        sb_puts(&e, "BB_TGT_0:\n");
    }
    for (i = 0; i < instructions; i++) {
        const uint32_t *ins = prog + 4u * i;
        uint32_t op = ins[0];

        if (op == 9u) { /* TARGET */
            target_idx = i;
            sb_addf(&e, "BB_TGT_%u:\n", i);
            continue;
        }
        if (op == 10u) { /* BRANCH */
            sb_addf(&e, "    /* %u: BRANCH -> %u */\n", i, target_idx);
            sb_addf(&e, "    and.b32 %%t0, %%res, 0x%08x;\n", ins[3]);
            sb_puts(&e, "    setp.eq.u32 %p, %t0, 0;\n");
            sb_puts(&e, "    and.pred %p, %p, %pbe;\n");
            sb_puts(&e, "    @%p xor.pred %pbe, %pbe, %pbe;\n");
            sb_addf(&e, "    @%%p bra BB_TGT_%u;\n", target_idx);
            continue;
        }
        if (emit_op(&e, ins, R, H, t, 0) != 0) {
            free(e.p);
            return -1;
        }
    }

    sb_puts(&e, "\n");
    sb_puts(&e, "    /* ---- finalise: feed-forward, two SipRounds, xor halves ---- */\n");
    for (i = 0; i < 4u; i++) {
        uint32_t ri = (uint32_t[]){ 0u, 1u, 6u, 7u }[i];

        sb_addf(&e, "    add.u64 %s, %s, %s;\n", R[ri], R[ri], K[i]);
    }
    for (j = 0; j < 2; j++) {
        int base = j * 4;

        for (i = 0; i < 4u; i++) {
            sb_addf(&e, "    mov.u64 %s, %s;\n", V[i], R[base + (int)i]);
        }
        sipround(&e, V, t);
        for (i = 0; i < 4u; i++) {
            sb_addf(&e, "    mov.u64 %s, %s;\n", R[base + (int)i], V[i]);
        }
    }
    for (i = 0; i < 4u; i++) {
        sb_addf(&e, "    xor.b64 %%w%u, %s, %s;\n", i, R[i], R[4 + i]);
    }
    sb_puts(&e, "\n");
    sb_puts(&e, "    /* ---- digest words, big-endian, and the leading-zero count ---- */\n");
    sb_puts(&e, "    mov.b64 {%h0, %h1}, %w0;\n");
    sb_puts(&e, "    prmt.b32 %h0, %h0, %zero, 0x0123;\n");
    sb_puts(&e, "    clz.b32 %lz, %h0;\n");
    sb_puts(&e, "    setp.lt.u32 %p, %lz, %difficulty;\n");
    sb_puts(&e, "    setp.ne.u32 %q, %lz, 32;\n");
    sb_puts(&e, "    and.pred %p, %p, %q;\n");
    sb_puts(&e, "    @%p bra BB_DONE;\n");
    sb_puts(&e, "    mov.u32 %total, %lz;\n");
    sb_puts(&e, "    setp.eq.u32 %p, %lz, 32;\n");
    sb_puts(&e, "    prmt.b32 %h1, %h1, %zero, 0x0123;\n");
    sb_puts(&e, "    clz.b32 %lz, %h1;\n");
    sb_puts(&e, "    setp.eq.u32 %q, %lz, 32;\n");
    sb_puts(&e, "    and.pred %p, %p, %q;\n");
    sb_puts(&e, "    @%p add.u32 %total, %total, %lz;\n");
    for (i = 1; i < 4u; i++) {
        sb_addf(&e, "    mov.b64 {%%h%u, %%h%u}, %%w%u;\n", 2 * i, 2 * i + 1, i);
        for (j = 0; j < 2; j++) {
            sb_addf(&e, "    prmt.b32 %s, %s, %%zero, 0x0123;\n",
                    H[2 * i + j], H[2 * i + j]);
            sb_addf(&e, "    clz.b32 %%lz, %s;\n", H[2 * i + j]);
            sb_puts(&e, "    setp.eq.u32 %q, %lz, 32;\n");
            sb_puts(&e, "    and.pred %p, %p, %q;\n");
            sb_puts(&e, "    @%p add.u32 %total, %total, %lz;\n");
        }
    }
    sb_puts(&e, "    setp.ge.u32 %p, %total, %difficulty;\n");
    sb_puts(&e, "    @!%p bra BB_DONE;\n");
    sb_puts(&e, "\n");
    sb_puts(&e, "    /* ---- a hit: at most eight slots ---- */\n");
    sb_puts(&e, "    atom.global.add.u32 %slot, [%results], 1;\n");
    sb_puts(&e, "    setp.lt.u32 %p, %slot, 8;\n");
    sb_puts(&e, "    @!%p bra BB_DONE;\n");
    sb_puts(&e, "    mul.wide.u32 %off, %slot, 32;\n");
    sb_puts(&e, "    add.u64 %ad, %results, %off;\n");
    sb_addf(&e, "    st.global.v4.u32 [%%ad+48], {%s, %s, %s, %s};\n",
            H[0], H[1], H[2], H[3]);
    sb_addf(&e, "    st.global.v4.u32 [%%ad+64], {%s, %s, %s, %s};\n",
            H[4], H[5], H[6], H[7]);
    sb_puts(&e, "    mul.wide.u32 %off, %slot, 4;\n");
    sb_puts(&e, "    add.u64 %ad, %results, %off;\n");
    sb_puts(&e, "    st.global.u32 [%ad+16], %nonce32;\n");
    sb_puts(&e, "\n");
    sb_puts(&e, "BB_DONE:\n");
    sb_puts(&e, "    ret;\n");
    sb_puts(&e, "}\n");

    if (e.oom) {
        free(e.p);
        return -1;
    }
    *out = e.p;
    *out_len = e.len;
    return 0;
}

void anubis_ptx_hashx_jit_free(char *ptx) {
    free(ptx);
}

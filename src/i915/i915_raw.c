/*
 * i915_raw.c — raw i915 compute backend for the SHA-256 and HashX kernels.
 *
 * No Mesa, no OpenCL, no Level Zero, no libdrm: only the i915 GEM uAPI
 * (DRM_IOCTL_I915_GEM_*), a private VM, a batch buffer with the gen12lp
 * compute state, and hand-written gen12lp kernels for SHA-256 (mode 1: raw
 * 4-byte nonce, mode 0: decimal nonce) and HashX (SIMD16 interpreter)
 * embedded in src/i915/i915_kernel.h.  HashX additionally has a
 * program-specialized JIT built from the preassembled units in
 * hashx_jit_templates.h.
 *
 * The state below is built from the video driver's own source (Mesa's
 * genxml/executor for the command encodings and NEO's gen12lp command
 * encoder for the dispatch recipe), not from a recorded launch.  The test
 * harness compares its generated state against a NEO capture byte for byte
 * before it is ever submitted.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/ioctl.h>
#include <sys/mman.h>

#include <drm/drm.h>
#include <drm/i915_drm.h>

#include "hashx.h"
#include "core/anubis_blob.h"
#include "i915_layout.h"

/* ------------------------------------------------------------------ */
/* address plan (all inside one 48-bit private VA space)              */

#define I915_VA_BASE   0x0000700000000000ULL
#define I915_VA_IOB    (I915_VA_BASE + 0x000000000000ULL)  /* 1 MiB */
#define I915_VA_SSH    (I915_VA_BASE + 0x000000200000ULL)  /* 64 KiB */
#define I915_VA_DSH    (I915_VA_BASE + 0x000000300000ULL)  /* 64 KiB */
#define I915_VA_DATA   (I915_VA_BASE + 0x000000400000ULL)  /* 64 KiB */
#define I915_VA_BATCH  (I915_VA_BASE + 0x000000500000ULL)  /* 64 KiB */
#define I915_VA_PRIME  (I915_VA_BASE + 0x000000600000ULL)  /* 4 KiB */

#define I915_IOB_SIZE       (2u << 20)
#define I915_SSH_SIZE       (64u << 10)
#define I915_DSH_SIZE       (64u << 10)
#define I915_DATA_SIZE      (64u << 10)
#define I915_BATCH_SIZE     (64u << 10)
#define I915_PRIME_SIZE     4096u

#define I915_IOB_KERNEL_SHA_OFF  0x00010000u
#define I915_IOB_KERNEL_FAST_OFF 0x00014000u
#define I915_IOB_KERNEL_HASHX_OFF 0x00018000u
#define I915_IOB_JIT_OFF   0x00040000u
#define I915_IOB_CONST_OFF   0x00020000u
#define I915_IOB_PAYLOAD_OFF 0x00030000u
#define I915_IOB_JIT_SIZE   (I915_IOB_SIZE - I915_IOB_JIT_OFF)
#define I915_IOB_KERNEL_SHA_VA   (I915_VA_IOB + I915_IOB_KERNEL_SHA_OFF)
#define I915_IOB_KERNEL_FAST_VA  (I915_VA_IOB + I915_IOB_KERNEL_FAST_OFF)
#define I915_IOB_KERNEL_HASHX_VA (I915_VA_IOB + I915_IOB_KERNEL_HASHX_OFF)
#define I915_IOB_CONST_VA    (I915_VA_IOB + I915_IOB_CONST_OFF)
#define I915_IOB_PAYLOAD_VA  (I915_VA_IOB + I915_IOB_PAYLOAD_OFF)

#define I915_DATA_P_OFF  0x000u
#define I915_DATA_RES_OFF 0x400u
#define I915_DATA_P_VA   (I915_VA_DATA + I915_DATA_P_OFF)
#define I915_DATA_RES_VA (I915_VA_DATA + I915_DATA_RES_OFF)
#define I915_DATA_P_SIZE  512u
#define I915_DATA_RES_SIZE 304u

#define I915_HASHX_PROG_OFF 0x2000u
#define I915_HASHX_MAX_INSTR 512u
#define I915_HASHX_PARAM_READ 96u

#define I915_SSH_SS_P   0x40u   /* 64-byte surface state */
#define I915_SSH_SS_RES 0x80u
#define I915_SSH_BTI    0xc0u   /* two 4-byte binding table entries */

#define I915_IDD_OFF 0x0u

/* ------------------------------------------------------------------ */
/* payload and results structures (offsets fixed by the asm kernels) */

typedef struct {
    uint32_t mid[8];
    uint32_t prefix_len;
    uint32_t mode;
    uint32_t use_le;
    uint32_t difficulty;
    uint32_t check_bits;
    uint32_t base_nonce;
    uint32_t chunk;
    uint32_t pre_len;
    uint8_t pre[64];
    uint32_t w_fixed[16];   /* +128: fixed block words from the prefix */
    uint32_t masks[8];      /* +192: digest masks for the leading zero check */
    uint32_t K[64];         /* +224: SHA-256 round constants */
} i915_sha_params;

_Static_assert(offsetof(i915_sha_params, w_fixed) == 128, "asm ABI: w_fixed");
_Static_assert(offsetof(i915_sha_params, masks) == 192, "asm ABI: masks");
_Static_assert(offsetof(i915_sha_params, K) == 224, "asm ABI: K");
_Static_assert(sizeof(i915_sha_params) <= I915_DATA_P_SIZE,
               "i915_sha_params must fit the parameter surface");

typedef struct {
    uint32_t count;
    uint32_t pad[3];
    uint32_t nonces[8];
    uint32_t hashes[8][8];
} i915_sha_results;

/* The HashX kernel reads three 8-dword chunks at data+0, data+32 and data+64.
 * keys[] is interleaved k0_lo,k0_hi,...,k3_lo,k3_hi as the kernel's SipHash
 * state expects; masks[] are the leading-zero digest masks. */
typedef struct {
    uint32_t code_size;
    uint32_t difficulty;
    uint32_t base_nonce;
    uint32_t count;
    uint32_t keys[8];
    uint32_t masks[8];
} i915_hashx_params;

_Static_assert(offsetof(i915_hashx_params, keys) == 16,
               "asm ABI: HashX keys");
_Static_assert(offsetof(i915_hashx_params, masks) == 48,
               "asm ABI: HashX masks");
_Static_assert(sizeof(i915_hashx_params) <= I915_HASHX_PARAM_READ,
               "i915_hashx_params must fit the kernel's 96-byte read");

/* ------------------------------------------------------------------ */
/* HashX JIT                                                          */
/*
 * The HashX kernel in i915_kernel.h interprets the exported 16-byte
 * instruction stream.  For a real challenge the program is fixed, so the
 * JIT emits a specialized gen12lp kernel from the preassembled template
 * library in hashx_jit_templates.h: the opcode decode and the a0-relative
 * register-file loads/stores disappear, and the eight HashX registers stay
 * in r64..r95 for the whole program.  Branch replay is emitted as a second,
 * predicated copy of the branch segment, so the generated code is
 * straight-line and has no runtime dispatcher.
 *
 * The units are assembled at build time by tools/gen_i915_hashx_jit.py with
 * IGA; a runtime build needs no IGA.  The fixed prefix (argument setup,
 * SipHash expansion) and suffix (finalization, hit test, result stores) are
 * the same instruction sequences the interpreter uses.  Gen12 has no
 * register scoreboard, so the generator normalizes the first instruction's
 * SWSB RegDist on each unit; all dependencies inside a unit are IGA's
 * auto-deps annotations.
 */

enum {
    JIT_OP_UMULH = 0,
    JIT_OP_SMULH = 1,
    JIT_OP_MUL = 2,
    JIT_OP_SUB = 3,
    JIT_OP_XOR = 4,
    JIT_OP_ADD_RS = 5,
    JIT_OP_ROR = 6,
    JIT_OP_ADD_C = 7,
    JIT_OP_XOR_C = 8,
    JIT_OP_TARGET = 9,
    JIT_OP_BRANCH = 10
};

static int i915_hashx_jit_enabled(void)
{
    const char *s = getenv("ANUBIS_I915_HASHX_JIT");

    return !(s != NULL && s[0] == '0');
}

static int i915_jit_put(uint8_t *out, size_t cap, size_t *pos,
                        const void *src, size_t len)
{
    if (*pos > cap || len > cap - *pos) {
        return 0;
    }
    memcpy(out + *pos, src, len);
    *pos += len;
    return 1;
}

static int i915_jit_put_blob(uint8_t *out, size_t cap, size_t *pos,
                             const anubis_i915_jit_blob_range *r)
{
    const unsigned char *blob =
        (const unsigned char *)anubis_blob_get("anubis_i915_jit_blob", NULL);

    if (blob == NULL) {
        return 0;
    }
    return i915_jit_put(out, cap, pos, blob + r->off, r->len);
}

static int i915_jit_put_named(uint8_t *out, size_t cap, size_t *pos,
                              uint32_t off, uint32_t len)
{
    anubis_i915_jit_blob_range r;

    r.off = off;
    r.len = len;
    return i915_jit_put_blob(out, cap, pos, &r);
}

static int i915_jit_put_arith(uint8_t *out, size_t cap, size_t *pos,
                              const uint32_t *prog, size_t idx, int pred)
{
    uint32_t op = prog[4 * idx + 0];
    uint32_t dst = prog[4 * idx + 1];
    uint32_t src = prog[4 * idx + 2];
    uint32_t imm = prog[4 * idx + 3];
    const anubis_i915_jit_blob_range *unit;
    size_t t;

    if (op >= JIT_OP_TARGET || dst >= 8u) {
        return 0;
    }
    if (op <= JIT_OP_ADD_RS && src >= 8u) {
        return 0;
    }
    t = (size_t)op * 64u + (size_t)dst * 8u +
        (op <= JIT_OP_ADD_RS ? (size_t)src : 0u);
    if (t >= ANUBIS_I915_JIT_UNIT_COUNT) {
        return 0;
    }
    {
        const anubis_i915_jit_blob_range *units =
            (const anubis_i915_jit_blob_range *)anubis_blob_get(
                pred ? "anubis_i915_jit_unit_pred"
                     : "anubis_i915_jit_unit_main", NULL);
        if (units == NULL) {
            return 0;
        }
        unit = &units[t];
    }
    if (!i915_jit_put_blob(out, cap, pos, unit)) {
        return 0;
    }
    if (op >= JIT_OP_ADD_RS) {
        /* The unit template starts with the vector immediate move; its
         * immediate is dword 3 of that first instruction. */
        memcpy(out + *pos - unit->len + 12, &imm, sizeof(imm));
    }
    return 1;
}

/*
 * Compile one exported HashX program into a complete gen12lp kernel.
 * Returns the kernel length, or 0 when the program is unsupported or does
 * not fit in out_cap (the caller then uses the interpreter).
 */
static size_t i915_hashx_jit_compile(const uint32_t *prog, size_t ninstr,
                                     uint8_t *out, size_t out_cap)
{
    size_t pos = 0;
    int target = -1;
    size_t i;

    if (prog == NULL || out == NULL || ninstr == 0 ||
        ninstr > I915_HASHX_MAX_INSTR) {
        return 0;
    }

    if (!i915_jit_put_named(out, out_cap, &pos,
                            ANUBIS_I915_JIT_PREFIX_OFF,
                            ANUBIS_I915_JIT_PREFIX_LEN) ||
        !i915_jit_put_named(out, out_cap, &pos,
                            ANUBIS_I915_JIT_INIT_OFF,
                            ANUBIS_I915_JIT_INIT_LEN)) {
        return 0;
    }

    for (i = 0; i < ninstr; i++) {
        uint32_t op = prog[4 * i + 0];

        if (op == JIT_OP_TARGET) {
            target = (int)i;
        } else if (op == JIT_OP_BRANCH) {
            uint32_t imm = prog[4 * i + 3];

            if (!i915_jit_put_named(out, out_cap, &pos,
                                    ANUBIS_I915_JIT_BRANCH_OFF,
                                    ANUBIS_I915_JIT_BRANCH_LEN)) {
                return 0;
            }
            memcpy(out + pos - ANUBIS_I915_JIT_BRANCH_LEN + 12,
                   &imm, sizeof(imm));
            if (target < 0 || (size_t)target >= i) {
                return 0;
            }
            if ((size_t)target + 1u < i) {
                size_t j;

                for (j = (size_t)target + 1u; j < i; j++) {
                    if (prog[4 * j + 0] >= JIT_OP_TARGET) {
                        return 0; /* nested control flow: use interpreter */
                    }
                }
                for (j = (size_t)target + 1u; j < i; j++) {
                    if (!i915_jit_put_arith(out, out_cap, &pos, prog, j, 1)) {
                        return 0;
                    }
                }
            }
        } else if (op <= JIT_OP_XOR_C) {
            if (!i915_jit_put_arith(out, out_cap, &pos, prog, i, 0)) {
                return 0;
            }
        } else {
            return 0;
        }
    }

    if (!i915_jit_put_named(out, out_cap, &pos,
                            ANUBIS_I915_JIT_FINALIZE_OFF,
                            ANUBIS_I915_JIT_FINALIZE_LEN)) {
        return 0;
    }
    return pos;
}

static uint64_t i915_hashx_jit_signature(const uint64_t keys[4],
                                         const uint32_t *prog, size_t ninstr)
{
    uint64_t h = 1469598103934665603ull;
    const uint8_t *p;
    size_t i;

    p = (const uint8_t *)keys;
    for (i = 0; i < 4u * sizeof(*keys); i++) {
        h ^= p[i];
        h *= 1099511628211ull;
    }
    p = (const uint8_t *)prog;
    for (i = 0; i < ninstr * 16u; i++) {
        h ^= p[i];
        h *= 1099511628211ull;
    }
    h ^= ninstr;
    h *= 1099511628211ull;
    return h;
}

struct i915_bo {
    uint32_t handle;
    uint32_t size;
    uint64_t va;
    void *map;
    int writable;
};

static struct {
    int state;                 /* 0 = not tried, 1 = ok, -1 = no */
    int fd;
    uint32_t vm_id;
    uint32_t ctx_id;
    struct i915_bo iob;
    struct i915_bo ssh;
    struct i915_bo dsh;
    struct i915_bo data;
    struct i915_bo batch;
    struct i915_bo prime;
    uint64_t seq;
    uint64_t jit_sig;
    int jit_ready;
    char info[200];
    pthread_mutex_t mu;
} g_i915 = { .state = 0, .fd = -1, .mu = PTHREAD_MUTEX_INITIALIZER };

static double i915_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static int i915_debug(void)
{
    const char *s = getenv("ANUBIS_I915_DEBUG");
    return s != NULL && s[0] != '\0' && s[0] != '0';
}

static void i915_fail(const char *what)
{
    if (i915_debug()) {
        fprintf(stderr, "i915: %s: %s\n", what, strerror(errno));
    }
}

/* ------------------------------------------------------------------ */
/* GEM objects                                                        */

static int bo_create(struct i915_bo *bo, uint32_t size, uint64_t va, int writable)
{
    struct drm_i915_gem_create create;
    struct drm_i915_gem_mmap_offset mmo;
    void *p;

    memset(bo, 0, sizeof(*bo));
    bo->size = size;
    bo->va = va;
    bo->writable = writable;
    memset(&create, 0, sizeof(create));
    create.size = size;
    if (ioctl(g_i915.fd, DRM_IOCTL_I915_GEM_CREATE, &create) < 0) {
        i915_fail("GEM_CREATE");
        return -1;
    }
    bo->handle = create.handle;
    memset(&mmo, 0, sizeof(mmo));
    mmo.handle = bo->handle;
    mmo.flags = I915_MMAP_OFFSET_WC;
    if (ioctl(g_i915.fd, DRM_IOCTL_I915_GEM_MMAP_OFFSET, &mmo) < 0) {
        i915_fail("GEM_MMAP_OFFSET");
        return -1;
    }
    p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, g_i915.fd, mmo.offset);
    if (p == MAP_FAILED) {
        i915_fail("mmap");
        return -1;
    }
    bo->map = p;
    return 0;
}

/* ------------------------------------------------------------------ */
/* surface state, binding table, IDD, SBA                             */

static void put32(void *p, uint32_t v) { memcpy(p, &v, 4); }
static void put64(void *p, uint64_t v) { memcpy(p, &v, 8); }

/*
 * RENDER_SURFACE_STATE for a linear raw buffer, gen12lp.
 * This mirrors EncodeSurfaceState<Gen12LpFamily>::encodeBuffer().
 */
static void i915_fill_surface_state(uint8_t *ss, uint64_t base, uint32_t size,
                                    uint32_t mocs)
{
    uint32_t *w = (uint32_t *)ss;
    uint32_t len = size - 1u;

    memset(ss, 0, 64);
    w[0] = (4u << 29) |            /* SURFTYPE_BUFFER */
           (0x1ffu << 18) |        /* SURFACE_FORMAT_RAW */
           (1u << 16) |            /* VALIGN_4 */
           (1u << 14);             /* HALIGN_DEFAULT (HALIGN_4) */
    w[1] = (mocs & 0x7fu) << 24;   /* Memory Object Control State */
    w[2] = ((len >> 7) & 0x3fffu) << 16 | (len & 0x7fu);
    w[3] = ((len >> 21) & 0x7ffu) << 21;
    w[5] = (1u << 14);             /* IA coherent */
    w[8] = (uint32_t)base;
    w[9] = (uint32_t)(base >> 32);
}

static void i915_fill_ssh(uint8_t *ssh)
{
    memset(ssh, 0, I915_SSH_SIZE);
    /* The SHA kernels only touch the first 512 bytes, but the HashX kernel
     * fetches its program from data+0x2000, so BTI 0 spans the whole data BO. */
    i915_fill_surface_state(ssh + I915_SSH_SS_P, I915_DATA_P_VA,
                            I915_DATA_SIZE, 4);
    i915_fill_surface_state(ssh + I915_SSH_SS_RES, I915_DATA_RES_VA,
                            I915_DATA_RES_SIZE, 4);
    put32(ssh + I915_SSH_BTI + 0, I915_SSH_SS_P);
    put32(ssh + I915_SSH_BTI + 4, I915_SSH_SS_RES);
}

static void i915_fill_idd(uint8_t *dsh)
{
    uint32_t *idd = (uint32_t *)dsh;
    uint64_t ksp = I915_IOB_KERNEL_SHA_OFF;

    memset(dsh, 0, I915_DSH_SIZE);
    idd[0] = (uint32_t)ksp;                    /* Kernel Start Pointer, bits 6..47 */
    idd[1] = (uint32_t)(ksp >> 32);
    idd[2] = 0;
    idd[3] = 0;                                /* sampler count/pointer */
    idd[4] = I915_SSH_BTI;                     /* BTI pointer, count 0 */
    idd[5] = (uint32_t)(ANUBIS_I915_PER_THREAD_DATA_SIZE / ANUBIS_I915_GRF_SIZE) << 16;
    idd[6] = ANUBIS_I915_THREADS_PER_GROUP;    /* threads in group, barrier=0, SLM=0 */
    idd[7] = (uint32_t)(ANUBIS_I915_CROSS_THREAD_DATA_SIZE / ANUBIS_I915_GRF_SIZE);
}

/* Write the kernel start pointer into the 32-byte interface descriptor. */
static void i915_set_ksp(uint64_t ksp)
{
    uint32_t *idd = (uint32_t *)g_i915.dsh.map;

    idd[0] = (uint32_t)ksp;
    idd[1] = (uint32_t)(ksp >> 32);
}

/*
 * The batch reloads the 32-byte interface descriptor from DSH on every
 * dispatch, so changing the kernel start pointer only means writing the first
 * two dwords of DSH for the next batch.
 */
static void i915_select_kernel(int mode)
{
    i915_set_ksp((mode == 0) ? I915_IOB_KERNEL_FAST_OFF
                             : I915_IOB_KERNEL_SHA_OFF);
}

static void i915_select_hashx_kernel(void)
{
    i915_set_ksp(I915_IOB_KERNEL_HASHX_OFF);
}

/* Emit MOCS + address + modify-enable for one SBA base pointer. */
static int emit_sba_base(uint32_t *w, uint64_t addr, uint32_t mocs)
{
    w[0] = ((uint32_t)addr & 0xfffff000u) | 1u | ((mocs & 0x7fu) << 4);
    w[1] = (uint32_t)(addr >> 32);
    return 2;
}

/* STATE_BASE_ADDRESS (22 dwords), gen12lp form from gen110.xml. */
static void i915_emit_sba(uint32_t *w)
{
    int n = 0;
    w[n++] = 0x61010014u; /* DWord Length 20, subopcode 1, opcode 1, type 3 */
    n += emit_sba_base(w + n, 0, 0);              /* General State Base */
    w[n++] = (4u << 16);                          /* Stateless Data Port MOCS */
    n += emit_sba_base(w + n, I915_VA_SSH, 0);    /* Surface State Base */
    n += emit_sba_base(w + n, I915_VA_DSH, 0);    /* Dynamic State Base */
    n += emit_sba_base(w + n, I915_VA_IOB, 0);    /* Indirect Object Base */
    n += emit_sba_base(w + n, I915_VA_IOB, 4);    /* Instruction Base */
    w[n++] = 0xfffff001u;                         /* General State Buffer Size */
    w[n++] = ((I915_DSH_SIZE & 0xfffff000u) | 1u);/* Dynamic State Buffer Size */
    w[n++] = 0xfffff001u;                         /* Indirect Object Buffer Size */
    w[n++] = 0xfffff001u;                         /* Instruction Buffer Size */
    n += emit_sba_base(w + n, I915_VA_SSH, 4);    /* Bindless Surface State Base */
    w[n++] = ((I915_SSH_SIZE & 0xfffff000u));     /* Bindless Surface State Size */
    n += emit_sba_base(w + n, 0, 4);              /* Bindless Sampler State Base */
    w[n++] = 0;                                   /* Bindless Sampler State Size */
    /* n == 22 */
}

static void i915_fill_payload(uint8_t *pl)
{
    uint8_t *per = pl + ANUBIS_I915_PAYLOAD_LOCAL_ID_OFFSET;
    unsigned t, lane;

    memset(pl, 0, ANUBIS_I915_INDIRECT_DATA_LENGTH);
    put32(pl + ANUBIS_I915_PAYLOAD_GLOBAL_ID_OFFSET + 0, 0);
    put32(pl + ANUBIS_I915_PAYLOAD_GLOBAL_ID_OFFSET + 4, 0);
    put32(pl + ANUBIS_I915_PAYLOAD_GLOBAL_ID_OFFSET + 8, 0);
    put32(pl + ANUBIS_I915_PAYLOAD_LOCAL_SIZE_OFFSET + 0, ANUBIS_I915_LOCAL_SIZE);
    put32(pl + ANUBIS_I915_PAYLOAD_LOCAL_SIZE_OFFSET + 4, 1);
    put32(pl + ANUBIS_I915_PAYLOAD_LOCAL_SIZE_OFFSET + 8, 1);
    put32(pl + ANUBIS_I915_PAYLOAD_ENQUEUED_LOCAL_SIZE_OFFSET + 0, ANUBIS_I915_LOCAL_SIZE);
    put32(pl + ANUBIS_I915_PAYLOAD_ENQUEUED_LOCAL_SIZE_OFFSET + 4, 1);
    put32(pl + ANUBIS_I915_PAYLOAD_ENQUEUED_LOCAL_SIZE_OFFSET + 8, 1);
    put64(pl + ANUBIS_I915_PAYLOAD_ARG0_OFFSET, I915_DATA_P_VA);
    put64(pl + ANUBIS_I915_PAYLOAD_ARG1_OFFSET, I915_DATA_RES_VA);
    put64(pl + ANUBIS_I915_PAYLOAD_CONST_BASE_OFFSET, I915_IOB_CONST_VA);
    put64(pl + ANUBIS_I915_PAYLOAD_PRIVATE_BASE_OFFSET, 0);
    put32(pl + ANUBIS_I915_PAYLOAD_BUFFER_OFFSET_OFFSET, 0);

    for (t = 0; t < ANUBIS_I915_THREADS_PER_GROUP; t++) {
        uint16_t *x = (uint16_t *)(per + t * ANUBIS_I915_PER_THREAD_DATA_SIZE);
        uint16_t *y = (uint16_t *)((uint8_t *)x + 32);
        uint16_t *z = (uint16_t *)((uint8_t *)x + 64);
        for (lane = 0; lane < ANUBIS_I915_SIMD; lane++) {
            x[lane] = (uint16_t)(t * ANUBIS_I915_SIMD + lane);
            y[lane] = 0;
            z[lane] = 0;
        }
    }
}

/* ------------------------------------------------------------------ */
/* the batch                                                          */

static uint32_t *emit_pipe_control(uint32_t *w, uint32_t head, uint32_t flags)
{
    w[0] = head;
    w[1] = flags;
    w[2] = 0;
    w[3] = 0;
    w[4] = 0;
    w[5] = 0;
    return w + 6;
}

static uint32_t i915_build_batch(uint32_t *w, uint32_t groups, uint64_t seq,
                                 int icache_invalidate)
{
    uint32_t *start = w;
    uint32_t *sba;

    /* PIPELINE_SELECT(GPGPU, mask 3) */
    *w++ = 0x69049312u;
    /* STATE_COMPUTE_MODE: the gen12lp driver emits this before the
     * dispatch; without it the hardware's global-id derivation is wrong
     * (verified against the reference capture - gid 160 disappeared). */
    *w++ = 0x61050000u;
    *w++ = 0x00180010u;
    w = emit_pipe_control(w, 0x7a000004u, 0x00100000u);

    /* MEDIA_VFE_STATE: 1 URB entry, 768 max threads, no scratch/CURBE */
    *w++ = 0x70000007u;
    *w++ = 0x00001000u;
    *w++ = 0;
    *w++ = 0x02ff0100u;
    *w++ = 0;
    *w++ = 0x04000000u;
    *w++ = 0;
    *w++ = 0;
    *w++ = 0;

    /* L3 configuration (MI_LOAD_REGISTER_IMM, register 0x2580) */
    *w++ = 0x11020001u;
    *w++ = 0x00002580u;
    *w++ = 0x00060002u;

    w = emit_pipe_control(w, 0x7a000204u, 0x00100420u);
    if (icache_invalidate) {
        /* Gen12 requires a CS stall and a scoreboard stall alongside the
         * instruction-cache invalidation.  This matters when the JIT
         * replaces executable code at the same IOB address. */
        w = emit_pipe_control(w, 0x7a000004u, 0x00100802u);
    }

    sba = w;
    i915_emit_sba(sba);
    w += 22;

    w = emit_pipe_control(w, 0x7a000004u, 0x00100000u);

    /* MEDIA_STATE_FLUSH */
    *w++ = 0x70040000u;
    *w++ = 0;

    /* MEDIA_INTERFACE_DESCRIPTOR_LOAD: 32-byte IDD at DSH+0 */
    *w++ = 0x70020002u;
    *w++ = 0;
    *w++ = 0x00000020u;
    *w++ = I915_IDD_OFF;

    /* GPGPU_WALKER (15 dwords) */
    *w++ = 0x7105000du;
    *w++ = 0;                                      /* interface descriptor offset */
    *w++ = ANUBIS_I915_INDIRECT_DATA_LENGTH;       /* indirect data length */
    *w++ = I915_IOB_PAYLOAD_OFF;                   /* indirect data start (offset from IOB) */
    *w++ = (1u << 30) | 0x0fu;                     /* SIMD16, 16 threads */
    *w++ = 0;                                      /* start X */
    *w++ = 0;
    *w++ = groups;                                 /* X dimension */
    *w++ = 0;                                      /* start Y */
    *w++ = 0;
    *w++ = 1;                                      /* Y dimension */
    *w++ = 0;                                      /* start Z */
    *w++ = 1;                                      /* Z dimension */
    *w++ = 0xffffffffu;                            /* right execution mask */
    *w++ = 0xffffffffu;                            /* bottom execution mask */

    /* MEDIA_STATE_FLUSH */
    *w++ = 0x70040000u;
    *w++ = 0;

    /* PIPE_CONTROL post-sync store: this is what makes the batch request
     * wait for the GPGPU dispatch to drain before the i915 fence signals. */
    *w++ = 0x7a000004u;
    *w++ = 0x00104120u;                    /* DC flush, notify, post-sync, CS stall */
    *w++ = (uint32_t)(I915_VA_DATA + 0x300u);
    *w++ = (uint32_t)((I915_VA_DATA + 0x300u) >> 32);
    *w++ = (uint32_t)seq;
    *w++ = (uint32_t)(seq >> 32);

    /* MI_BATCH_BUFFER_END, padded to a multiple of 8 bytes */
    *w++ = 0x05000000u;
    if (((uint32_t)(w - start) & 1u) != 0) {
        *w++ = 0;
    }
    return (uint32_t)((w - start) * 4u);  /* execbuffer batch_len is bytes */
}

/* ------------------------------------------------------------------ */
/* init and submission                                                */

static int i915_pci_id(const char *node, u_int16_t *vendor, u_int16_t *device)
{
    FILE *f;
    char path[256];
    char line[256];

    /* /dev/dri/renderD128 is a symlink to the PCI device; /sys/class/drm
     * exposes the uevent through it. */
    const char *base = strrchr(node, '/');
    base = base ? base + 1 : node;
    snprintf(path, sizeof(path), "/sys/class/drm/%s/device/uevent", base);
    f = fopen(path, "r");
    if (f == NULL) {
        return -1;
    }
    *vendor = 0;
    *device = 0;
    while (fgets(line, sizeof(line), f) != NULL) {
        unsigned int v, d;
        if (sscanf(line, "PCI_ID=%x:%x", &v, &d) == 2) {
            *vendor = (u_int16_t)v;
            *device = (u_int16_t)d;
            break;
        }
    }
    fclose(f);
    return *vendor ? 0 : -1;
}

static int i915_gen12lp(u_int16_t device)
{
    static const u_int16_t ids[] = {
        0x4626, 0x4628, 0x462a, 0x4680, 0x4682, 0x4688, 0x468a, 0x468b,
        0x4690, 0x4692, 0x4693, 0x46a0, 0x46a1, 0x46a2, 0x46a3, 0x46a6,
        0x46a8, 0x46aa, 0x46b0, 0x46b1, 0x46b2, 0x46b3, 0x46c0, 0x46c1,
        0x46c2, 0x46c3, 0x46d0, 0x46d1, 0x46d2, 0x46d3, 0x46d4, 0x4905,
        0x4906, 0x4908, 0x4909, 0x4c8a, 0x4c8b, 0x4c8c, 0x4c90, 0x4c9a,
        0x9a40, 0x9a49, 0x9a59, 0x9a60, 0x9a68, 0x9a70, 0x9a78, 0x9ac0,
        0x9ac9, 0x9ad9, 0x9af8, 0xa720, 0xa721, 0xa780, 0xa781, 0xa782,
        0xa783, 0xa788, 0xa789, 0xa78a, 0xa78b, 0xa7a0, 0xa7a1, 0xa7a8,
        0xa7a9, 0xa7aa, 0xa7ab, 0xa7ac, 0xa7ad,
    };
    unsigned i;
    for (i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        if (ids[i] == device) {
            return 1;
        }
    }
    return 0;
}

static int i915_open_node(void)
{
    int i;
    u_int16_t vendor = 0, device = 0;

    for (i = 0; i < 8; i++) {
        char path[64];
        int fd;
        struct drm_i915_getparam gp;
        int val = 0;

        snprintf(path, sizeof(path), "/dev/dri/renderD%d", 128 + i);
        fd = open(path, O_RDWR | O_CLOEXEC);
        if (fd < 0) {
            continue;
        }
        memset(&gp, 0, sizeof(gp));
        gp.param = I915_PARAM_CHIPSET_ID;
        gp.value = &val;
        if (ioctl(fd, DRM_IOCTL_I915_GETPARAM, &gp) == 0) {
            g_i915.fd = fd;
            if (i915_pci_id(path, &vendor, &device) != 0) {
                vendor = 0x8086;
                device = (u_int16_t)val;
            }
            if (vendor != 0x8086 || !i915_gen12lp(device)) {
                if (i915_debug()) {
                    fprintf(stderr, "i915: %s is not a gen12lp device "
                                    "(PCI %04x:%04x)\n", path, vendor, device);
                }
                close(fd);
                g_i915.fd = -1;
                continue;
            }
            snprintf(g_i915.info, sizeof(g_i915.info),
                     "raw i915: Intel gen12lp %04x:%04x (%s)", vendor, device, path);
            return 0;
        }
        close(fd);
    }
    return -1;
}

static int i915_submit_bo(struct i915_bo *batch_bo, uint32_t batch_len)
{
    struct drm_i915_gem_exec_object2 objs[5];
    struct drm_i915_gem_execbuffer2 exec;
    struct pollfd pfd;
    int fence_fd;
    int rc = 0;
    unsigned n = 0;

    memset(objs, 0, sizeof(objs));
#define ADD_OBJ(bo) do { \
        objs[n].handle = (bo).handle; \
        objs[n].offset = (bo).va; \
        objs[n].flags = EXEC_OBJECT_PINNED | EXEC_OBJECT_SUPPORTS_48B_ADDRESS | \
                        ((bo).writable ? EXEC_OBJECT_WRITE : 0); \
        n++; \
    } while (0)
    ADD_OBJ(g_i915.iob);
    ADD_OBJ(g_i915.ssh);
    ADD_OBJ(g_i915.dsh);
    ADD_OBJ(g_i915.data);
    ADD_OBJ(*batch_bo);
#undef ADD_OBJ

    memset(&exec, 0, sizeof(exec));
    exec.buffers_ptr = (uintptr_t)objs;
    exec.buffer_count = n;
    exec.batch_start_offset = 0;
    exec.batch_len = batch_len;
    exec.flags = I915_EXEC_FENCE_OUT | I915_EXEC_NO_RELOC;
    exec.rsvd1 = g_i915.ctx_id;
    /* FENCE_OUT only writes the out-fence fd back through the _WR variant;
     * the plain (DRM_IOW) ioctl leaves rsvd2 untouched, which used to make
     * fence_fd look like 0 and close fd 0 (stdin) on every prime submit. */
    if (ioctl(g_i915.fd, DRM_IOCTL_I915_GEM_EXECBUFFER2_WR, &exec) < 0) {
        i915_fail("EXECBUFFER2");
        return -1;
    }
    fence_fd = (int)(exec.rsvd2 >> 32);
    if (fence_fd < 0) {
        return -1;
    }
    pfd.fd = fence_fd;
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 30000) <= 0) {
        if (i915_debug()) {
            fprintf(stderr, "i915: fence timed out\n");
        }
        rc = -1;
    }
    close(fence_fd);
    return rc;
}

/* Submit one dispatch and wait for the batch's post-sync store. */
static int i915_run_batch(uint32_t groups, int icache_invalidate)
{
    volatile uint64_t *done =
        (volatile uint64_t *)((uint8_t *)g_i915.data.map + 0x300);
    uint32_t *batch = (uint32_t *)g_i915.batch.map;
    uint64_t seq = ++g_i915.seq;
    uint64_t deadline;
    uint32_t batch_len;

    *done = 0;
    __sync_synchronize();
    batch_len = i915_build_batch(batch, groups, seq, icache_invalidate);
    __sync_synchronize();
    if (i915_submit_bo(&g_i915.batch, batch_len) != 0) {
        return -1;
    }
    deadline = (uint64_t)(i915_now() * 1000.0) + 30000u;
    while (*done != seq) {
        if ((uint64_t)(i915_now() * 1000.0) > deadline) {
            if (i915_debug()) {
                fprintf(stderr, "i915: completion store timed out\n");
            }
            return -1;
        }
        usleep(50);
    }
    __sync_synchronize();
    if (i915_debug()) {
        fprintf(stderr, "i915: batch_len=%u bytes\n", batch_len);
    }
    return 0;
}

static int i915_init(void)
{
    struct drm_i915_gem_vm_control vm;
    struct drm_i915_gem_context_create_ext_setparam sp;
    struct drm_i915_gem_context_create_ext cc;

    if (g_i915.state != 0) {
        return g_i915.state == 1;
    }
    g_i915.state = -1;
    if (getenv("ANUBIS_NO_I915") != NULL && getenv("ANUBIS_NO_I915")[0] != '0') {
        return 0;
    }
    if (getenv("ANUBIS_I915") != NULL && getenv("ANUBIS_I915")[0] == '0') {
        return 0;
    }
    if (i915_open_node() != 0) {
        return 0;
    }

    memset(&vm, 0, sizeof(vm));
    if (ioctl(g_i915.fd, DRM_IOCTL_I915_GEM_VM_CREATE, &vm) < 0) {
        i915_fail("VM_CREATE");
        return 0;
    }
    g_i915.vm_id = vm.vm_id;
    memset(&sp, 0, sizeof(sp));
    sp.base.name = I915_CONTEXT_CREATE_EXT_SETPARAM;
    sp.param.param = I915_CONTEXT_PARAM_VM;
    sp.param.value = vm.vm_id;
    memset(&cc, 0, sizeof(cc));
    cc.flags = I915_CONTEXT_CREATE_FLAGS_USE_EXTENSIONS;
    cc.extensions = (uintptr_t)&sp;
    if (ioctl(g_i915.fd, DRM_IOCTL_I915_GEM_CONTEXT_CREATE_EXT, &cc) < 0) {
        i915_fail("CONTEXT_CREATE_EXT");
        return 0;
    }
    g_i915.ctx_id = cc.ctx_id;

    if (bo_create(&g_i915.iob, I915_IOB_SIZE, I915_VA_IOB, 0) != 0 ||
        bo_create(&g_i915.ssh, I915_SSH_SIZE, I915_VA_SSH, 0) != 0 ||
        bo_create(&g_i915.dsh, I915_DSH_SIZE, I915_VA_DSH, 0) != 0 ||
        bo_create(&g_i915.data, I915_DATA_SIZE, I915_VA_DATA, 1) != 0 ||
        bo_create(&g_i915.batch, I915_BATCH_SIZE, I915_VA_BATCH, 0) != 0 ||
        bo_create(&g_i915.prime, I915_PRIME_SIZE, I915_VA_PRIME, 0) != 0) {
        return 0;
    }

    memset(g_i915.iob.map, 0, I915_IOB_SIZE);
    memcpy((uint8_t *)g_i915.iob.map + I915_IOB_KERNEL_SHA_OFF,
           anubis_blob_get("anubis_i915_kernel_sha_text", NULL),
           (size_t)anubis_blob_len("anubis_i915_kernel_sha_text"));
    memcpy((uint8_t *)g_i915.iob.map + I915_IOB_KERNEL_FAST_OFF,
           anubis_blob_get("anubis_i915_kernel_fast_text", NULL),
           (size_t)anubis_blob_len("anubis_i915_kernel_fast_text"));
    memcpy((uint8_t *)g_i915.iob.map + I915_IOB_KERNEL_HASHX_OFF,
           anubis_blob_get("anubis_i915_kernel_hashx_text", NULL),
           (size_t)anubis_blob_len("anubis_i915_kernel_hashx_text"));
    memcpy((uint8_t *)g_i915.iob.map + I915_IOB_CONST_OFF,
           anubis_blob_get("anubis_i915_kernel_const", NULL),
           (size_t)anubis_blob_len("anubis_i915_kernel_const"));
    i915_fill_payload((uint8_t *)g_i915.iob.map + I915_IOB_PAYLOAD_OFF);
    i915_fill_ssh((uint8_t *)g_i915.ssh.map);
    i915_fill_idd((uint8_t *)g_i915.dsh.map);
    memset(g_i915.data.map, 0, I915_DATA_SIZE);
    memset(g_i915.batch.map, 0, I915_BATCH_SIZE);
    memset(g_i915.prime.map, 0, I915_PRIME_SIZE);
    ((uint32_t *)g_i915.prime.map)[0] = 0x05000000u;
    __sync_synchronize();

    /* Work around the first-request-on-a-fresh-VM quirk: submit a batch
     * that completes without dispatching anything, and wait for its fence. */
    if (getenv("ANUBIS_I915_NO_PRIME") == NULL) {
        /* The very first request on a new VM returns an early fence (the
         * hardware/driver quirk that made a bare first dispatch look
         * "dropped").  Submit a harmless request on its own object first so
         * the real batch object is never overwritten while this one may still
         * be pending.  The dispatch path does not trust the fence: it polls
         * the post-sync store instead. */
        if (i915_submit_bo(&g_i915.prime, 8) != 0) {
            return 0;
        }
    }
    g_i915.seq = 1;

    g_i915.state = 1;
    return 1;
}

/* ------------------------------------------------------------------ */
/* public backend API                                                 */

int anubis_i915_available(void)
{
    return i915_init();
}

const char *anubis_i915_info(void)
{
    if (!i915_init()) {
        return NULL;
    }
    return g_i915.info;
}

static void i915_hex(const uint32_t w[8], char out[65])
{
    static const char hexd[] = "0123456789abcdef";
    int i, j;
    for (i = 0; i < 8; i++) {
        for (j = 0; j < 4; j++) {
            unsigned v = (w[i] >> (8 * (3 - j))) & 0xFFu;
            out[(4 * i + j) * 2 + 0] = hexd[v >> 4];
            out[(4 * i + j) * 2 + 1] = hexd[v & 0xFu];
        }
    }
    out[64] = '\0';
}

static uint32_t i915_env_u32(const char *n, uint32_t d)
{
    const char *s = getenv(n);
    return (s && *s) ? (uint32_t)strtoul(s, NULL, 0) : d;
}

static uint32_t i915_align_up(uint32_t v, uint32_t a)
{
    return (v + a - 1u) & ~(a - 1u);
}

/* Choose a dispatch size from the expected work for the difficulty. */
static uint32_t i915_pick_chunk(int difficulty, int check_bits)
{
    uint32_t chunk;
    uint64_t expected;

    chunk = i915_env_u32("ANUBIS_I915_CHUNK", 0);
    if (chunk != 0) {
        if (chunk < 4096u) chunk = 4096u;
        if (chunk > (1u << 26)) chunk = 1u << 26;
        return chunk;
    }
    if (check_bits) {
        int d = difficulty > 60 ? 60 : difficulty;
        expected = 1ull << d;
    } else {
        int d = difficulty > 15 ? 15 : difficulty;
        expected = 1ull << (4 * d);
    }
    expected *= 4u;
    if (expected < 65536ull) expected = 65536ull;
    if (expected > (1ull << 22)) expected = 1ull << 22;
    chunk = (uint32_t)expected;
    chunk = i915_align_up(chunk, ANUBIS_I915_LOCAL_SIZE);
    return chunk;
}

int anubis_i915_solve(const uint32_t mid[8], const uint8_t *prefix,
                      uint32_t prefix_len, int mode, int use_le,
                      int difficulty, int check_bits, uint64_t max_nonce,
                      double budget_ms, uint32_t *out_nonce,
                      char out_hex[65], double *out_ms)
{
    double t0;
    uint32_t chunk;
    uint64_t base = 0, maxn;
    int rc = 1;
    uint32_t pre;
    i915_sha_params *p;
    i915_sha_results *res;
    volatile uint64_t *done;

    if (mid == NULL || out_nonce == NULL || out_hex == NULL) {
        return -1;
    }
    if (!i915_init()) {
        return -1;
    }
    done = (volatile uint64_t *)((uint8_t *)g_i915.data.map + 0x300);
    pthread_mutex_lock(&g_i915.mu);
    t0 = i915_now();

    p = (i915_sha_params *)((uint8_t *)g_i915.data.map + I915_DATA_P_OFF);
    res = (i915_sha_results *)((uint8_t *)g_i915.data.map + I915_DATA_RES_OFF);
    i915_select_kernel(mode);
    memset(p, 0, sizeof(*p));
    memcpy(p->mid, mid, 32);
    p->prefix_len = prefix_len;
    pre = prefix_len % 64u;
    p->pre_len = pre;
    if (pre != 0) {
        if (prefix == NULL) {
            pthread_mutex_unlock(&g_i915.mu);
            return -1;
        }
        memcpy(p->pre, prefix + prefix_len - pre, pre);
    }
    p->mode = (uint32_t)mode;
    p->use_le = (uint32_t)use_le;
    p->difficulty = (uint32_t)difficulty;
    p->check_bits = (uint32_t)check_bits;
    {
        uint8_t blk[64];
        unsigned i;
        unsigned bits;

        memset(blk, 0, sizeof(blk));
        memcpy(blk, p->pre, pre);
        for (i = 0; i < 16; i++)
            p->w_fixed[i] = ((uint32_t)blk[4*i] << 24) |
                            ((uint32_t)blk[4*i+1] << 16) |
                            ((uint32_t)blk[4*i+2] << 8) |
                            (uint32_t)blk[4*i+3];
        bits = check_bits ? (unsigned)difficulty : (unsigned)difficulty * 4u;
        if (bits > 256u) bits = 256u;
        for (i = 0; i < 8; i++) {
            unsigned n = bits > 32u * i ? bits - 32u * i : 0u;
            if (n >= 32u) p->masks[i] = 0xFFFFFFFFu;
            else if (n == 0u) p->masks[i] = 0u;
            else p->masks[i] = 0xFFFFFFFFu << (32u - n);
        }
        memcpy(p->K, anubis_blob_get("anubis_i915_kernel_const", NULL),
               (size_t)anubis_blob_len("anubis_i915_kernel_const"));
    }

    chunk = i915_pick_chunk(difficulty, check_bits);
    maxn = max_nonce > 0xFFFFFFFFull ? 0xFFFFFFFFull : max_nonce;

    memset(res, 0, sizeof(*res));

    while (base <= maxn) {
        uint64_t rem = maxn - base + 1u;
        uint32_t count = (uint32_t)(rem < (uint64_t)chunk ? rem : (uint64_t)chunk);
        uint32_t groups;
        uint32_t batch_len;
        uint32_t *batch;

        if (count == 0) {
            break;
        }
        groups = (count + ANUBIS_I915_LOCAL_SIZE - 1u) / ANUBIS_I915_LOCAL_SIZE;
        p->base_nonce = (uint32_t)base;
        p->chunk = count;
        /* res->count is cleared once per solve: every chunk shares the same
         * result buffer and we stop at the first hit. */
        __sync_synchronize();

        {
            uint64_t seq;
            uint64_t deadline;

            batch = (uint32_t *)g_i915.batch.map;
            seq = ++g_i915.seq;
            *done = 0;
            __sync_synchronize();
            batch_len = i915_build_batch(batch, groups, seq, 0);
            __sync_synchronize();
            if (i915_submit_bo(&g_i915.batch, batch_len) != 0) {
                rc = -1;
                break;
            }
            /* i915's out fence is not a completion fence for the GPGPU
             * walker; wait for the post-sync store the batch emits after the
             * walker instead. */
            deadline = (uint64_t)(i915_now() * 1000.0) + 30000u;
            while (*done != seq) {
                if ((uint64_t)(i915_now() * 1000.0) > deadline) {
                    if (i915_debug()) {
                        fprintf(stderr, "i915: completion store timed out\n");
                    }
                    rc = -1;
                    break;
                }
                usleep(50);
            }
            if (rc == -1) {
                break;
            }
        }
        __sync_synchronize();
        if (i915_debug()) {
            fprintf(stderr, "i915: batch_len=%u bytes\n", batch_len);
        }

        if (i915_debug()) {
            fprintf(stderr, "i915: dispatch base=%u count=%u groups=%u "
                            "chunk_ms~%.2f\n", (uint32_t)base, count, groups,
                    (i915_now() - t0) * 1000.0);
        }
        if (res->count > 0) {
            i915_hex(res->hashes[0], out_hex);
            *out_nonce = res->nonces[0];
            if (out_ms != NULL) {
                *out_ms = (i915_now() - t0) * 1000.0;
            }
            rc = 0;
            break;
        }
        base += count;
        if (budget_ms > 0.0 && (i915_now() - t0) * 1000.0 > budget_ms) {
            rc = 1;
            break;
        }
        if (i915_debug()) {
            fprintf(stderr, "i915: chunk done, hits=0 total_ms=%.2f\n",
                    (i915_now() - t0) * 1000.0);
        }
    }
    pthread_mutex_unlock(&g_i915.mu);
    return rc;
}

/*
 * HashX solve: export the program once into the data BO at +0x2000, then
 * dispatch chunks of nonces.  Returns 0 on a hit (the caller re-verifies),
 * 1 when max_nonce is exhausted, -1 on a backend failure.
 */
int anubis_i915_hashx_solve(const void *state, size_t state_size,
                            int difficulty, uint64_t max_nonce,
                            double budget_ms, uint32_t *out_nonce,
                            char out_hex[65], double *out_ms)
{
    uint64_t keys[4];
    uint64_t base = 0, maxn;
    uint32_t chunk;
    uint32_t bits;
    double t0;
    int rc = 1;
    int i;
    uint8_t *data;
    i915_hashx_params *p;
    i915_sha_results *res;
    const uint32_t *prog;
    size_t ninstr = 0;
    int use_jit = 0;
    int jit_fresh = 0;

    if (state == NULL || out_nonce == NULL || out_hex == NULL) {
        return -1;
    }
    if (difficulty < 0 || difficulty > 256) {
        return -1;
    }
    if (!i915_init()) {
        return -1;
    }

    data = (uint8_t *)g_i915.data.map;
    pthread_mutex_lock(&g_i915.mu);
    t0 = i915_now();

    p = (i915_hashx_params *)data;
    res = (i915_sha_results *)(data + I915_DATA_RES_OFF);
    memset(p, 0, I915_HASHX_PARAM_READ);
    if (hashx_export(state, state_size, keys,
                     (uint32_t *)(data + I915_HASHX_PROG_OFF),
                     &ninstr) != 0 ||
        ninstr == 0 || ninstr > I915_HASHX_MAX_INSTR) {
        pthread_mutex_unlock(&g_i915.mu);
        return -1;
    }

    p->code_size = (uint32_t)ninstr;
    p->difficulty = (uint32_t)difficulty;
    for (i = 0; i < 4; i++) {
        p->keys[2 * i] = (uint32_t)keys[i];
        p->keys[2 * i + 1] = (uint32_t)(keys[i] >> 32);
    }
    bits = (uint32_t)difficulty;
    if (bits > 256u) {
        bits = 256u;
    }
    for (i = 0; i < 8; i++) {
        uint32_t n = bits > 32u * (uint32_t)i
                         ? bits - 32u * (uint32_t)i
                         : 0u;
        if (n >= 32u) {
            p->masks[i] = 0xFFFFFFFFu;
        } else if (n == 0u) {
            p->masks[i] = 0u;
        } else {
            p->masks[i] = 0xFFFFFFFFu << (32u - n);
        }
    }

    prog = (const uint32_t *)(data + I915_HASHX_PROG_OFF);
    if (i915_hashx_jit_enabled()) {
        uint64_t sig = i915_hashx_jit_signature(keys, prog, ninstr);

        if (g_i915.jit_ready && g_i915.jit_sig == sig) {
            use_jit = 1;
        } else {
            uint8_t *tmp = (uint8_t *)malloc(I915_IOB_JIT_SIZE);

            if (tmp != NULL) {
                size_t len = i915_hashx_jit_compile(prog, ninstr, tmp,
                                                    I915_IOB_JIT_SIZE);
                if (len != 0) {
                    memcpy((uint8_t *)g_i915.iob.map + I915_IOB_JIT_OFF,
                           tmp, len);
                    __sync_synchronize();
                    g_i915.jit_sig = sig;
                    g_i915.jit_ready = 1;
                    use_jit = 1;
                    jit_fresh = 1;
                    if (i915_debug()) {
                        fprintf(stderr, "i915 hashx: jit compiled %zu bytes\n",
                                len);
                    }
                } else if (i915_debug()) {
                    fprintf(stderr, "i915 hashx: jit unsupported; using "
                                    "interpreter\n");
                }
                free(tmp);
            }
        }
    }
    if (use_jit) {
        i915_set_ksp(I915_IOB_JIT_OFF);
    } else {
        i915_select_hashx_kernel();
    }
    if (i915_debug()) {
        fprintf(stderr, "i915 hashx: %s\n",
                use_jit ? "jit" : "interpreter");
    }

    chunk = i915_env_u32("ANUBIS_I915_HASHX_CHUNK", 1u << 22);
    if (chunk < 1024u) {
        chunk = 1024u;
    }
    if (chunk > (1u << 26)) {
        chunk = 1u << 26;
    }
    maxn = max_nonce > 0xFFFFFFFFull ? 0xFFFFFFFFull : max_nonce;
    memset(res, 0, sizeof(*res));

    while (base <= maxn) {
        uint64_t remaining = maxn - base + 1u;
        uint32_t count = (uint32_t)(remaining < (uint64_t)chunk
                                        ? remaining
                                        : (uint64_t)chunk);
        uint32_t groups;

        if (count == 0u) {
            break;
        }
        groups = (count + ANUBIS_I915_LOCAL_SIZE - 1u) /
                 ANUBIS_I915_LOCAL_SIZE;
        p->base_nonce = (uint32_t)base;
        p->count = count;
        __sync_synchronize();
        if (i915_run_batch(groups, use_jit && jit_fresh) != 0) {
            rc = -1;
            break;
        }
        jit_fresh = 0;
        if (i915_debug()) {
            fprintf(stderr, "i915 hashx: base=%u count=%u groups=%u "
                            "chunk_ms~%.2f\n",
                    (uint32_t)base, count, groups,
                    (i915_now() - t0) * 1000.0);
        }
        if (res->count > 0) {
            i915_hex(res->hashes[0], out_hex);
            *out_nonce = res->nonces[0];
            if (out_ms != NULL) {
                *out_ms = (i915_now() - t0) * 1000.0;
            }
            rc = 0;
            break;
        }
        base += count;
        if (budget_ms > 0.0 && (i915_now() - t0) * 1000.0 > budget_ms) {
            rc = 1;
            break;
        }
    }

    pthread_mutex_unlock(&g_i915.mu);
    return rc;
}

/* ------------------------------------------------------------------ */
/* standalone test harness (cc -DANUBIS_I915_TEST_MAIN ...)           */

#ifdef ANUBIS_I915_TEST_MAIN
static int i915_test_hex_ok(const char *hex, const unsigned char digest[32])
{
    int i;
    for (i = 0; i < 32; i++) {
        int hi = hex[2 * i] <= '9' ? hex[2 * i] - '0'
                                   : (hex[2 * i] | 32) - 'a' + 10;
        int lo = hex[2 * i + 1] <= '9' ? hex[2 * i + 1] - '0'
                                       : (hex[2 * i + 1] | 32) - 'a' + 10;
        if (((hi << 4) | lo) != digest[i]) {
            return 0;
        }
    }
    return 1;
}

int main(void)
{
    uint32_t mid[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    uint32_t nonce = 0;
    char hex[65];
    double ms = 0;
    int rc;

    if (!anubis_i915_available()) {
        fprintf(stderr, "raw i915 unavailable\n");
        return 2;
    }
    printf("%s\n", anubis_i915_info());
    rc = anubis_i915_solve(mid, NULL, 0, 1, 1, 8, 1, 255, 5000.0,
                           &nonce, hex, &ms);
    printf("rc=%d nonce=%u hash=%s ms=%.3f\n", rc, nonce, hex, ms);
    if (rc != 0) {
        return 1;
    }
    {
        uint8_t seed[32];
        void *hstate = NULL;
        size_t hsize = 0;
        unsigned char digest[32];
        uint32_t hnonce = 0;
        char hhex[65];
        double hms = 0;
        int hrc;
        unsigned i;
        int jit;

        for (i = 0; i < sizeof(seed); i++) {
            seed[i] = (uint8_t)i;
        }
        if (hashx_init(seed, sizeof(seed), &hstate, &hsize) != 0) {
            fprintf(stderr, "hashx_init failed\n");
            return 2;
        }
        for (jit = 0; jit <= 1; jit++) {
            setenv("ANUBIS_I915_HASHX_JIT", jit ? "1" : "0", 1);
            hrc = anubis_i915_hashx_solve(hstate, hsize, 8, 2047, 5000.0,
                                          &hnonce, hhex, &hms);
            hashx_hash(hstate, hsize, (unsigned long long)hnonce, digest);
            if (hrc != 0 || digest[0] != 0 ||
                !i915_test_hex_ok(hhex, digest)) {
                fprintf(stderr, "hashx selftest failed: jit=%d rc=%d "
                                "nonce=%u hash=%s\n",
                        jit, hrc, hnonce, hhex);
                hashx_free(hstate);
                return 3;
            }
            printf("hashx jit=%d rc=%d nonce=%u hash=%s ms=%.3f\n",
                   jit, hrc, hnonce, hhex, hms);
        }
        hashx_free(hstate);
    }
    return 0;
}
#endif

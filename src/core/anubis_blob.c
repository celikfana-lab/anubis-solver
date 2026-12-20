/*
 * anubis_blob.c -- the single lookup point for every embedded GPU payload.
 *
 * In a normal build this file includes the generated headers and hands out
 * pointers into the static arrays.  With -DANUBIS_BLOBS_LZ4 (`make LZ4=1`) the
 * headers are not linked in at all: the blobs come from the generated
 * anubis_blobs_lz4.h, are decompressed on first use and cached.
 */
#include "core/anubis_blob.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef ANUBIS_BLOBS_LZ4

#include "../vulkan/sha256_comp.spv.h"
#include "../vulkan/argon2id.spv.h"
#include "../vulkan/hashx.spv.h"
#include "../vulkan/meatrider_comp.spv.h"
#include "../intel/levelzero/sha256_pow.spv.h"
#include "../intel/levelzero/argon2id_l0.spv.h"
#include "../intel/levelzero/hashx_l0.spv.h"
#include "../opencl/opencl_kernels.h"
#include "../opencl/sha256_pow_spirv.h"
#include "../i915/i915_kernel.h"
#include "../i915/hashx_jit_templates.h"

/* The PTX header carries static name-mapping helpers. Rename them out of the
 * way so this file can export the single blob-backed implementation. */
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif
#define anubis_cubin_embedded anubis_ptx_header_cubin_embedded
#define anubis_ptx_embedded anubis_ptx_header_ptx_embedded
#define anubis_ptx_embedded_has anubis_ptx_header_ptx_embedded_has
#include "../nvidia/ptx/ptx_embedded.h"
#undef anubis_cubin_embedded
#undef anubis_ptx_embedded
#undef anubis_ptx_embedded_has
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

extern const unsigned char anubis_meatrider_cubin_start[];
extern const unsigned char anubis_meatrider_cubin_end[];

typedef struct {
    const char *name;
    const void *data;
    size_t len;
} blob_entry;

static const blob_entry g_blobs[] = {
    { "sha256_comp_spv", sha256_comp_spv, sizeof sha256_comp_spv },
    { "argon2id_spv", argon2id_spv, sizeof argon2id_spv },
    { "hashx_spv", hashx_spv, sizeof hashx_spv },
    { "meatrider_comp_spv", meatrider_comp_spv, sizeof meatrider_comp_spv },

    { "sha256_pow_spv", sha256_pow_spv, sizeof sha256_pow_spv },
    { "argon2id_l0_spv", argon2id_l0_spv, sizeof argon2id_l0_spv },
    { "hashx_l0_spv", hashx_l0_spv, sizeof hashx_l0_spv },

    { "ocl_sha256_spirv", ocl_sha256_spirv, sizeof ocl_sha256_spirv },
    { "ocl_sha256_src", ocl_sha256_src, sizeof ocl_sha256_src },
    { "ocl_argon2_src", ocl_argon2_src, sizeof ocl_argon2_src },
    { "ocl_hashx_src", ocl_hashx_src, sizeof ocl_hashx_src },
    { "ocl_meatrider_src", ocl_meatrider_src, sizeof ocl_meatrider_src },

    { "ANUBIS_PTX_sha256_pow", ANUBIS_PTX_sha256_pow, sizeof ANUBIS_PTX_sha256_pow },
    { "ANUBIS_PTX_sha256_opt", ANUBIS_PTX_sha256_opt, sizeof ANUBIS_PTX_sha256_opt },
    { "ANUBIS_PTX_sha256_opt_imad", ANUBIS_PTX_sha256_opt_imad, sizeof ANUBIS_PTX_sha256_opt_imad },
    { "ANUBIS_PTX_sha256_opt_loop", ANUBIS_PTX_sha256_opt_loop, sizeof ANUBIS_PTX_sha256_opt_loop },
    { "ANUBIS_PTX_hashx_interp", ANUBIS_PTX_hashx_interp, sizeof ANUBIS_PTX_hashx_interp },
    { "ANUBIS_PTX_altcha_sha512", ANUBIS_PTX_altcha_sha512, sizeof ANUBIS_PTX_altcha_sha512 },
    { "ANUBIS_PTX_altcha_sha256", ANUBIS_PTX_altcha_sha256, sizeof ANUBIS_PTX_altcha_sha256 },

    { "ANUBIS_CUBIN_sha256_pow", ANUBIS_CUBIN_sha256_pow, sizeof ANUBIS_CUBIN_sha256_pow },
    { "ANUBIS_CUBIN_sha256_opt", ANUBIS_CUBIN_sha256_opt, sizeof ANUBIS_CUBIN_sha256_opt },
    { "ANUBIS_CUBIN_sha256_opt_imad", ANUBIS_CUBIN_sha256_opt_imad, sizeof ANUBIS_CUBIN_sha256_opt_imad },
    { "ANUBIS_CUBIN_sha256_opt_loop", ANUBIS_CUBIN_sha256_opt_loop, sizeof ANUBIS_CUBIN_sha256_opt_loop },
    { "ANUBIS_CUBIN_hashx_interp", ANUBIS_CUBIN_hashx_interp, sizeof ANUBIS_CUBIN_hashx_interp },

    { "anubis_i915_kernel_sha_text", anubis_i915_kernel_sha_text, sizeof anubis_i915_kernel_sha_text },
    { "anubis_i915_kernel_fast_text", anubis_i915_kernel_fast_text, sizeof anubis_i915_kernel_fast_text },
    { "anubis_i915_kernel_hashx_text", anubis_i915_kernel_hashx_text, sizeof anubis_i915_kernel_hashx_text },
    { "anubis_i915_kernel_const", anubis_i915_kernel_const, sizeof anubis_i915_kernel_const },
    { "anubis_i915_jit_blob", anubis_i915_jit_blob, sizeof anubis_i915_jit_blob },
    { "anubis_i915_jit_unit_main", anubis_i915_jit_unit_main, sizeof anubis_i915_jit_unit_main },
    { "anubis_i915_jit_unit_pred", anubis_i915_jit_unit_pred, sizeof anubis_i915_jit_unit_pred },
};

#define BLOB_COUNT (sizeof g_blobs / sizeof g_blobs[0])

const void *anubis_blob_get(const char *name, size_t *len) {
    size_t i;

    if (name == NULL) {
        return NULL;
    }
    if (strcmp(name, "anubis_meatrider_cubin") == 0) {
        if (len != NULL) {
            *len = (size_t)(anubis_meatrider_cubin_end -
                            anubis_meatrider_cubin_start);
        }
        return anubis_meatrider_cubin_start;
    }
    for (i = 0; i < BLOB_COUNT; i++) {
        if (strcmp(name, g_blobs[i].name) == 0) {
            if (len != NULL) {
                *len = g_blobs[i].len;
            }
            return g_blobs[i].data;
        }
    }
    return NULL;
}

#else /* ANUBIS_BLOBS_LZ4 */

#include "anubis_blobs_lz4.h"

#include <pthread.h>

/* LZ4 block format decoder, written out here so the .so gains no liblz4
 * dependency.  The buffer is known to be exactly dst_len bytes. */
static int lz4_decompress_block(const unsigned char *src, size_t src_len,
                                unsigned char *dst, size_t dst_len) {
    size_t ip = 0;
    size_t op = 0;

    while (ip < src_len) {
        unsigned token = src[ip++];
        size_t lit_len = token >> 4;
        size_t match_len;
        unsigned offset;
        size_t i;

        if (lit_len == 15) {
            unsigned s;
            do {
                if (ip >= src_len) {
                    return -1;
                }
                s = src[ip++];
                lit_len += s;
            } while (s == 255);
        }
        if (lit_len > src_len - ip || lit_len > dst_len - op) {
            return -1;
        }
        memcpy(dst + op, src + ip, lit_len);
        ip += lit_len;
        op += lit_len;
        if (ip >= src_len) {
            break;
        }
        if (src_len - ip < 2) {
            return -1;
        }
        offset = (unsigned)src[ip] | ((unsigned)src[ip + 1] << 8);
        ip += 2;
        if (offset == 0 || (size_t)offset > op) {
            return -1;
        }
        match_len = token & 15;
        if (match_len == 15) {
            unsigned s;
            do {
                if (ip >= src_len) {
                    return -1;
                }
                s = src[ip++];
                match_len += s;
            } while (s == 255);
        }
        match_len += 4;
        if (match_len > dst_len - op) {
            return -1;
        }
        for (i = 0; i < match_len; i++) {
            dst[op + i] = dst[op - offset + i];
        }
        op += match_len;
    }
    return op == dst_len ? 0 : -1;
}

static unsigned char *g_cache[ANUBIS_LZ4_BLOB_COUNT];
static size_t g_cache_len[ANUBIS_LZ4_BLOB_COUNT];
static pthread_mutex_t g_cache_lock = PTHREAD_MUTEX_INITIALIZER;

const void *anubis_blob_get(const char *name, size_t *len) {
    size_t i;

    if (name == NULL) {
        return NULL;
    }
    for (i = 0; i < ANUBIS_LZ4_BLOB_COUNT; i++) {
        if (strcmp(name, anubis_lz4_blobs[i].name) != 0) {
            continue;
        }
        pthread_mutex_lock(&g_cache_lock);
        if (g_cache[i] == NULL) {
            size_t raw = (size_t)anubis_lz4_blobs[i].raw_len;
            unsigned char *buf = (unsigned char *)malloc(raw != 0 ? raw : 1);
            if (buf == NULL) {
                pthread_mutex_unlock(&g_cache_lock);
                return NULL;
            }
            if (anubis_lz4_blobs[i].stored) {
                memcpy(buf, anubis_lz4_blobs[i].comp, raw);
            } else if (raw == 0 ||
                       lz4_decompress_block(anubis_lz4_blobs[i].comp,
                                            anubis_lz4_blobs[i].comp_len,
                                            buf, raw) != 0) {
                free(buf);
                pthread_mutex_unlock(&g_cache_lock);
                return NULL;
            }
            g_cache[i] = buf;
            g_cache_len[i] = raw;
        }
        if (len != NULL) {
            *len = g_cache_len[i];
        }
        {
            const void *p = g_cache[i];
            pthread_mutex_unlock(&g_cache_lock);
            return p;
        }
    }
    return NULL;
}

#endif /* ANUBIS_BLOBS_LZ4 */

size_t anubis_blob_len(const char *name) {
    size_t len = 0;
    if (anubis_blob_get(name, &len) == NULL) {
        return 0;
    }
    return len;
}

const char *anubis_blob_str(const char *name) {
    return (const char *)anubis_blob_get(name, NULL);
}

/* The same name mapping the generated ptx_embedded.h used to carry. */
const void *anubis_cubin_embedded(const char *name, size_t *len) {
    static const struct {
        const char *name;
        const char *blob;
    } map[] = {
        { "sha256_pow.cubin", "ANUBIS_CUBIN_sha256_pow" },
        { "sha256_opt.cubin", "ANUBIS_CUBIN_sha256_opt" },
        { "sha256_opt_imad.cubin", "ANUBIS_CUBIN_sha256_opt_imad" },
        { "sha256_opt_loop.cubin", "ANUBIS_CUBIN_sha256_opt_loop" },
        { "hashx_interp.cubin", "ANUBIS_CUBIN_hashx_interp" },
    };
    size_t i;

    for (i = 0; i < sizeof map / sizeof map[0]; i++) {
        if (strcmp(name, map[i].name) == 0) {
            return anubis_blob_get(map[i].blob, len);
        }
    }
    return NULL;
}

const char *anubis_ptx_embedded(const char *name) {
    static const struct {
        const char *name;
        const char *blob;
    } map[] = {
        { "sha256_pow.cubin", "ANUBIS_PTX_sha256_pow" },
        { "sha256_pow.ptx", "ANUBIS_PTX_sha256_pow" },
        { "sha256_opt.cubin", "ANUBIS_PTX_sha256_opt" },
        { "sha256_opt.ptx", "ANUBIS_PTX_sha256_opt" },
        { "sha256_opt_imad.cubin", "ANUBIS_PTX_sha256_opt_imad" },
        { "sha256_opt_imad.ptx", "ANUBIS_PTX_sha256_opt_imad" },
        { "sha256_opt_loop.cubin", "ANUBIS_PTX_sha256_opt_loop" },
        { "sha256_opt_loop.ptx", "ANUBIS_PTX_sha256_opt_loop" },
        { "hashx_interp.cubin", "ANUBIS_PTX_hashx_interp" },
        { "hashx_interp.ptx", "ANUBIS_PTX_hashx_interp" },
        { "altcha_sha512.cubin", "ANUBIS_PTX_altcha_sha512" },
        { "altcha_sha512.ptx", "ANUBIS_PTX_altcha_sha512" },
        { "altcha_sha256.cubin", "ANUBIS_PTX_altcha_sha256" },
        { "altcha_sha256.ptx", "ANUBIS_PTX_altcha_sha256" },
    };
    size_t i;

    for (i = 0; i < sizeof map / sizeof map[0]; i++) {
        if (strcmp(name, map[i].name) == 0) {
            return (const char *)anubis_blob_get(map[i].blob, NULL);
        }
    }
    return NULL;
}

int anubis_ptx_embedded_has(const char *name) {
    return anubis_ptx_embedded(name) != NULL;
}

/*
 * lz4_pack.c -- build-time tool for `make LZ4=1`.
 *
 * Includes the generated blob headers, compresses every embedded GPU payload
 * with LZ4 (block format) and writes build/anubis_blobs_lz4.h, which the
 * library's src/core/anubis_blob.c includes when ANUBIS_BLOBS_LZ4 is set.
 *
 * Deliberately C, not Python: the compressor is part of the normal toolchain
 * and the decompressor lives in C in the .so, so no liblz4 is needed at run
 * time.  Each compressed block is decompressed again here and compared with
 * the original before it is written; an incompressible or mismatching blob is
 * stored raw instead.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

#include "sha256_comp.spv.h"
#include "argon2id.spv.h"
#include "hashx.spv.h"
#include "meatrider_comp.spv.h"
#include "sha256_pow.spv.h"
#include "argon2id_l0.spv.h"
#include "hashx_l0.spv.h"
#include "opencl_kernels.h"
#include "sha256_pow_spirv.h"
#include "i915_kernel.h"
#include "hashx_jit_templates.h"
#include "ptx_embedded.h"

#define hash4(p)                                                             \
    (((uint32_t)(p)[0] | ((uint32_t)(p)[1] << 8) |                           \
      ((uint32_t)(p)[2] << 16) | ((uint32_t)(p)[3] << 24)) *                \
     2654435761u)

static void put_len(unsigned char *dst, size_t *op, size_t len) {
    while (len >= 255) {
        dst[(*op)++] = 255;
        len -= 255;
    }
    dst[(*op)++] = (unsigned char)len;
}

/* Greedy LZ4 block compressor. Returns the compressed size, or 0 when the
 * input is too small or the output would not fit. The caller only keeps the
 * result when it is smaller than the input. */
static size_t lz4_compress_block(const unsigned char *src, size_t n,
                                 unsigned char *dst, size_t cap) {
    int32_t table[1 << 16];
    size_t ip = 0, anchor = 0, op = 0;

    if (n == 0) {
        return 0;
    }
    memset(table, 0xff, sizeof table);

    if (n > 12) {
        size_t mflimit = n - 12;
        size_t matchlimit = n - 5;

        while (ip <= mflimit) {
            uint32_t v = (uint32_t)src[ip] | ((uint32_t)src[ip + 1] << 8) |
                         ((uint32_t)src[ip + 2] << 16) |
                         ((uint32_t)src[ip + 3] << 24);
            uint32_t h = (v * 2654435761u) >> 16;
            int32_t ref = table[h];
            table[h] = (int32_t)ip;

            if (ref >= 0 && (size_t)ref < ip &&
                ip - (size_t)ref <= 65535 &&
                ((uint32_t)src[ref] | ((uint32_t)src[ref + 1] << 8) |
                 ((uint32_t)src[ref + 2] << 16) |
                 ((uint32_t)src[ref + 3] << 24)) == v) {
                size_t ml = 4;
                size_t lit = ip - anchor;
                size_t mlcode;
                unsigned token;

                while (ip + ml < matchlimit &&
                       src[(size_t)ref + ml] == src[ip + ml]) {
                    ml++;
                }
                mlcode = ml - 4;
                token = (unsigned)((lit < 15 ? lit : 15) << 4) |
                        (unsigned)(mlcode < 15 ? mlcode : 15);
                if (op + 1 + lit + 2 >= cap) {
                    return 0;
                }
                dst[op++] = (unsigned char)token;
                if (lit >= 15) {
                    put_len(dst, &op, lit - 15);
                }
                memcpy(dst + op, src + anchor, lit);
                op += lit;
                {
                    unsigned off = (unsigned)(ip - (size_t)ref);
                    dst[op++] = (unsigned char)(off & 0xff);
                    dst[op++] = (unsigned char)(off >> 8);
                }
                if (mlcode >= 15) {
                    put_len(dst, &op, mlcode - 15);
                }
                ip += ml;
                anchor = ip;
            } else {
                ip++;
            }
        }
    }
    {
        size_t lit = n - anchor;
        unsigned token = (unsigned)((lit < 15 ? lit : 15) << 4);
        if (op + 1 + lit >= cap) {
            return 0;
        }
        dst[op++] = (unsigned char)token;
        if (lit >= 15) {
            put_len(dst, &op, lit - 15);
        }
        memcpy(dst + op, src + anchor, lit);
        op += lit;
    }
    return op;
}

static int lz4_decompress_block(const unsigned char *src, size_t src_len,
                                unsigned char *dst, size_t dst_len) {
    size_t ip = 0, op = 0;

    while (ip < src_len) {
        unsigned token = src[ip++];
        size_t lit_len = token >> 4;
        size_t match_len;
        unsigned offset;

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
        for (size_t i = 0; i < match_len; i++) {
            dst[op + i] = dst[op - offset + i];
        }
        op += match_len;
    }
    return op == dst_len ? 0 : -1;
}

typedef struct {
    const char *name;
    const unsigned char *data;
    size_t len;
} raw_blob;

static const raw_blob raw_blobs[] = {
    { "sha256_comp_spv", (const unsigned char *)sha256_comp_spv, sizeof sha256_comp_spv },
    { "argon2id_spv", (const unsigned char *)argon2id_spv, sizeof argon2id_spv },
    { "hashx_spv", (const unsigned char *)hashx_spv, sizeof hashx_spv },
    { "meatrider_comp_spv", (const unsigned char *)meatrider_comp_spv, sizeof meatrider_comp_spv },

    { "sha256_pow_spv", (const unsigned char *)sha256_pow_spv, sizeof sha256_pow_spv },
    { "argon2id_l0_spv", (const unsigned char *)argon2id_l0_spv, sizeof argon2id_l0_spv },
    { "hashx_l0_spv", (const unsigned char *)hashx_l0_spv, sizeof hashx_l0_spv },

    { "ocl_sha256_spirv", (const unsigned char *)ocl_sha256_spirv, sizeof ocl_sha256_spirv },
    { "ocl_sha256_src", (const unsigned char *)ocl_sha256_src, sizeof ocl_sha256_src },
    { "ocl_argon2_src", (const unsigned char *)ocl_argon2_src, sizeof ocl_argon2_src },
    { "ocl_hashx_src", (const unsigned char *)ocl_hashx_src, sizeof ocl_hashx_src },
    { "ocl_meatrider_src", (const unsigned char *)ocl_meatrider_src, sizeof ocl_meatrider_src },

    { "ANUBIS_PTX_sha256_pow", (const unsigned char *)ANUBIS_PTX_sha256_pow, sizeof ANUBIS_PTX_sha256_pow },
    { "ANUBIS_PTX_sha256_opt", (const unsigned char *)ANUBIS_PTX_sha256_opt, sizeof ANUBIS_PTX_sha256_opt },
    { "ANUBIS_PTX_sha256_opt_imad", (const unsigned char *)ANUBIS_PTX_sha256_opt_imad, sizeof ANUBIS_PTX_sha256_opt_imad },
    { "ANUBIS_PTX_sha256_opt_loop", (const unsigned char *)ANUBIS_PTX_sha256_opt_loop, sizeof ANUBIS_PTX_sha256_opt_loop },
    { "ANUBIS_PTX_hashx_interp", (const unsigned char *)ANUBIS_PTX_hashx_interp, sizeof ANUBIS_PTX_hashx_interp },
    { "ANUBIS_PTX_altcha_sha512", (const unsigned char *)ANUBIS_PTX_altcha_sha512, sizeof ANUBIS_PTX_altcha_sha512 },
    { "ANUBIS_PTX_altcha_sha256", (const unsigned char *)ANUBIS_PTX_altcha_sha256, sizeof ANUBIS_PTX_altcha_sha256 },

    { "ANUBIS_CUBIN_sha256_pow", (const unsigned char *)ANUBIS_CUBIN_sha256_pow, sizeof ANUBIS_CUBIN_sha256_pow },
    { "ANUBIS_CUBIN_sha256_opt", (const unsigned char *)ANUBIS_CUBIN_sha256_opt, sizeof ANUBIS_CUBIN_sha256_opt },
    { "ANUBIS_CUBIN_sha256_opt_imad", (const unsigned char *)ANUBIS_CUBIN_sha256_opt_imad, sizeof ANUBIS_CUBIN_sha256_opt_imad },
    { "ANUBIS_CUBIN_sha256_opt_loop", (const unsigned char *)ANUBIS_CUBIN_sha256_opt_loop, sizeof ANUBIS_CUBIN_sha256_opt_loop },
    { "ANUBIS_CUBIN_hashx_interp", (const unsigned char *)ANUBIS_CUBIN_hashx_interp, sizeof ANUBIS_CUBIN_hashx_interp },

    { "anubis_i915_kernel_sha_text", (const unsigned char *)anubis_i915_kernel_sha_text, sizeof anubis_i915_kernel_sha_text },
    { "anubis_i915_kernel_fast_text", (const unsigned char *)anubis_i915_kernel_fast_text, sizeof anubis_i915_kernel_fast_text },
    { "anubis_i915_kernel_hashx_text", (const unsigned char *)anubis_i915_kernel_hashx_text, sizeof anubis_i915_kernel_hashx_text },
    { "anubis_i915_kernel_const", (const unsigned char *)anubis_i915_kernel_const, sizeof anubis_i915_kernel_const },
    { "anubis_i915_jit_blob", (const unsigned char *)anubis_i915_jit_blob, sizeof anubis_i915_jit_blob },
    { "anubis_i915_jit_unit_main", (const unsigned char *)anubis_i915_jit_unit_main, sizeof anubis_i915_jit_unit_main },
    { "anubis_i915_jit_unit_pred", (const unsigned char *)anubis_i915_jit_unit_pred, sizeof anubis_i915_jit_unit_pred },
};

static unsigned char *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    unsigned char *buf;
    long n;

    if (f == NULL) {
        fprintf(stderr, "lz4_pack: cannot open %s\n", path);
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 ||
        fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        fprintf(stderr, "lz4_pack: cannot size %s\n", path);
        return NULL;
    }
    buf = (unsigned char *)malloc(n > 0 ? (size_t)n : 1);
    if (buf == NULL) {
        fclose(f);
        return NULL;
    }
    if (n > 0 && fread(buf, 1, (size_t)n, f) != (size_t)n) {
        fclose(f);
        free(buf);
        fprintf(stderr, "lz4_pack: short read on %s\n", path);
        return NULL;
    }
    fclose(f);
    *len = (size_t)n;
    return buf;
}

int main(int argc, char **argv) {
    const char *cubin_path;
    const char *out_path;
    size_t nblobs;
    const unsigned char **enc = NULL;
    size_t *enc_len = NULL;
    size_t *raw_len = NULL;
    unsigned char *stored = NULL;
    unsigned char *cubin = NULL;
    size_t cubin_len = 0;
    size_t i, total_raw = 0, total_enc = 0;
    FILE *out;

    if (argc != 3) {
        fprintf(stderr, "usage: %s <meatrider.cubin> <out.h>\n", argv[0]);
        return 2;
    }
    cubin_path = argv[1];
    out_path = argv[2];

    cubin = read_file(cubin_path, &cubin_len);
    if (cubin == NULL) {
        return 1;
    }
    nblobs = sizeof raw_blobs / sizeof raw_blobs[0] + 1;
    enc = (const unsigned char **)calloc(nblobs, sizeof *enc);
    enc_len = (size_t *)calloc(nblobs, sizeof *enc_len);
    raw_len = (size_t *)calloc(nblobs, sizeof *raw_len);
    stored = (unsigned char *)calloc(nblobs, sizeof *stored);
    if (enc == NULL || enc_len == NULL || raw_len == NULL || stored == NULL) {
        return 1;
    }

    for (i = 0; i < nblobs; i++) {
        const unsigned char *data;
        const char *name;
        size_t len, cap, csize;
        unsigned char *cbuf;
        unsigned char *dbuf;

        if (i < sizeof raw_blobs / sizeof raw_blobs[0]) {
            name = raw_blobs[i].name;
            data = raw_blobs[i].data;
            len = raw_blobs[i].len;
        } else {
            name = "anubis_meatrider_cubin";
            data = cubin;
            len = cubin_len;
        }
        raw_len[i] = len;
        total_raw += len;

        cap = len + len / 8 + 256;
        cbuf = (unsigned char *)malloc(cap);
        if (cbuf == NULL) {
            return 1;
        }
        csize = lz4_compress_block(data, len, cbuf, cap);
        dbuf = (unsigned char *)malloc(len > 0 ? len : 1);
        if (dbuf == NULL) {
            return 1;
        }
        if (csize > 0 && csize < len &&
            lz4_decompress_block(cbuf, csize, dbuf, len) == 0 &&
            memcmp(dbuf, data, len) == 0) {
            enc[i] = cbuf;
            enc_len[i] = csize;
            stored[i] = 0;
            total_enc += csize;
        } else {
            /* Store raw: the table carries `stored`, so the runtime does a
             * memcpy instead of trying to decompress incompressible bytes. */
            free(cbuf);
            enc[i] = data;
            enc_len[i] = len;
            stored[i] = 1;
            total_enc += len;
        }
        free(dbuf);
        fprintf(stderr, "lz4_pack: %-32s %9zu -> %9zu (%s)\n", name, len,
                enc_len[i], stored[i] ? "raw" : "lz4");
    }

    out = fopen(out_path, "wb");
    if (out == NULL) {
        fprintf(stderr, "lz4_pack: cannot write %s\n", out_path);
        return 1;
    }
    fprintf(out, "/* Generated by tools/lz4_pack.c -- do not edit. */\n");
    fprintf(out, "#ifndef ANUBIS_BLOBS_LZ4_DATA_H\n#define ANUBIS_BLOBS_LZ4_DATA_H\n\n");
    fprintf(out, "#define ANUBIS_LZ4_BLOB_COUNT %zu\n\n", nblobs);
    for (i = 0; i < nblobs; i++) {
        size_t k;
        fprintf(out, "static const unsigned char anubis_lz4_data_%zu[] = {", i);
        for (k = 0; k < enc_len[i]; k++) {
            if (k % 16 == 0) {
                fputs("\n    ", out);
            }
            fprintf(out, "0x%02x,", enc[i][k]);
        }
        fprintf(out, "\n};\n\n");
    }
    fprintf(out, "typedef struct {\n");
    fprintf(out, "    const char *name;\n");
    fprintf(out, "    const unsigned char *comp;\n");
    fprintf(out, "    unsigned int comp_len;\n");
    fprintf(out, "    unsigned int raw_len;\n");
    fprintf(out, "    unsigned char stored;\n");
    fprintf(out, "} anubis_lz4_blob;\n\n");
    fprintf(out, "static const anubis_lz4_blob anubis_lz4_blobs[ANUBIS_LZ4_BLOB_COUNT] = {\n");
    for (i = 0; i < nblobs; i++) {
        const char *name = (i < sizeof raw_blobs / sizeof raw_blobs[0])
                               ? raw_blobs[i].name
                               : "anubis_meatrider_cubin";
        fprintf(out, "    { \"%s\", anubis_lz4_data_%zu, %uu, %uu, %u },\n",
                name, i, (unsigned)enc_len[i], (unsigned)raw_len[i],
                (unsigned)stored[i]);
    }
    fprintf(out, "};\n\n#endif /* ANUBIS_BLOBS_LZ4_DATA_H */\n");
    if (fclose(out) != 0) {
        fprintf(stderr, "lz4_pack: write failed\n");
        return 1;
    }
    fprintf(stderr, "lz4_pack: total %zu -> %zu bytes (%.1f%%)\n", total_raw,
            total_enc, total_raw ? 100.0 * (double)total_enc / (double)total_raw : 0.0);
    return 0;
}

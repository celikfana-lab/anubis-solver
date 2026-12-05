/* gen_vectors.c — stage vectors for hxfarm/ from the C HashX reference.
 *
 * Uses src/hashx/hashx.c (LGPL-3.0, see THIRD_PARTY_NOTICES.md) purely as a
 * test-vector generator, the same way beyond/tools/gen_hashx_vectors.c does.
 *
 * For each case it exports the program and keys, then walks the nonce range the
 * hardware will walk (base, base+1, ...) looking for the first digest with
 * `difficulty` leading zero bits — the Anubis hashx rule, MSB of byte 0 first,
 * which is what anubis_hashx_solve.v counts.
 *
 * Output: one 64-bit hex word per line, 2062 words per case:
 *
 *   [0..3]      keys k0..k3
 *   [4]         ninstr
 *   [5]         nonce_base
 *   [6]         difficulty (leading zero bits)
 *   [7]         max_tries
 *   [8]         expect_hit (1 = a nonce was found inside max_tries)
 *   [9]         expect_nonce
 *   [10..13]    expected 32-byte tag, four little-endian 64-bit words
 *   [14..2061]  up to 512 instructions, (op, dst, src, imm32) per instruction
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hashx.h"

#define MAXI   512
#define CASE   (14 + 4 * MAXI)   /* 2062 */

/* leading zero bits of a 32-byte digest, MSB of byte 0 first */
static int lz_bits(const unsigned char d[32]) {
    int n = 0;
    for (int i = 0; i < 32; i++) {
        for (int b = 7; b >= 0; b--) {
            if (d[i] & (unsigned char)(1u << b)) return n;
            n++;
        }
    }
    return 256;
}

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;

static uint64_t rng(void) {
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * 0x2545f4914f6cdd1dULL;
}

static void fill_challenge(int c, unsigned char *buf, size_t *len) {
    static const char *fixed0 =
        "6a1f8c2e4d0b9a7f3c5e2d1b0a9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d";
    static const char *fixed1 = "0123456789abcdef";

    if (c == 0 || c == 2) {
        size_t n = strlen(fixed0) / 2;
        for (size_t i = 0; i < n; i++) {
            unsigned v;
            sscanf(fixed0 + 2 * i, "%2x", &v);
            buf[i] = (unsigned char)v;
        }
        *len = n;
        return;
    }
    if (c == 1) {
        size_t n = strlen(fixed1) / 2;
        for (size_t i = 0; i < n; i++) {
            unsigned v;
            sscanf(fixed1 + 2 * i, "%2x", &v);
            buf[i] = (unsigned char)v;
        }
        *len = n;
        return;
    }
    for (int i = 0; i < 32; i++) buf[i] = (unsigned char)(rng() & 0xff);
    *len = 32;
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "tb/vec_hxfarm.hex";
    int ncases = argc > 2 ? atoi(argv[2]) : 512;
    if (ncases < 1) ncases = 1;

    FILE *f = fopen(path, "w");
    if (!f) {
        perror(path);
        return 1;
    }

    unsigned char data[64], out[32], best[32];
    uint32_t prog[4 * MAXI];

    for (int c = 0; c < ncases; c++) {
        size_t dlen = 0;
        fill_challenge(c, data, &dlen);

        void *st = NULL;
        size_t st_size = 0;
        if (hashx_init(data, dlen, &st, &st_size) != 0) {
            fprintf(stderr, "hashx_init failed on case %d\n", c);
            return 1;
        }

        uint64_t keys[4] = {0, 0, 0, 0};
        size_t ninstr = 0;
        memset(prog, 0, sizeof(prog));
        if (hashx_export(st, st_size, keys, prog, &ninstr) != 0) {
            fprintf(stderr, "hashx_export failed on case %d\n", c);
            return 1;
        }
        if (ninstr > MAXI) {
            fprintf(stderr, "case %d exports %zu instructions\n", c, ninstr);
            return 1;
        }

        /* the rtl starts every job at a base and steps by one */
        uint64_t base = (c == 3) ? 0x1234567890ULL : 0;
        int diff = (c == 2) ? 40 : 5 + (c % 3);
        uint32_t max_tries = (c == 2) ? 8 : 4096;

        int expect_hit = 0;
        uint64_t expect_nonce = 0;
        memset(best, 0, sizeof(best));

        for (uint32_t t = 0; t < max_tries; t++) {
            hashx_hash(st, st_size, base + t, out);
            if (lz_bits(out) >= diff) {
                expect_hit = 1;
                expect_nonce = base + t;
                memcpy(best, out, sizeof(best));
                break;
            }
        }

        fprintf(f, "%016llx\n", (unsigned long long)keys[0]);
        fprintf(f, "%016llx\n", (unsigned long long)keys[1]);
        fprintf(f, "%016llx\n", (unsigned long long)keys[2]);
        fprintf(f, "%016llx\n", (unsigned long long)keys[3]);
        fprintf(f, "%016llx\n", (unsigned long long)ninstr);
        fprintf(f, "%016llx\n", (unsigned long long)base);
        fprintf(f, "%016llx\n", (unsigned long long)diff);
        fprintf(f, "%016llx\n", (unsigned long long)max_tries);
        fprintf(f, "%016llx\n", (unsigned long long)expect_hit);
        fprintf(f, "%016llx\n", (unsigned long long)expect_nonce);
        for (int i = 0; i < 4; i++) {
            uint64_t w = 0;
            for (int b = 0; b < 8; b++) w |= (uint64_t)best[8 * i + b] << (8 * b);
            fprintf(f, "%016llx\n", (unsigned long long)w);
        }
        for (int i = 0; i < MAXI; i++)
            for (int j = 0; j < 4; j++)
                fprintf(f, "%016llx\n", (unsigned long long)prog[4 * i + j]);

        fprintf(stderr,
                "case %3d: %zu bytes, instr %zu, base %llx, diff %d, "
                "hit %d nonce %llx\n",
                c, dlen, ninstr, (unsigned long long)base, diff,
                expect_hit, (unsigned long long)expect_nonce);

        hashx_free(st);
    }

    fclose(f);
    fprintf(stderr, "%d cases -> %s (%d words each)\n", ncases, path, CASE);
    return 0;
}

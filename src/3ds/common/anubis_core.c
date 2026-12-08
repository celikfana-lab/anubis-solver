/* anubis_core.c - block building, nonce placement and digest checks.
 *
 * The block is built once per challenge; the hot scan only patches four
 * bytes. The known answers below are generated with Python's hashlib from
 * exactly this construction (see tools/gen_kat.py), not copied from another
 * port's table.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include "anubis_core.h"

#include <string.h>

#include "sha256_soft.h"

const anubis_kat_t ANUBIS_KATS[] = {
    { "32-byte/BE/nonce 0",
      { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f },
      32, 0, 0x00000000u,
      "70f4003d52b6eb03da852e93256b5986b5d4883098bb7973bc5318cc66637a84" },

    { "32-byte/BE/nonce 0x12345678",
      { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f },
      32, 0, 0x12345678u,
      "4072582ef2aa050751bf77631de80af05288e6833f3b2e5dc9c25473202bef67" },

    { "32-byte/LE/nonce 0x12345678",
      { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x9f },
      32, 1, 0x12345678u,
      "8fe7b2c6fb16d705ff308d4eb425b69309a6d650981c9c2211e101abeb92bb7a" },

    { "4-byte/BE/nonce 0xdeadbe7f",
      { 0xde, 0xad, 0xbe, 0x7f },
      4, 0, 0xdeadbe7fu,
      "0634b713f7de3492681aa3d9efd25839d91d0be45d0433764b28b5907be16c8d" },

    { "4-byte/LE/nonce 0xdeadbeef",
      { 0xde, 0xad, 0xbe, 0xef },
      4, 1, 0xdeadbeefu,
      "2cced5f344b6e57dc0e27f9689f996c34a9fc8d5936b6dd95dcdcecb7fc25014" },

    { "5-byte/BE/nonce 0x01020304",
      { 0x01, 0x02, 0x03, 0x04, 0x05 },
      5, 0, 0x01020304u,
      "4053797c9595a7294b5cc8def833b2228020cb0fed860d7904f724294bb2467e" },

    { "5-byte/LE/nonce 0x01020304",
      { 0x01, 0x02, 0x03, 0x04, 0x85 },
      5, 1, 0x01020304u,
      "60f8c492508c328c062a4f8910e627cdd933fa5150b9ea0dfef1cd198218c884" },

    { "51-byte/BE/nonce 0xaabbccdd",
      { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23,
        0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32 },
      51, 0, 0xaabbccddu,
      "e1e5cc70943f29611f3d8f86cbd0670911381ac3bfa26358f590bc0d2d735c5b" },

    { "51-byte/LE/nonce 0xaabbccdd",
      { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23,
        0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0xb2 },
      51, 1, 0xaabbccddu,
      "78dc6c89a0c00b83713f3a3b44a37c83e06da28f860b0a2b981c05d5cf7f61f3" },

    { "empty/BE/nonce 1",
      { 0 },
      0, 0, 0x00000001u,
      "b40711a88c7039756fb8a73827eabe2c0fe5a0346ca7e0a104adc0fc764f528d" },
};

const int ANUBIS_KAT_COUNT =
    (int)(sizeof ANUBIS_KATS / sizeof ANUBIS_KATS[0]);

bool anubis_use_le(const uint8_t *raw, int raw_len) {
    return raw_len > 0 && raw[raw_len - 1] >= 0x80;
}

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

int anubis_prepare(anubis_ctx *ctx, const uint8_t *raw, int raw_len) {
    uint32_t total, bits;
    int i, k;

    if (raw_len < 0 || raw_len > ANUBIS_MAX_RAW) {
        return -1;
    }

    memset(ctx, 0, sizeof *ctx);
    ctx->raw_len = raw_len;
    ctx->use_le = anubis_use_le(raw, raw_len);

    if (raw_len > 0 && raw != NULL) {
        memcpy(ctx->raw, raw, (size_t)raw_len);
        memcpy(ctx->block, raw, (size_t)raw_len);
    }

    total = (uint32_t)raw_len + 4u;
    bits = total << 3;

    ctx->block[total] = 0x80u;
    /* 64-bit big-endian length. total <= 55, so the top half is zero. */
    ctx->block[60] = (uint8_t)(bits >> 24);
    ctx->block[61] = (uint8_t)(bits >> 16);
    ctx->block[62] = (uint8_t)(bits >> 8);
    ctx->block[63] = (uint8_t)bits;

    for (i = 0; i < 16; i++) {
        ctx->base[i] = load_be32(ctx->block + i * 4);
    }

    /* Place each nonce byte. Up to two words are touched. The base words
     * already hold zero in those bytes. */
    ctx->nonce_word_count = 0;
    for (k = 0; k < 4; k++) {
        int off = raw_len + k;
        int word = off >> 2;
        int shift = 24 - 8 * (off & 3);

        ctx->nonce_word[k] = word;
        ctx->nonce_shift[k] = shift;
        if (ctx->nonce_word_count == 0 || ctx->nonce_words[0] != word) {
            if (ctx->nonce_word_count == 0) {
                ctx->nonce_words[0] = word;
                ctx->nonce_word_count = 1;
            } else if (ctx->nonce_word_count == 1 &&
                       ctx->nonce_words[1] != word) {
                ctx->nonce_words[1] = word;
                ctx->nonce_word_count = 2;
            }
        }
    }

    return 0;
}

void anubis_nonce_bytes(const anubis_ctx *ctx, uint32_t nonce, uint8_t nb[4]) {
    if (ctx->use_le) {
        nb[0] = (uint8_t)nonce;
        nb[1] = (uint8_t)(nonce >> 8);
        nb[2] = (uint8_t)(nonce >> 16);
        nb[3] = (uint8_t)(nonce >> 24);
    } else {
        nb[0] = (uint8_t)(nonce >> 24);
        nb[1] = (uint8_t)(nonce >> 16);
        nb[2] = (uint8_t)(nonce >> 8);
        nb[3] = (uint8_t)nonce;
    }
}

void anubis_nonce_words(const anubis_ctx *ctx, uint32_t nonce, uint32_t words[16]) {
    uint8_t nb[4];
    int i;

    memcpy(words, ctx->base, sizeof ctx->base);
    anubis_nonce_bytes(ctx, nonce, nb);
    for (i = 0; i < 4; i++) {
        words[ctx->nonce_word[i]] |= (uint32_t)nb[i] << ctx->nonce_shift[i];
    }
}

bool anubis_digest_ok(const uint8_t digest[32], int bits) {
    int byte = 0, left;

    if (bits <= 0) {
        return true;
    }
    if (bits > 256) {
        return false;
    }

    left = bits;
    while (left >= 8) {
        if (digest[byte++] != 0) {
            return false;
        }
        left -= 8;
    }
    if (left != 0) {
        uint8_t mask = (uint8_t)(0xffu << (8 - left));

        if ((digest[byte] & mask) != 0) {
            return false;
        }
    }
    return true;
}

bool anubis_h0_ok(uint32_t h0, int bits) {
    if (bits <= 0) {
        return true;
    }
    if (bits > 32) {
        return false;
    }
    if (bits == 32) {
        return h0 == 0;
    }
    return (h0 >> (32 - bits)) == 0;
}

void anubis_hex(const uint8_t *data, int len, char *out) {
    static const char hex[] = "0123456789abcdef";
    int i;

    for (i = 0; i < len; i++) {
        out[i * 2] = hex[(data[i] >> 4) & 15];
        out[i * 2 + 1] = hex[data[i] & 15];
    }
    out[len * 2] = '\0';
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

int anubis_hex_decode(const char *hex, uint8_t *out, int max) {
    int n = 0;

    if (hex == NULL) {
        return -1;
    }
    while (hex[0] != '\0') {
        int hi, lo;

        if (hex[1] == '\0' || n >= max) {
            return -1;
        }
        hi = hexval((unsigned char)hex[0]);
        lo = hexval((unsigned char)hex[1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[n++] = (uint8_t)((hi << 4) | lo);
        hex += 2;
    }
    return n;
}

static void set_why(char *why, size_t why_len, const char *text) {
    size_t i;

    if (why == NULL || why_len == 0) {
        return;
    }
    for (i = 0; i + 1 < why_len && text[i] != '\0'; i++) {
        why[i] = text[i];
    }
    why[i] = '\0';
}

int anubis_selftest(char *why, size_t why_len) {
    int i;

    if (why != NULL && why_len > 0) {
        why[0] = '\0';
    }

    for (i = 0; i < ANUBIS_KAT_COUNT; i++) {
        const anubis_kat_t *k = &ANUBIS_KATS[i];
        anubis_ctx ctx;
        uint32_t words[16];
        uint8_t digest[32];
        char got[65];

        if (anubis_prepare(&ctx, k->raw, k->len) != 0) {
            set_why(why, why_len, "prepare rejected a KAT");
            return i + 1;
        }
        if (ctx.use_le != (k->use_le != 0)) {
            set_why(why, why_len, "nonce endianness differs from the KAT");
            return i + 1;
        }
        anubis_nonce_words(&ctx, k->nonce, words);
        sw_sha256_words(words, digest);
        anubis_hex(digest, 32, got);
        if (strcmp(got, k->digest) != 0) {
            set_why(why, why_len, "digest differs from the KAT");
            return i + 1;
        }
    }

    return 0;
}

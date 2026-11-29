/* sha256_md.c - one-block SHA-256 for the Anubis `sha256` challenge,
 * on the Sega Mega Drive / Genesis (Motorola 68000).
 *
 * Why this exists instead of a portable SHA-256:
 *
 *  - An Anubis sha256 message is raw_challenge (<= 51 bytes, normally 32)
 *    plus a 4-byte nonce, so it is always *one* 64-byte block: the bit
 *    length fits in 32 bits and no second compression is needed.
 *  - The block, the padding and the length are fixed for a whole search, so
 *    they are built once in `md_sha_setup()`. The hot loop patches one word
 *    and runs 64 rounds.
 *  - The 68000 is a 32-bit CPU with a barrel shifter only for immediates, so
 *    the round macros are kept as simple 32-bit arithmetic. GCC turns
 *    `(x >> n) | (x << (32 - n))` into a single `ror.l`/`rol.l`.
 *
 * The nonce lives at block bytes raw_len..raw_len+3. When raw_len is 4-aligned
 * (it is for every real Anubis challenge, 32 bytes) the nonce is exactly one
 * word and the scan writes it directly. The unaligned path reloads the 16
 * words from a patched byte block; it exists so the code is correct for any
 * challenge length, not because it is used in the fast path.
 *
 * Part of anubis-solver; MIT + attribution, see LICENSE.
 */
#include "sha256_md.h"

/* The 64 round constants, as a table the compiler can put in .rodata. */
static const uint32_t K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
    0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
    0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
    0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
    0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
    0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
    0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
    0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define BSWAP32(x) \
    ((((x) & 0x000000ffu) << 24) | (((x) & 0x0000ff00u) << 8) | \
     (((x) & 0x00ff0000u) >> 8) | (((x) & 0xff000000u) >> 24))

/* The 64-round compression. `in` is the block's 16 big-endian words; the
 * result is written to `out` (this is a complete one-block hash, not a
 * midstate update, so there is no IV to add to).
 *
 * The message schedule is expanded into a 64-word array first. On the 68000
 * the alternative (a 16-word circular buffer) needs the same address math in
 * every round, and this keeps the round body to the state arithmetic.
 */
static void sha256_block(const uint32_t in[16], uint32_t out[8]) {
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    uint32_t t1, t2;
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = in[i];
    }
    for (i = 16; i < 64; i++) {
        uint32_t x = w[i - 15];
        uint32_t y = w[i - 2];
        uint32_t s0 = ROR(x, 7) ^ ROR(x, 18) ^ (x >> 3);
        uint32_t s1 = ROR(y, 17) ^ ROR(y, 19) ^ (y >> 10);

        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = 0x6a09e667u;
    b = 0xbb67ae85u;
    c = 0x3c6ef372u;
    d = 0xa54ff53au;
    e = 0x510e527fu;
    f = 0x9b05688cu;
    g = 0x1f83d9abu;
    h = 0x5be0cd19u;

    for (i = 0; i < 64; i++) {
        uint32_t s1 = ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t s0 = ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);

        t1 = h + s1 + ch + K[i] + w[i];
        t2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    out[0] = a + 0x6a09e667u;
    out[1] = b + 0xbb67ae85u;
    out[2] = c + 0x3c6ef372u;
    out[3] = d + 0xa54ff53au;
    out[4] = e + 0x510e527fu;
    out[5] = f + 0x9b05688cu;
    out[6] = g + 0x1f83d9abu;
    out[7] = h + 0x5be0cd19u;
}

/* Build the block once. The message is raw || nonce, then 0x80, zeros and the
 * 64-bit big-endian bit length. raw_len + 4 <= 55 keeps it one block. */
int md_sha_setup(md_sha_ctx *c, const uint8_t *raw, int raw_len, int use_le) {
    uint32_t total, bits;
    int i;

    if (raw_len < 0 || raw_len > MD_SHA_MAX_RAW) {
        return -1;
    }

    {
        uint8_t *b = c->bytes;

        for (i = 0; i < 64; i++) {
            *b++ = 0;
        }
    }
    for (i = 0; i < raw_len; i++) {
        c->bytes[i] = raw[i];
    }

    total = (uint32_t)raw_len + 4u;
    bits  = total << 3;

    c->bytes[total] = 0x80u;

    /* 8-byte big-endian bit count; total <= 55 so the high half is zero. */
    c->bytes[60] = (uint8_t)(bits >> 24);
    c->bytes[61] = (uint8_t)(bits >> 16);
    c->bytes[62] = (uint8_t)(bits >> 8);
    c->bytes[63] = (uint8_t)bits;

    for (i = 0; i < 16; i++) {
        c->base[i] = ((uint32_t)c->bytes[i * 4] << 24) |
                     ((uint32_t)c->bytes[i * 4 + 1] << 16) |
                     ((uint32_t)c->bytes[i * 4 + 2] << 8) |
                     (uint32_t)c->bytes[i * 4 + 3];
    }

    c->raw_len    = raw_len;
    c->use_le     = use_le != 0;
    /* Nonce bytes sit at raw_len..raw_len+3. Aligned iff raw_len % 4 == 0. */
    c->nonce_word = (raw_len & 3) ? -1 : (raw_len >> 2);
    for (i = 0; i < 8; i++) {
        c->h[i] = 0;
    }
    return 0;
}

/* Fill c->h with the digest words for one nonce. */
static void hash_words(md_sha_ctx *c, uint32_t nonce) {
    if (c->nonce_word >= 0) {
        int wi = c->nonce_word;
        uint32_t save = c->base[wi];

        c->base[wi] = c->use_le ? BSWAP32(nonce) : nonce;
        sha256_block(c->base, c->h);
        c->base[wi] = save;
    } else {
        uint8_t *p = c->bytes + c->raw_len;
        int i;

        if (c->use_le) {
            p[0] = (uint8_t)nonce;
            p[1] = (uint8_t)(nonce >> 8);
            p[2] = (uint8_t)(nonce >> 16);
            p[3] = (uint8_t)(nonce >> 24);
        } else {
            p[0] = (uint8_t)(nonce >> 24);
            p[1] = (uint8_t)(nonce >> 16);
            p[2] = (uint8_t)(nonce >> 8);
            p[3] = (uint8_t)nonce;
        }
        for (i = 0; i < 16; i++) {
            c->base[i] = ((uint32_t)c->bytes[i * 4] << 24) |
                         ((uint32_t)c->bytes[i * 4 + 1] << 16) |
                         ((uint32_t)c->bytes[i * 4 + 2] << 8) |
                         (uint32_t)c->bytes[i * 4 + 3];
        }
        sha256_block(c->base, c->h);
    }
}

void md_sha_hash(md_sha_ctx *c, uint32_t nonce, uint8_t out[32]) {
    /* Byte stores on purpose: a caller's digest buffer has no alignment
     * contract, and GCC at -O3 happily merges these into 32-bit stores. On a
     * 68000 that is an address error when the buffer lands on an odd stack
     * offset (which -mstrict-align does not always prevent). */
    volatile uint8_t *o = out;
    int i;

    hash_words(c, nonce);
    for (i = 0; i < 8; i++) {
        o[i * 4]     = (uint8_t)(c->h[i] >> 24);
        o[i * 4 + 1] = (uint8_t)(c->h[i] >> 16);
        o[i * 4 + 2] = (uint8_t)(c->h[i] >> 8);
        o[i * 4 + 3] = (uint8_t)c->h[i];
    }
}

void md_sha_format(const uint8_t d[32], char out[65]) {
    static const char HEX[] = "0123456789abcdef";
    int i;

    for (i = 0; i < 32; i++) {
        out[i * 2]     = HEX[(d[i] >> 4) & 15];
        out[i * 2 + 1] = HEX[d[i] & 15];
    }
    out[64] = '\0';
}

int md_sha_digest_ok(const uint8_t d[32], int bits) {
    int byte = 0, left;

    if (bits <= 0) {
        return 1;
    }
    if (bits > 256) {
        return 0;
    }

    left = bits;
    while (left >= 8) {
        if (d[byte++] != 0) {
            return 0;
        }
        left -= 8;
    }
    if (left) {
        uint8_t mask = (uint8_t)(0xffu << (8 - left));

        if ((d[byte] & mask) != 0) {
            return 0;
        }
    }
    return 1;
}

int md_sha_scan(md_sha_ctx *c, int bits, uint32_t start, uint32_t count,
                uint32_t *next_nonce, uint32_t *tries, uint8_t hit_digest[32]) {
    uint32_t mask0;
    uint32_t mask1 = 0;
    uint32_t i;

    /* The scan checks only the words that can contain the required zero
     * prefix; the full digest is assembled once, on a hit.
     *
     * Leading zero bits live in the *high* bits of the first digest words,
     * which is why the masks shift left rather than right. */
    if (bits <= 32) {
        mask0 = (bits <= 0) ? 0u : (0xffffffffu << (32 - bits));
    } else {
        mask0 = 0xffffffffu;
        if (bits < 64) {
            mask1 = 0xffffffffu << (64 - bits);
        }
    }

    for (i = 0; i < count; i++) {
        uint32_t nonce = start + i;

        hash_words(c, nonce);

        if ((c->h[0] & mask0) != 0 || (c->h[1] & mask1) != 0) {
            continue;
        }

        /* A hit: derive the digest and re-check the whole prefix. */
        md_sha_hash(c, nonce, hit_digest);
        if (!md_sha_digest_ok(hit_digest, bits)) {
            continue; /* cannot happen; keep the loop honest */
        }

        *next_nonce = nonce + 1u;
        *tries      = i + 1u;
        return 1;
    }

    *next_nonce = start + count;
    *tries      = count;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Known-answer self-test                                             */
/* ------------------------------------------------------------------ */

#include "sha256_md_vectors.h"

static void hex32(const uint8_t d[32], char out[65]) {
    static const char *h = "0123456789abcdef";
    int i;

    for (i = 0; i < 32; i++) {
        out[i * 2]     = h[d[i] >> 4];
        out[i * 2 + 1] = h[d[i] & 15];
    }
    out[64] = '\0';
}

static void set_why(char *why, int why_len, const char *text) {
    if (why != 0 && why_len > 0) {
        int i;

        for (i = 0; i < why_len - 1 && text[i] != '\0'; i++) {
            why[i] = text[i];
        }
        why[i] = '\0';
    }
}

static int same_hex(const char *a, const char *b) {
    int i;

    for (i = 0; i < 64; i++) {
        if (a[i] != b[i]) {
            return 0;
        }
    }
    return 1;
}

int md_sha_selftest(char *why, int why_len) {
    char got[65];
    uint8_t digest[32] __attribute__((aligned(4)));
    md_sha_ctx ctx;
    unsigned int i;

    if (why != 0 && why_len > 0) {
        why[0] = '\0';
    }

    for (i = 0; i < MD_KAT_COUNT; i++) {
        const md_kat_t *k = &MD_KATS[i];

        if (md_sha_setup(&ctx, k->raw, k->len, k->use_le) != 0) {
            set_why(why, why_len, "setup rejected a test vector");
            return (int)i + 1;
        }
        md_sha_hash(&ctx, k->nonce, digest);
        hex32(digest, got);
        if (!same_hex(got, k->digest)) {
            set_why(why, why_len, "digest mismatch");
            return (int)i + 1;
        }
    }

    /* The scan itself: the first nonce with MD_SCAN_BITS zero bits must be
     * the nonce and digest the reference found. */
    if (md_sha_setup(&ctx, MD_KATS[0].raw, MD_KATS[0].len,
                     MD_KATS[0].use_le) != 0) {
        set_why(why, why_len, "scan setup failed");
        return MD_KAT_COUNT + 1;
    }
    {
        uint32_t next = 0, tries = 0;
        uint8_t hit[32] __attribute__((aligned(4)));
        int rc = md_sha_scan(&ctx, MD_SCAN_BITS, MD_SCAN_START, 1u << 20,
                             &next, &tries, hit);

        if (!rc) {
            set_why(why, why_len, "scan found nothing in 2^20 nonces");
            return MD_KAT_COUNT + 1;
        }
        if (next - 1u != MD_SCAN_NONCE) {
            set_why(why, why_len, "scan found the wrong nonce");
            return MD_KAT_COUNT + 1;
        }
        hex32(hit, got);
        if (!same_hex(got, MD_SCAN_DIGEST)) {
            set_why(why, why_len, "scan digest mismatch");
            return MD_KAT_COUNT + 1;
        }
    }

    return 0;
}

const char *md_sha_check_name(int index) {
    if (index >= 1 && index <= MD_KAT_COUNT) {
        return MD_KATS[index - 1].name;
    }
    if (index == MD_KAT_COUNT + 1) {
        return "scan";
    }
    return "?";
}

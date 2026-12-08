/* test_host.c - host-side checks for the 3DS port's Anubis core.
 *
 *     make hosttest
 *
 * The same anubis_core.c and sha256_soft.c are compiled into the firmware, so
 * a pass here means the block construction, nonce byte order and leading-zero
 * test are right before anything touches the SHA engine.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include <stdio.h>
#include <string.h>

#include "anubis_core.h"
#include "sha256_soft.h"
#include "sha256_hw.h"

static int fails;

static void check(int cond, const char *what) {
    printf("%s %s\n", cond ? "ok  " : "FAIL", what);
    if (!cond) {
        fails++;
    }
}

static void words_to_block(const uint32_t words[16], uint8_t block[64]) {
    int i;

    for (i = 0; i < 16; i++) {
        block[i * 4] = (uint8_t)(words[i] >> 24);
        block[i * 4 + 1] = (uint8_t)(words[i] >> 16);
        block[i * 4 + 2] = (uint8_t)(words[i] >> 8);
        block[i * 4 + 3] = (uint8_t)words[i];
    }
}

static void ref_block(const uint8_t *raw, int len, uint32_t nonce, int le,
                      uint8_t block[64]) {
    uint8_t nb[4];
    uint32_t total = (uint32_t)len + 4u;
    uint64_t bits = (uint64_t)total * 8u;
    int i;

    memset(block, 0, 64);
    if (len > 0) {
        memcpy(block, raw, (size_t)len);
    }
    if (le) {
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
    for (i = 0; i < 4; i++) {
        block[len + i] = nb[i];
    }
    block[total] = 0x80u;
    for (i = 0; i < 8; i++) {
        block[63 - i] = (uint8_t)(bits >> (8 * i));
    }
}

static void test_nist(void) {
    static const uint8_t abc[] = {'a', 'b', 'c'};
    uint8_t d[32];
    char hex[65];

    sw_sha256(abc, 3, d);
    anubis_hex(d, 32, hex);
    check(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
          "NIST SHA-256(\"abc\")");

    sw_sha256("", 0, d);
    anubis_hex(d, 32, hex);
    check(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
          "NIST SHA-256(\"\")");
}

static void test_kat_table(void) {
    char why[160];
    int rc = anubis_selftest(why, sizeof why);

    check(rc == 0, "all Anubis KATs (hashlib-generated)");
    if (rc != 0) {
        printf("     failing KAT %d: %s\n", rc, why);
    }
}

static void test_placement(void) {
    int i;
    int bad = 0;

    for (i = 0; i < ANUBIS_KAT_COUNT; i++) {
        const anubis_kat_t *k = &ANUBIS_KATS[i];
        anubis_ctx ctx;
        uint32_t words[16];
        uint8_t got[64];
        uint8_t want[64];
        uint8_t digest[32];
        char got_hex[65];

        if (anubis_prepare(&ctx, k->raw, k->len) != 0) {
            printf("FAIL prepare %s\n", k->name);
            bad++;
            continue;
        }
        anubis_nonce_words(&ctx, k->nonce, words);
        words_to_block(words, got);
        ref_block(k->raw, k->len, k->nonce, ctx.use_le, want);
        if (memcmp(got, want, 64) != 0) {
            printf("FAIL block placement %s\n", k->name);
            bad++;
            continue;
        }
        sw_sha256_words(words, digest);
        anubis_hex(digest, 32, got_hex);
        if (strcmp(got_hex, k->digest) != 0) {
            printf("FAIL digest %s\n  want %s\n  got  %s\n", k->name,
                   k->digest, got_hex);
            bad++;
        }
    }
    fails += bad;
    check(bad == 0, "nonce placement + digest for every KAT length/order");
}

static void test_limits(void) {
    uint8_t raw[52];
    anubis_ctx ctx;

    memset(raw, 0x5a, sizeof raw);
    check(anubis_prepare(&ctx, raw, 51) == 0, "51-byte raw fits one block");
    check(anubis_prepare(&ctx, raw, 52) != 0, "52-byte raw is rejected");
    check(anubis_use_le(raw, 0) == 0, "empty challenge is big-endian");
    check(anubis_use_le(raw, 1) == (raw[0] >= 0x80), "last-byte endianness rule");
}

static void test_h0(void) {
    check(anubis_h0_ok(0x00000000u, 32), "h0: 32 zero bits");
    check(!anubis_h0_ok(0x00000001u, 32), "h0: 32 bits rejects 1");
    check(anubis_h0_ok(0x00ffffffu, 8), "h0: 8 bits");
    check(!anubis_h0_ok(0x01000000u, 8), "h0: 8 bits rejects bit 8");
    check(anubis_h0_ok(0x0000ffffu, 16), "h0: 16 bits");
    check(!anubis_h0_ok(0x00010000u, 16), "h0: 16 bits rejects bit 16");
}

static void test_scan(void) {
    static const uint8_t raw[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    };
    anubis_ctx ctx;
    uint32_t n;
    int found = 0;

    anubis_prepare(&ctx, raw, 32);
    for (n = 0; n < 100000u; n++) {
        uint32_t words[16];
        uint8_t digest[32];
        char hex[65];

        anubis_nonce_words(&ctx, n, words);
        sw_sha256_words(words, digest);
        if (anubis_digest_ok(digest, 8)) {
            anubis_hex(digest, 32, hex);
            check(n == 169, "first 8-bit nonce is 169");
            check(strcmp(hex, "000e0c88dc7ceb15e9c32cd995c44158a01be9c3f8c73d4522a5170df4421f7c") == 0,
                  "first 8-bit digest matches hashlib");
            found = 1;
            break;
        }
    }
    check(found, "8-bit scan finds a nonce");
}

static void test_scan_difficulties(void) {
    int bits;

    for (bits = 1; bits <= 20; bits++) {
        uint8_t raw[32];
        anubis_ctx ctx;
        uint32_t n;
        int found = 0;
        int i;

        for (i = 0; i < 32; i++) {
            raw[i] = (uint8_t)(i * 7 + bits);
        }
        if (anubis_prepare(&ctx, raw, 32) != 0) {
            check(0, "difficulty scan setup");
            continue;
        }
        for (n = 0; n < (1u << 24); n++) {
            uint32_t words[16];
            uint8_t digest[32];

            anubis_nonce_words(&ctx, n, words);
            sw_sha256_words(words, digest);
            if (anubis_digest_ok(digest, bits)) {
                if (bits <= 32 && !anubis_h0_ok(
                        (uint32_t)digest[0] << 24 | (uint32_t)digest[1] << 16 |
                            (uint32_t)digest[2] << 8 | digest[3], bits)) {
                    printf("FAIL h0 disagrees with the digest at %d bits\n", bits);
                    fails++;
                }
                found = 1;
                break;
            }
        }
        if (!found) {
            printf("FAIL no nonce at difficulty %d\n", bits);
            fails++;
        }
    }
    check(1, "scan at every difficulty 1..20");
}

static void test_hw_model(void) {
    anubis_ctx ctx;
    uint32_t words[16];
    uint8_t want[32], got[32];
    int i, bad = 0;

    check(sha3ds_hw_init(NULL, 0), "SHA engine model initialises");
    for (i = 0; i < ANUBIS_KAT_COUNT; i++) {
        const anubis_kat_t *k = &ANUBIS_KATS[i];

        anubis_prepare(&ctx, k->raw, k->len);
        anubis_nonce_words(&ctx, k->nonce, words);
        sw_sha256_words(words, want);
        sha3ds_hw_hash(words, (unsigned)(k->len + 4), got);
        if (memcmp(want, got, 32) != 0) {
            bad++;
        }
    }
    check(bad == 0, "SHA engine model matches the software core on every KAT");
}

static void test_demo_vector(void) {
    static const uint8_t raw[32] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    };
    static const char want[] =
        "00062e31d834e96a68e8095f4ffb2dc2aa07aa92ebeef233110f9b176f3a2eee";
    anubis_ctx ctx;
    uint32_t words[16];
    uint8_t digest[32];
    char got[65];

    anubis_prepare(&ctx, raw, 32);
    anubis_nonce_words(&ctx, 1206, words);
    sw_sha256_words(words, digest);
    anubis_hex(digest, 32, got);
    check(strcmp(got, want) == 0, "PS1/PS2 demo vector: nonce 1206 digest");
    check(anubis_digest_ok(digest, 12), "PS1/PS2 demo vector: 12 leading bits");
}

static void test_hex(void) {
    uint8_t out[8];
    char text[17];

    check(anubis_hex_decode("00aBcDeF", out, sizeof out) == 4,
          "hex decode accepts mixed case");
    check(out[0] == 0x00 && out[1] == 0xab && out[2] == 0xcd && out[3] == 0xef,
          "hex decode bytes");
    check(anubis_hex_decode("abc", out, sizeof out) == -1, "hex decode rejects odd");
    check(anubis_hex_decode("zz", out, sizeof out) == -1, "hex decode rejects non-hex");
    check(anubis_hex_decode("00aBcDeF", out, sizeof out) == 4, "hex decode again");
    anubis_hex(out, 4, text);
    check(strcmp(text, "00abcdef") == 0, "hex encoder is lowercase");
}

int main(void) {
    test_nist();
    test_kat_table();
    test_placement();
    test_limits();
    test_h0();
    test_hw_model();
    test_demo_vector();
    test_scan();
    test_scan_difficulties();
    test_hex();

    printf("\n%s\n", fails ? "FAILED" : "all 3DS Anubis core checks passed");
    return fails ? 1 : 0;
}

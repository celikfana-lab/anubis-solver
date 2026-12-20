/* test_host.c - portable core checks for the DM500 port.
 *
 * The target can only be trusted after the same one-block core and nonce
 * placement have been checked against hashlib on the host. This also pins the
 * PS1 port's difficulty-12 vector, which is the same challenge shape the
 * DM500 receives over TCP.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "anubis_core.h"
#include "sha256_soft.h"

static int check_kat(const anubis_kat_t *kat) {
    anubis_ctx ctx;
    uint32_t words[16];
    uint8_t digest[32];
    char got[65];

    if (anubis_prepare(&ctx, kat->raw, kat->len) != 0) {
        return 0;
    }
    anubis_nonce_words(&ctx, kat->nonce, words);
    sw_sha256_words(words, digest);
    anubis_hex(digest, 32, got);
    if (strcmp(got, kat->digest) != 0) {
        printf("KAT FAIL %s: got %s want %s\n", kat->name, got, kat->digest);
        return 0;
    }
    return 1;
}

static int check_ps1_vector(void) {
    static const char hex[] =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    static const char want[] =
        "00062e31d834e96a68e8095f4ffb2dc2aa07aa92ebeef233110f9b176f3a2eee";
    uint8_t raw[ANUBIS_MAX_RAW];
    uint8_t digest[32];
    char got[65];
    anubis_ctx ctx;
    uint32_t words[16];
    int raw_len;
    uint32_t nonce;

    raw_len = anubis_hex_decode(hex, raw, (int)sizeof raw);
    if (raw_len != 32 || anubis_prepare(&ctx, raw, raw_len) != 0) {
        puts("PS1 vector: setup failed");
        return 0;
    }
    if (!ctx.use_le) {
        puts("PS1 vector: expected little-endian nonce");
        return 0;
    }
    for (nonce = 0; nonce < 100000u; nonce++) {
        anubis_nonce_words(&ctx, nonce, words);
        sw_sha256_words(words, digest);
        if (anubis_digest_ok(digest, 12)) {
            anubis_hex(digest, 32, got);
            if (nonce != 1206u || strcmp(got, want) != 0) {
                printf("PS1 vector: found nonce %u digest %s\n", nonce, got);
                return 0;
            }
            return 1;
        }
    }
    puts("PS1 vector: no hit");
    return 0;
}

static int check_nist(void) {
    static const uint8_t abc[] = { 'a', 'b', 'c' };
    static const char want[] =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    uint8_t digest[32];
    char got[65];

    sw_sha256(abc, sizeof abc, digest);
    anubis_hex(digest, 32, got);
    if (strcmp(got, want) != 0) {
        printf("NIST abc: got %s want %s\n", got, want);
        return 0;
    }
    return 1;
}

int main(void) {
    int i, ok = 1;

    for (i = 0; i < ANUBIS_KAT_COUNT; i++) {
        ok &= check_kat(&ANUBIS_KATS[i]);
    }
    ok &= check_nist();
    ok &= check_ps1_vector();
    if (!ok) {
        return 1;
    }
    printf("dreambox core: %d KATs + NIST abc + PS1 d12 vector ok\n",
           ANUBIS_KAT_COUNT);
    return 0;
}

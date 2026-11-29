/* test_host.c - run the Mega Drive SHA-256 known answers on a normal PC.
 *
 * The point is to catch a wrong digest before it reaches a console: a solver
 * that mines forever because its hash is wrong is the failure mode this port
 * is built to avoid. `make hosttest` builds and runs this with the host cc.
 *
 * Part of anubis-solver; MIT + attribution, see LICENSE.
 */
#include <stdio.h>
#include <string.h>

#include "sha256_md.h"
#include "sha256_md_vectors.h"

static int failures;

static void check(int ok, const char *what) {
    if (ok) {
        printf("  ok    %s\n", what);
    } else {
        printf("  FAIL  %s\n", what);
        failures++;
    }
}

int main(void) {
    char why[160];
    int rc;
    int i;

    printf("sha256_md host test\n");

    for (i = 0; i < MD_KAT_COUNT; i++) {
        md_sha_ctx ctx;
        uint8_t digest[32];
        char got[65];

        if (md_sha_setup(&ctx, MD_KATS[i].raw, MD_KATS[i].len,
                         MD_KATS[i].use_le) != 0) {
            printf("  FAIL  %s (setup)\n", MD_KATS[i].name);
            failures++;
            continue;
        }
        md_sha_hash(&ctx, MD_KATS[i].nonce, digest);
        md_sha_format(digest, got);
        check(strcmp(got, MD_KATS[i].digest) == 0, MD_KATS[i].name);
    }

    /* The exact digest text Anubis wants is lowercase, 64 characters. */
    {
        uint8_t d[32];
        char out[65];

        memset(d, 0xa5, sizeof d);
        md_sha_format(d, out);
        check(strlen(out) == 64, "format length");
        check(strcmp(out,
                     "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"
                     "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5") == 0,
              "format lowercase hex");
    }

    /* Leading-zero masks, including the byte boundary and the 32-bit one. */
    {
        uint8_t d[32];

        memset(d, 0, sizeof d);
        check(md_sha_digest_ok(d, 0) == 1, "digest_ok bits=0");
        check(md_sha_digest_ok(d, 256) == 1, "digest_ok bits=256");
        d[3] = 0x01;
        check(md_sha_digest_ok(d, 31) == 1, "digest_ok bits=31");
        check(md_sha_digest_ok(d, 32) == 0, "digest_ok bits=32");
        memset(d, 0, sizeof d);
        d[0] = 0x7f;
        check(md_sha_digest_ok(d, 1) == 1, "digest_ok top bit clear");
        d[0] = 0x80;
        check(md_sha_digest_ok(d, 1) == 0, "digest_ok top bit set");
        d[0] = 0x00;
        d[1] = 0x40;
        check(md_sha_digest_ok(d, 9) == 1, "digest_ok bit 9 clear");
        check(md_sha_digest_ok(d, 10) == 0, "digest_ok bit 10 set");
    }

    rc = md_sha_selftest(why, (int)sizeof why);
    if (rc != 0) {
        printf("  FAIL  selftest check %d (%s): %s\n",
               rc, md_sha_check_name(rc), why);
        failures++;
    } else {
        printf("  ok    selftest (8 KATs + difficulty-8 scan)\n");
    }

    if (failures) {
        printf("FAILED: %d check(s)\n", failures);
        return 1;
    }
    printf("PASS\n");
    return 0;
}

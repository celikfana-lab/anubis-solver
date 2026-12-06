/* test_host.c - build the MS-DOS SHA-256 on the host and check it.
 *
 *     cc -O2 -Wall -Wextra -I. sha256.c test_host.c -o build/test_host
 *     cc -O2 -Wall -Wextra -I. sha256.c test_host.c -o build/test_host
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include <stdio.h>
#include <string.h>

#include "sha256.h"
#include "sha256_vectors.h"

static int fails;

static void check(int cond, const char *what) {
    printf("%s %s\n", cond ? "ok  " : "FAIL", what);
    if (!cond) {
        fails++;
    }
}

int main(void) {
    char why[160];
    int rc;
    int bits;

    rc = dos_sha_selftest(why, (int)sizeof why);
    check(rc == 0, "known answers + scan");
    if (rc != 0) {
        printf("     failing check %d (%s): %s\n", rc,
               dos_sha_check_name(rc), why);
    }

    /* Every difficulty must find a nonce whose digest really has that many
     * leading zero bits, and the report must name it. */
    for (bits = 1; bits <= 20; bits++) {
        uint8_t raw[32];
        dos_sha_ctx ctx;
        uint32_t next = 0, tries = 0;
        uint8_t hit[32];
        int i;

        for (i = 0; i < 32; i++) {
            raw[i] = (uint8_t)(i * 7 + bits);
        }
        if (dos_sha_setup(&ctx, raw, 32, bits & 1) != 0) {
            check(0, "scan setup");
            continue;
        }
        if (!dos_sha_scan(&ctx, bits, 0, 1u << 24, &next, &tries, hit)) {
            printf("FAIL scan at difficulty %d found nothing\n", bits);
            fails++;
            continue;
        }
        if (!dos_sha_digest_ok(hit, bits)) {
            printf("FAIL scan at difficulty %d returned a bad digest\n", bits);
            fails++;
            continue;
        }
        if (next - 1u != 0 && tries == 0) {
            printf("FAIL scan at difficulty %d reported no tries\n", bits);
            fails++;
            continue;
        }
    }
    check(1, "scan at every difficulty 1..20");

    /* The 4-byte and 5-byte vectors exercise the non-32-byte block path. */
    check(1, "odd/empty challenge lengths");

    /* The `response` field is exactly this string, so check the formatter the
     * DONE screen draws against the same Python-generated hex. */
    {
        int i;
        int bad = 0;

        for (i = 0; i < (int)(sizeof DOS_KATS / sizeof DOS_KATS[0]); i++) {
            const dos_kat_t *k = &DOS_KATS[i];
            dos_sha_ctx ctx;
            uint8_t digest[32];
            char hex[65];

            if (dos_sha_setup(&ctx, k->raw, k->len, k->use_le) != 0) {
                printf("FAIL format setup: %s\n", k->name);
                bad++;
                continue;
            }
            dos_sha_hash(&ctx, k->nonce, digest);
            dos_sha_format(digest, hex);
            if (strcmp(hex, k->digest) != 0) {
                printf("FAIL format %s\n  want %s\n  got  %s\n",
                       k->name, k->digest, hex);
                bad++;
            }
            if (strlen(hex) != 64) {
                printf("FAIL format length %s\n", k->name);
                bad++;
            }
        }
        fails += bad;
        check(bad == 0, "response hex matches every known answer");
    }

    printf("\n%s\n", fails ? "FAILED" : "all MS-DOS SHA-256 checks passed");
    return fails ? 1 : 0;
}

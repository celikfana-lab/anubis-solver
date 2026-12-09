/* test_host_mmi.c - exercise the four-lane scan logic on the host.
 *
 * The MMI instructions themselves only exist on the EE, so this file provides
 * ps2_sha4_mmi() with the scalar compression. That checks the wrapper (nonce
 * lanes, masks, hit extraction, tail fallback) against ps2_sha_scan(); the
 * assembly gets its own on-console self-test.
 *
 *     cc -O2 -Wall -Wextra -I. sha256_ps2.c sha256_ps2_mmi.c \
 *         test_host_mmi.c -o /tmp/ps2-mmi
 *     /tmp/ps2-mmi
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include <stdio.h>

#include "sha256_ps2_mmi.h"

extern void ps2_sha_block_ref_words(const uint32_t in[16], uint32_t out[8]);

/* Same contract as the assembly: out is word-major, out[word][lane]. */
void ps2_sha4_mmi(const uint32_t wvec[16][4], uint32_t out[8][4],
                  const uint32_t kvec[64][4], const uint32_t ivvec[8][4]) {
    int lane, i;

    (void)kvec;
    (void)ivvec;
    for (lane = 0; lane < 4; lane++) {
        uint32_t block[16];
        uint32_t h[8];

        for (i = 0; i < 16; i++) {
            block[i] = wvec[i][lane];
        }
        ps2_sha_block_ref_words(block, h);
        for (i = 0; i < 8; i++) {
            out[i][lane] = h[i];
        }
    }
}

int main(void) {
    char why[160];
    int rc;

    rc = ps2_mmi_selftest(why, (int)sizeof why);
    if (rc != 0) {
        printf("FAIL mmi wrapper check %d: %s\n", rc, why);
        return 1;
    }
    printf("ok   mmi wrapper matches the scalar scan\n");
    return 0;
}

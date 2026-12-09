/* main.c - the ARM9 half: the SHA engine plus a software worker on odd nonces.
 *
 * The ARM11 owns the UI. The ARM9 owns the 0x1000A000 SHA block (the window
 * 3dbrew documents and GodMode9 uses) and searches every second nonce with
 * it, falling back to the portable software core if the engine self-test
 * fails. Hits are published in AXI WRAM; the ARM11 re-verifies them with its
 * own software core before accepting one.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "anubis_core.h"
#include "sha256_hw.h"
#include "sha256_soft.h"
#include "../shared/shared.h"

int main(void) {
    anubis_shared_t *s = anubis_shared();
    uint32_t seen_seq = 0;
    char why[64];

    s->hw_ok = sha3ds_hw_init(why, sizeof why) ? 1u : 0u;
    if (!s->hw_ok) {
        unsigned i;

        for (i = 0; i + 1 < sizeof s->hw_why && why[i] != '\0'; i++) {
            s->hw_why[i] = why[i];
        }
        s->hw_why[i] = '\0';
    }
    s->hw_checked = ANUBIS_HW_MAGIC;

    for (;;) {
        anubis_ctx ctx;
        uint64_t n;
        uint32_t chunk = 0;
        bool hit = false;
        uint32_t words[16];
        uint8_t digest[32];

        if (s->magic != ANUBIS_SHARED_MAGIC || s->cmd != ANUBIS_CMD_SCAN ||
            s->seq == seen_seq) {
            continue;
        }
        seen_seq = s->seq;

        if (anubis_prepare(&ctx, (const uint8_t *)s->raw, (int)s->raw_len) != 0) {
            s->a9_state = ANUBIS_A9_DONE;
            s->ack = 1;
            continue;
        }

        s->a9_state = ANUBIS_A9_RUN;
        s->a9_attempts = 0;
        s->a9_nonce = 1;
        {
        bool hw_job = s->hw_ok && !s->a9_force_sw &&
                      (((s->raw_len + 4u) & 3u) == 0u);

        for (n = 1; n < 0x100000000ull; n++) {
            uint32_t h0 = 0;

            /* The ARM11 owns (n & a11_mask) == 0; everything else is ours.
             * With a11_mask = 7 the SHA engine gets 7/8 of the nonce space
             * instead of half, which is the point of having the engine. */
            if ((n & s->a11_mask) == 0) {
                continue;
            }

            anubis_nonce_words(&ctx, (uint32_t)n, words);
            if (hw_job) {
                sha3ds_hw_hash(words, (unsigned)(s->raw_len + 4u), digest);
            } else if (s->bits <= 32) {
                h0 = sw_sha256_words_h0(words);
            } else {
                sw_sha256_words(words, digest);
            }

            if (hw_job) {
                h0 = ((uint32_t)digest[0] << 24) | ((uint32_t)digest[1] << 16) |
                     ((uint32_t)digest[2] << 8) | digest[3];
            }

            chunk++;

            if (chunk == 4096u) {
                chunk = 0;
                s->a9_attempts += 4096u;
                s->a9_nonce = (uint32_t)n;
                if (s->stop || s->found || s->cmd != ANUBIS_CMD_SCAN ||
                    s->seq != seen_seq) {
                    break;
                }
            }

            if (s->bits <= 32 ? anubis_h0_ok(h0, (int)s->bits)
                              : anubis_digest_ok(digest, (int)s->bits)) {
                /* Re-hash with the portable core: the engine is an
                 * accelerator, and a hit is only a candidate until the
                 * reference agrees. */
                sw_sha256_words(words, digest);
                if (anubis_digest_ok(digest, (int)s->bits)) {
                    memcpy((void *)s->a9_digest, digest, 32);
                    s->a9_nonce = (uint32_t)n;
                    s->found_by = 9;
                    s->found_nonce = (uint32_t)n;
                    s->found = 1;
                    s->stop = 1;
                    s->a9_state = ANUBIS_A9_FOUND;
                    hit = true;
                    break;
                }
            }
        }

        }
        if (!hit && s->a9_state == ANUBIS_A9_RUN) {
            s->a9_state = ANUBIS_A9_DONE;
        }
        s->ack = 1;
    }
}

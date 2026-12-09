/* sha256_ps2_mmi.h - four-lane SHA-256 on the EE's MMI unit.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#include "sha256_ps2.h"

/* Same contract as ps2_sha_scan(), but hashes four nonces per MMI pass.
 * Falls back to the scalar scan when the challenge is not word-aligned. */
int ps2_sha_scan_mmi(ps2_sha_ctx *c, int bits, uint32_t start, uint32_t count,
                     uint32_t *next_nonce, uint32_t *tries,
                     uint8_t hit_digest[32]);

/* Compare the MMI path with the scalar core on deterministic challenges.
 * 0 on pass; on failure returns the 1-based check number and writes why. */
int ps2_mmi_selftest(char *why, int why_len);

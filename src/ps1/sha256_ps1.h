/* sha256_ps1.h - one-block SHA-256 for the Anubis `sha256` challenge.
 *
 * Anubis' WebAssembly sha256 challenge hashes
 *
 *     raw_challenge || uint32_nonce          (4-byte nonce, LE or BE)
 *
 * where raw_challenge is at most 51 bytes (normally exactly 32), so the
 * message is always 55 bytes or less and the whole hash is a single
 * compression. `ps1_sha_setup()` builds that one block once; the scan then
 * only patches the nonce word and runs the 64 rounds.
 *
 * This file is plain C with no SDK dependencies, so the same implementation
 * runs on the PS1 and in the host test.
 *
 * Part of anubis-solver; MIT + attribution, see LICENSE.
 */
#pragma once

#include <stdint.h>

/* Largest raw challenge that still fits in one block (55-byte message). */
#define PS1_SHA_MAX_RAW 51

typedef struct {
    uint32_t base[16];  /* the 64-byte block as big-endian words, nonce = 0 */
    uint8_t  bytes[64]; /* the same block, for a nonce that is not 4-aligned */
    int      raw_len;
    int      use_le;    /* Anubis: LE when raw[len-1] >= 0x80 */
    int      nonce_word;/* word index holding the nonce, -1 if unaligned */
    uint32_t h[8];      /* scratch output of the last compression */
} ps1_sha_ctx;

/* 0 ok, -1 the challenge does not fit one block. */
int ps1_sha_setup(ps1_sha_ctx *c, const uint8_t *raw, int raw_len, int use_le);

/* Hash one nonce and write the 32-byte digest. */
void ps1_sha_hash(ps1_sha_ctx *c, uint32_t nonce, uint8_t out[32]);

/* Scan `count` nonces starting at `start`. On a hit returns 1 and fills
 * next_nonce (the winning nonce + 1), tries, and hit_digest. Otherwise 0 and
 * next_nonce = start + count, and hit_digest is untouched.
 *
 * Only the first word(s) needed for `bits` are checked; the full digest is
 * derived only for a hit.
 */
int ps1_sha_scan(ps1_sha_ctx *c, int bits, uint32_t start, uint32_t count,
                 uint32_t *next_nonce, uint32_t *tries, uint8_t hit_digest[32]);

/* Lowercase hex of a digest: 64 characters plus a terminator. This is the
 * exact text the Anubis `response` field wants, so it is tested on the host. */
void ps1_sha_format(const uint8_t digest[32], char out[65]);

/* True when the 32-byte digest starts with `bits` zero bits. */
int ps1_sha_digest_ok(const uint8_t digest[32], int bits);

/* Known-answer + scan self-test. Returns 0 on pass; on failure returns the
 * 1-based index of the failing check and writes a reason into why. */
int ps1_sha_selftest(char *why, int why_len);

/* Name of the failing check (for the UI). */
const char *ps1_sha_check_name(int index);

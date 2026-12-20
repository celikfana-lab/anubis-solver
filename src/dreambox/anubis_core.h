/* anubis_core.h - Anubis `sha256` block builder and digest checks.
 *
 * Anubis' WASM sha256 challenge hashes raw_challenge || uint32_nonce, where
 * raw_challenge is normally 32 bytes. The nonce is little-endian when the last
 * raw challenge byte is >= 0x80, big-endian otherwise. With a 32-byte
 * challenge the message is 36 bytes, so the whole hash is one 64-byte SHA-256
 * block and the padding never changes during a search.
 *
 * This part is plain C and has no ESP-IDF dependency, so test_host.c runs it
 * on a PC with the same source the firmware uses.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "anubis_config.h"

typedef struct {
    const char *name;
    uint8_t raw[ANUBIS_MAX_RAW];
    int len;
    int use_le;
    uint32_t nonce;
    const char *digest;
} anubis_kat_t;

typedef struct {
    uint8_t raw[ANUBIS_MAX_RAW];
    int raw_len;
    int use_le;

    /* The complete one-block message, nonce bytes zeroed. */
    uint8_t block[64];

    /* The same block as 16 big-endian words, still nonce zeroed. */
    uint32_t base[16];

    /* Where each of the four nonce bytes lands. */
    int nonce_word[4];
    int nonce_shift[4];
    int nonce_words[2];
    int nonce_word_count;
} anubis_ctx;

/* Build the fixed block and the nonce placement. Returns 0, or -1 when the
 * raw challenge is longer than ANUBIS_MAX_RAW. */
int anubis_prepare(anubis_ctx *ctx, const uint8_t *raw, int raw_len);

/* True when Anubis' nonce byte order is little-endian. */
bool anubis_use_le(const uint8_t *raw, int raw_len);

/* Fill the four nonce bytes in Anubis order. */
void anubis_nonce_bytes(const anubis_ctx *ctx, uint32_t nonce, uint8_t nb[4]);

/* Copy base and patch the nonce, yielding the 16 words fed to SHA-256. */
void anubis_nonce_words(const anubis_ctx *ctx, uint32_t nonce, uint32_t words[16]);

/* True when the 32-byte digest starts with `bits` zero bits. */
bool anubis_digest_ok(const uint8_t digest[32], int bits);

/* Fast check for bits <= 32: H0 is the first four digest bytes in display
 * order, so its high bits are the first digest bits. */
bool anubis_h0_ok(uint32_t h0, int bits);

/* Lowercase hex; out must hold 2*len+1 bytes. */
void anubis_hex(const uint8_t *data, int len, char *out);

/* Parse a hex string. Returns the number of bytes, or -1 on bad input. */
int anubis_hex_decode(const char *hex, uint8_t *out, int max);

/* Software known-answer test over every core KAT. Returns 0 on pass, or the
 * 1-based failing check; `why` gets a short reason. */
int anubis_selftest(char *why, size_t why_len);

extern const anubis_kat_t ANUBIS_KATS[];
extern const int ANUBIS_KAT_COUNT;

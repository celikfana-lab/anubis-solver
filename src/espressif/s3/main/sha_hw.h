/* sha_hw.h - ESP32-S3 SHA accelerator driver for the Anubis scan.
 *
 * The engine is at 0x6003_B000 (TRM chapter 18). SHA-256 is mode 2; the
 * message is 16 big-endian words written to SHA_M_0..15, the digest is read
 * from SHA_H_0..7. Typical SHA mode is used because each nonce is a new
 * 64-byte message and a DMA descriptor per nonce costs more than the hash.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Enable the clock/reset and run the hardware known-answer test. Returns
 * false when the engine does not answer correctly; the caller should then use
 * the software path. `why` gets a short reason. */
bool sha_hw_init(char *why, size_t why_len);

bool sha_hw_ready(void);

/* Diagnostic string for CAPS/SHADBG: clock/reset/mode/busy plus the raw H
 * words and expected digest for the 32-byte BE vector. */
void sha_hw_debug(char *out, size_t n);

/* Load all 16 words, start a fresh SHA-256 block and read all 8 digest words.
 * Returns false on a busy timeout. */
bool sha_hw_hash(const uint32_t words[16], uint32_t h[8]);

/* The same, but only H0 is read. H1..H7 remain available until the next
 * start; use sha_hw_read_digest() immediately after a candidate H0. */
bool sha_hw_hash_h0(const uint32_t words[16], uint32_t *h0);

/* Read SHA_H_0..7 after the engine has gone idle. */
void sha_hw_read_digest(uint32_t h[8]);

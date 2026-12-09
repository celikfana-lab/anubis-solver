/* sha256_soft.h - portable one-block SHA-256 reference for the ESP32-S3 port.
 *
 * The hardware accelerator is the fast path; this is the fallback and the
 * host-side reference used by the known-answer tests. The block shape is the
 * same one the SHA engine consumes: 16 big-endian words.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

/* Compress one 64-byte block from 16 big-endian words into `h`. `h` is the
 * running state (the IV for a fresh message) and is added to, as in FIPS
 * 180-4. */
void sw_sha256_words(const uint32_t words[16], uint8_t out[32]);

/* One compression, returning H0 only. This is the hot path's leading-zero
 * word: for Anubis' 32-byte challenge + 4-byte nonce the whole message is
 * one block, so the first digest word decides a difficulty <= 32 hit without
 * serialising 32 bytes. */
uint32_t sw_sha256_words_h0(const uint32_t words[16]);

/* Raw compression with a caller-supplied state, useful for tests. */
void sw_sha256_block(uint32_t h[8], const uint8_t block[64]);

/* General SHA-256 over an arbitrary byte string, for NIST known answers. */
void sw_sha256(const void *data, size_t len, uint8_t out[32]);

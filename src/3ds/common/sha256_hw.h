/* sha256_hw.h - the 3DS SHA-256 engine, seen from the ARM11.
 *
 * 3dbrew calls this block "SHA" and documents SHA_CNT, SHA_BLKCNT, SHA_HASH
 * and SHA_FIFO at 0x1000A000 on the ARM9. The ARM11 has the same block
 * mapped through IO_COMMON (0x10101000) with its FIFO in the CDMA window
 * (0x10301000); libn3ds/open_agb_firm use both views. This driver only ever
 * touches the ARM11 view.
 *
 * The engine is a byte-stream hasher: SHA_CNT bit 0 starts it, bit 1 asks for
 * the final round (padding), bit 3 selects big-endian digest output. The
 * message bytes are written to the FIFO in order. The ARM11 can therefore
 * hash the 36-byte Anubis message exactly, with no padding assembled in
 * software.
 *
 * On the host build (ANUBIS_3DS_HOSTTEST) the same API is backed by the
 * portable software core, so the solver's block construction and digest
 * checks run before a console is involved.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

/* Runs a known-answer test against the software core. Returns true when the
 * engine exists and agrees; the reason is copied to `why` on failure. */
bool sha3ds_hw_init(char *why, unsigned why_len);

/* True after a successful sha3ds_hw_init(). */
bool sha3ds_hw_ready(void);

/* Hash `bytes` bytes (a multiple of 4) from big-endian message words. */
void sha3ds_hw_hash(const uint32_t *words, unsigned bytes, uint8_t out[32]);

/* The engine's busy/ready bit, for the UI. */
bool sha3ds_hw_busy(void);

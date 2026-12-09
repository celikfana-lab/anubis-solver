/* anubis_config.h - build-wide defaults for the bare-metal 3DS port.
 *
 * The 3DS port is a FIRM, not a 3DSX: it owns the ARM9 and the ARM11, talks
 * to the SHA engine directly and draws on the LCD through the PDC. Nothing
 * here depends on libctru or on a running 3DS OS.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#define ANUBIS_VERSION "1.0.0"

/* Longest raw challenge the core will accept. Anubis' wasm sha256 challenge
 * is normally 32 bytes (the 64 hex characters of `random_data` decoded), and
 * raw_len + 4 must stay inside one 64-byte SHA-256 block. 51 is the largest
 * raw length that still leaves room for the 4 nonce bytes and the 0x80 pad
 * byte. */
#define ANUBIS_MAX_RAW 51

/* anubis_config.h - DM500 port defaults.
 *
 * Same one-block Anubis message shape as the other ports: a 32-byte raw
 * challenge (up to 51 bytes) plus a little- or big-endian uint32 nonce.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#define ANUBIS_VERSION "1.0.0"

/* The DM500 is a Linux 2.6.9 / glibc 2.3 userland. It has no libgcc or
 * package manager in this build, so everything is static and freestanding. */
#define ANUBIS_MAX_RAW 51
#define ANUBIS_MAX_BITS 32

/* TCP line protocol, one client at a time. Same command shape as the ESP32-S3
 * port, so the existing Python tooling and muscle memory carry over. */
#define ANUBIS_TCP_PORT 8765

/* UI and protocol refresh. The solver batches nonces between polls so STOP,
 * STATUS and the progress bar stay responsive while the PPC 405 is busy. */
#define ANUBIS_SCAN_BATCH 1024
#define ANUBIS_UI_MS 250
#define ANUBIS_PROGRESS_MS 1000

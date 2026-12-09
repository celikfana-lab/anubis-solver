/* iop_sha256.h - the job/result packets the EE and the IOP module exchange.
 *
 * The IOP is the EE's second CPU: an R3000A at 33.8688 MHz, the same core as
 * the PlayStation 1, with 2 MB of its own RAM. It cannot see EE memory, so the
 * two sides talk in small SIF command packets: the EE sends one job (challenge,
 * nonce range), the IOP answers with one result (hit, nonce, digest).
 *
 * Keep both structures under 96 bytes: a SIF command packet is 128 bytes with
 * a 32-byte header, and the payload is copied into that buffer.
 *
 * Plain C types only - this header is compiled by both toolchains, and the IOP
 * SDK has no <stdint.h> in its common tree.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

/* User command ids: the high bit marks them as user commands, not SIFCMD's. */
#define IOP_SHA_CMD_JOB 0x80000001u
#define IOP_SHA_CMD_RES 0x80000002u

/* Same limit as the one-block core: 51 raw bytes plus the 4-byte nonce. */
#define IOP_SHA_MAX_RAW 51

typedef struct {
    unsigned int  len;      /* raw challenge bytes */
    unsigned int  le;       /* nonce is little-endian */
    unsigned int  bits;     /* difficulty */
    unsigned int  start;    /* first nonce */
    unsigned int  count;    /* how many to try */
    unsigned char raw[IOP_SHA_MAX_RAW + 1];
} iop_sha_job_t;

typedef struct {
    unsigned int  done;     /* the scan finished */
    unsigned int  hit;      /* it found one */
    unsigned int  nonce;    /* the winning nonce (valid when hit) */
    unsigned int  tries;    /* nonces tried */
    unsigned char digest[32];
} iop_sha_res_t;

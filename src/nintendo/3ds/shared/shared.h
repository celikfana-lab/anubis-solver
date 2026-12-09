/* shared.h - the ARM9 <-> ARM11 mailbox for the 3DS port.
 *
 * The two CPUs are started independently by the FIRM loader, so they meet in
 * AXI WRAM at 0x1FFFF000. Both sides map that page uncached/device; there is
 * no PXI here and no interrupt, just a small volatile struct and polling. The
 * ARM11 owns the job; the ARM9 searches odd nonces while the ARM11 searches
 * even ones, so neither needs to allocate ranges.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#include <stdint.h>

#define ANUBIS_SHARED_ADDR 0x1FFFF000u
#define ANUBIS_SHARED_MAGIC 0x414E5542u /* "ANUB" */
#define ANUBIS_HW_MAGIC 0xA5A5A5A5u

/* Commands written by the ARM11. */
#define ANUBIS_CMD_IDLE 0u
#define ANUBIS_CMD_SCAN 1u
#define ANUBIS_CMD_STOP 2u

/* ARM9 state. */
#define ANUBIS_A9_IDLE   0u
#define ANUBIS_A9_RUN    1u
#define ANUBIS_A9_FOUND  2u
#define ANUBIS_A9_DONE   3u

typedef struct {
    volatile uint32_t magic;

    /* Written once by the ARM9 after its SHA-engine self-test. The ARM11
     * reads it before the first job and keeps its own copy. */
    volatile uint32_t hw_checked;
    volatile uint32_t hw_ok;
    volatile char hw_why[64];

    volatile uint32_t cmd;
    volatile uint32_t stop;
    volatile uint32_t seq;

    volatile uint32_t raw_len;
    volatile uint32_t bits;
    volatile uint32_t use_le;
    volatile uint8_t  raw[64];

    volatile uint32_t a9_state;
    volatile uint32_t a9_force_sw;
    /* ARM11 takes nonces where (n & a11_mask) == 0; ARM9 takes the rest.
     * 1 = even split, 7 = the engine takes 7/8 of the space. */
    volatile uint32_t a11_mask;
    volatile uint32_t a9_attempts;
    volatile uint32_t a11_attempts;
    volatile uint32_t a9_nonce;
    volatile uint8_t  a9_digest[32];

    /* Set by whichever side finds a candidate. The ARM11 always re-hashes a
     * candidate with the software core before it accepts it. */
    volatile uint32_t found;
    volatile uint32_t found_by;  /* 9 or 11 */
    volatile uint32_t found_nonce;
    volatile uint8_t  found_digest[32];

    volatile uint32_t ack;
} anubis_shared_t;

static inline anubis_shared_t *anubis_shared(void) {
    return (anubis_shared_t *)ANUBIS_SHARED_ADDR;
}

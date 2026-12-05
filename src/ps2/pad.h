/* pad.h - controller polling for the PS2 Anubis solver.
 *
 * libpad (PADMAN/SIO2MAN on the IOP) gives us a DMA buffer per port. This
 * wrapper turns the active-low button word into held/pressed/released edges,
 * merges both controller ports, and exposes the DualShock sticks. The solver
 * polls it between hash chunks; no interrupts of our own.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#include <stdint.h>

typedef struct {
    uint16_t held;     /* buttons down now, active high (PAD_* bits) */
    uint16_t pressed;  /* went down since the last poll */
    uint16_t released; /* went up since the last poll */
    int      present;
    int      ready;    /* 1 when buttons/axes decoded; 0 while configuring */
    int      type;     /* padInfoMode(PAD_MODECURID), 0 when absent */
    int      port;     /* 0 or 1 */
    int      analog;   /* 1 when the pad reports stick coordinates */
    uint8_t  ls_x;     /* left stick, 0..255, 128 centred */
    uint8_t  ls_y;
    uint8_t  rs_x;     /* right stick, same range */
    uint8_t  rs_y;
} ps2_pad_t;

/* 0 on success; -1 when the IOP modules or the port could not be opened. */
int ps2_pad_init(void);
void ps2_pad_poll(ps2_pad_t *p);

/* "DIGITAL", "DUALSHOCK", ... for the status line. */
const char *ps2_pad_type_name(int type);

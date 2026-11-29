/* pad.h - controller polling for the PS1 Anubis solver.
 *
 * The BIOS pad driver fills two 34-byte buffers on every vblank; this wrapper
 * turns the active-low button word into held/pressed/released edges and picks
 * whichever port has a pad. No interrupts of our own and no SPI driver: the
 * solver's main loop reads the buffers between hash chunks.
 *
 * Part of anubis-solver; MIT + attribution, see LICENSE.
 */
#pragma once

#include <stdint.h>

typedef struct {
    uint16_t held;     /* buttons down now, active high (PAD_* bits) */
    uint16_t pressed;  /* went down since the last poll */
    uint16_t released; /* went up since the last poll */
    int      present;
    int      ready;    /* 1 when buttons/axes decoded; 0 while configuring */
    int      type;     /* PadTypeID of the active pad, 0 when absent */
    int      port;     /* 0 or 1 */
    int      analog;   /* 1 when the pad reports stick coordinates */
    uint8_t  ls_x;     /* left stick, 0..255, 128 centred */
    uint8_t  ls_y;
    uint8_t  rs_x;     /* right stick, same range */
    uint8_t  rs_y;
} ps1_pad_t;

extern volatile uint8_t ps1_trace[48];
extern volatile int ps1_trace_n;

void ps1_pad_init(void);
void ps1_pad_poll(ps1_pad_t *p);

/* "DIGITAL", "ANALOG", ... for the status line. */
const char *ps1_pad_type_name(int type);

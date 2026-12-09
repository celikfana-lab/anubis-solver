/* pad.c - controller polling for the PS2 Anubis solver.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include "pad.h"

#include <kernel.h>
#include <libpad.h>
#include <loadfile.h>
#include <sifrpc.h>

static char pad_buf[2][256] __attribute__((aligned(64)));
static int  opened[2];
static int  port_ok[2];
static uint16_t last_held[2];
static int pad_type[2];

int ps2_pad_init(void) {
    int i;

    SifInitRpc(0);

    if (SifLoadModule("rom0:SIO2MAN", 0, NULL) < 0) {
        return -1;
    }
    if (SifLoadModule("rom0:PADMAN", 0, NULL) < 0) {
        return -1;
    }

    padInit(0);

    for (i = 0; i < 2; i++) {
        opened[i]  = padPortOpen(i, 0, pad_buf[i]) != 0;
        port_ok[i] = 0;
        last_held[i] = 0;
        pad_type[i] = 0;
    }
    return opened[0] || opened[1] ? 0 : -1;
}

void ps2_pad_poll(ps2_pad_t *p) {
    int port;

    p->held     = 0;
    p->pressed  = 0;
    p->released = 0;
    p->present  = 0;
    p->ready    = 0;
    p->analog   = 0;
    p->port     = 0;
    p->type     = 0;

    for (port = 0; port < 2; port++) {
        struct padButtonStatus b;
        uint16_t held;
        int state;
        int type;

        if (!opened[port]) {
            continue;
        }
        state = padGetState(port, 0);
        if (state != PAD_STATE_STABLE && state != PAD_STATE_FINDCTP1) {
            port_ok[port] = 0;
            continue;
        }
        if (padRead(port, 0, &b) == 0) {
            continue;
        }

        held = (uint16_t)~b.btns;

        /* A pad that just appeared has no meaningful edge history. */
        if (!port_ok[port]) {
            last_held[port] = held;
            port_ok[port]   = 1;
            pad_type[port]  = 0;
        }

        p->held     |= held;
        p->pressed  |= (uint16_t)(held & ~last_held[port]);
        p->released |= (uint16_t)(~held & last_held[port]);
        last_held[port] = held;

        if (!p->present) {
            p->present = 1;
            p->ready   = 1;
            p->port    = port;
        }

        if (pad_type[port] == 0) {
            pad_type[port] = padInfoMode(port, 0, PAD_MODECURID, 0);
        }
        type = pad_type[port];
        if (type > 0) {
            p->type = type;
        }
        if (type == PAD_TYPE_DUALSHOCK || type == PAD_TYPE_ANALOG) {
            p->analog = 1;
            p->ls_x   = b.ljoy_h;
            p->ls_y   = b.ljoy_v;
            p->rs_x   = b.rjoy_h;
            p->rs_y   = b.rjoy_v;
        }
    }
}

const char *ps2_pad_type_name(int type) {
    switch (type) {
    case PAD_TYPE_DIGITAL:    return "DIGITAL";
    case PAD_TYPE_ANALOG:     return "ANALOG";
    case PAD_TYPE_DUALSHOCK:  return "DUALSHOCK";
    case PAD_TYPE_JOGCON:     return "JOGCON";
    case PAD_TYPE_NAMCOGUN:   return "NAMCO GUN";
    case PAD_TYPE_KONAMIGUN:  return "KONAMI GUN";
    case PAD_TYPE_NEJICON:    return "NEJICON";
    case PAD_TYPE_EX_JOGCON:  return "EX JOGCON";
    case PAD_TYPE_EX_TSURICON: return "TSURICON";
    default:                  return "PAD";
    }
}

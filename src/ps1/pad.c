/* pad.c - controller polling for the PS1 Anubis solver.
 *
 * The solver needs the analog sticks, and the BIOS pad driver cannot ask for
 * them: a DualShock stays in digital mode until the console sends the
 * config-mode and set-analog commands, which the BIOS driver has no way to
 * send. So this uses the SPI driver (spi_pad.c) directly and does the
 * handshake itself:
 *
 *   1. poll until a pad answers as DIGITAL;
 *   2. send CONFIG_MODE(1) then READ - a pad that supports config answers as
 *      CONFIG_MODE, and that reply is the confirmation it is really a
 *      DualShock in digital mode;
 *   3. send CONFIG_MODE(1), SET_ANALOG(1, 2), INIT_PRESSURE, REQUEST_CONFIG,
 *      RESPONSE_CONFIG, CONFIG_MODE(0) - after which it reports type 0x73 with
 *      the stick axes.
 *
 * A plain digital pad never answers step 2's READ as CONFIG_MODE, so it is
 * left alone after three tries. The counters reset whenever a pad stops
 * answering as a digital pad, which is what unplugging a pad looks like.
 *
 * Part of anubis-solver; MIT + attribution, see LICENSE.
 */
#include "pad.h"
#include "spi_pad.h"

#include <psxpad.h>
#include <string.h>

#define PORTS 2

static uint8_t  reply[PORTS][SPI_PAD_BUFF_LEN];   /* last usable reply only */
static volatile int reply_len[PORTS];
static uint32_t reply_at[PORTS];         /* driver tick of the last usable reply */
static uint32_t config_at[PORTS];        /* driver tick of the last config reply */
static uint32_t try_at[PORTS];           /* driver tick of the last attempt */
static uint32_t seq_at[PORTS];
static uint32_t analog_at[PORTS];        /* last reply that carried stick axes */
static uint8_t  tries[PORTS];            /* attempts since the last analog reply */
static int      seq_pos[PORTS];          /* 0 idle, else next stage + 1 */
static int      seq_var[PORTS];          /* which sequence is in flight */

/* The driver ticks at 250 Hz. */
#define TPS            250
#define STALE_TICKS    (TPS / 4)    /* 250 ms without a reply = unplugged */
#define RETRY_TICKS    (TPS * 2 / 5)/* offer analog mode every 0.4 s */
#define SLOW_TICKS     (TPS * 10)   /* ... then every 10 s, but forever */
#define SEQ_GAP        (TPS / 20)   /* 50 ms between stages (~a frame) */
#define SEQ_TIMEOUT    (TPS * 2)    /* give up on a silent pad after 2 s */
#define SLOW_AFTER     8
#define STICKY_TICKS   TPS   /* remember "this pad has sticks" for 1 s */

/* Two ways to ask for analog mode, alternated until one sticks:
 *
 *  0: the sequence PSn00bSDK's own driver uses (indev/psxpad, TurnOnAnalog):
 *     enter config, analog on, leave config. What a DualShock 1 wants.
 *  1: the same plus the DualShock 2 pressure handshake (0x4f/0x41/0xf3),
 *     which some pads and emulators insist on.
 *
 * The stages are paced one frame apart and the port is *not polled* in
 * between: that is exactly what the canonical driver does (it deselects the
 * port and waits a VSync), and polling mid-sequence drops a real pad out of
 * config mode. */
static const uint8_t SEQ_CMD[2][6] = {
    { PAD_CMD_CONFIG_MODE, PAD_CMD_SET_ANALOG, PAD_CMD_CONFIG_MODE, 0, 0, 0 },
    { PAD_CMD_CONFIG_MODE, PAD_CMD_SET_ANALOG, PAD_CMD_INIT_PRESSURE,
      PAD_CMD_REQUEST_CONFIG, PAD_CMD_RESPONSE_CONFIG, PAD_CMD_CONFIG_MODE },
};
static const uint8_t SEQ_A1[2][6] = {
    { 0x01, 0x01, 0x00, 0, 0, 0 },
    { 0x01, 0x01, 0x00, 0x00, 0xff, 0x00 },
};
static const uint8_t SEQ_A2[2][6] = {
    { 0x00, 0x02, 0x00, 0, 0, 0 },
    { 0x00, 0x02, 0x00, 0x01, 0xff, 0x00 },
};
static const uint8_t SEQ_LEN[2] = { 3, 6 };

static const char *const PAD_TYPE_NAMES[] = {
    "?", "MOUSE", "NEGCON", "GUN", "DIGITAL", "ANALOG STICK",
    "GUNCON", "ANALOG", "MULTITAP", "?", "?", "?", "?", "?",
    "JOGCON", "CONFIG",
};

/* ------------------------------------------------------------------ */
/* Analog-mode handshake                                               */
/* ------------------------------------------------------------------ */

static void seq_finish(uint32_t port, uint32_t now) {
    seq_pos[port] = 0;
    try_at[port]  = now;
    spi_pad_set_paused(port, 0);
}

/* One paced stage per call. Called from the frame loop (polls are paused, so
 * there is nothing else to hang the timing on) and whenever the pad answers
 * in config mode. */
static void handshake_step(uint32_t port) {
    uint32_t now = spi_pad_ticks();

    if (seq_pos[port] == 0) {
        return;
    }
    if ((uint32_t)(now - seq_at[port]) < SEQ_GAP) {
        return;
    }
    if ((uint32_t)(now - seq_at[port]) > SEQ_TIMEOUT) {
        seq_finish(port, now);   /* the pad stopped answering */
        return;
    }
    if (seq_pos[port] > SEQ_LEN[seq_var[port]]) {
        seq_finish(port, now);   /* every stage sent */
        return;
    }

    spi_pad_send(port, SEQ_CMD[seq_var[port]][seq_pos[port] - 1],
                 SEQ_A1[seq_var[port]][seq_pos[port] - 1],
                 SEQ_A2[seq_var[port]][seq_pos[port] - 1], 0);
    seq_pos[port]++;
    seq_at[port] = now;
}

/* Every automatic poll lands here. */
static void poll_cb(uint32_t port, const volatile uint8_t *buff, size_t len) {
    uint32_t now = spi_pad_ticks();
    int type;

    if (port >= PORTS) {
        return;
    }
    if (len > SPI_PAD_BUFF_LEN) {
        len = SPI_PAD_BUFF_LEN;
    }
    if (!len) {
        return;
    }

    type = buff[0] >> 4;

    if (type == PAD_ID_CONFIG_MODE) {
        /* Remember that something is there, but never overwrite the last
         * usable reply: a config-mode answer must not make a working pad
         * vanish. */
        config_at[port] = now;
        if (seq_pos[port] == 0) {
            seq_pos[port] = 2;   /* already in config mode: analog comes next */
            seq_var[port] = (int)(tries[port] & 1);
            seq_at[port]  = now;
            spi_pad_set_paused(port, 1);
        }
        return;
    }

    if (type != PAD_ID_DIGITAL && type != PAD_ID_ANALOG_STICK &&
        type != PAD_ID_ANALOG) {
        return;
    }
    if (buff[1] != 0x5a && buff[1] != 0x00) {
        return;
    }

    memcpy(reply[port], (void *)buff, len);
    reply_len[port] = (int)len;
    reply_at[port]  = now;

    if (type == PAD_ID_ANALOG || type == PAD_ID_ANALOG_STICK) {
        tries[port]     = 0;
        analog_at[port] = now;
        if (seq_pos[port] != 0) {
            seq_finish(port, now);
        }
        return;
    }

    /* Some pads (and DuckStation) answer DIGITAL on the poll right after an
     * ANALOG one. Treating that as "no sticks" makes the status line flap, so
     * once a pad has reported axes, ignore digital replies for a second. */
    if ((uint32_t)(now - analog_at[port]) < STICKY_TICKS) {
        return;
    }

    /* Digital: offer analog mode now and then, forever. The counter only
     * decides how often, never whether. */
    if (seq_pos[port] == 0) {
        uint32_t wait = (tries[port] >= SLOW_AFTER) ? SLOW_TICKS : RETRY_TICKS;

        if ((uint32_t)(now - try_at[port]) >= wait) {
            if (tries[port] < 200) {
                tries[port]++;
            }
            seq_var[port] = (int)((tries[port] - 1) & 1);
            seq_pos[port] = 1;
            seq_at[port]  = now;
            spi_pad_set_paused(port, 1);
        }
    }
}

void ps1_pad_init(void) {
    spi_pad_init(&poll_cb);
}

void ps1_pad_poll(ps1_pad_t *p) {
    uint16_t old = p->held;
    uint16_t now = 0;
    uint32_t tick = spi_pad_ticks();
    int port;

    p->present = 0;
    p->ready   = 0;
    p->type    = 0;
    p->port    = 0;
    p->analog  = 0;
    p->ls_x    = 128;
    p->ls_y    = 128;
    p->rs_x    = 128;
    p->rs_y    = 128;

    for (port = 0; port < PORTS; port++) {
        const uint8_t *b;
        int len;
        int type;

        len = reply_len[port];

        /* A pad that only ever answers in config mode is present but not
         * usable yet: say so, rather than "no controller". */
        if (len < 4 || (uint32_t)(tick - reply_at[port]) > STALE_TICKS) {
            if ((uint32_t)(tick - config_at[port]) <= STALE_TICKS) {
                p->present = 1;
                p->type    = PAD_ID_CONFIG_MODE;
                p->port    = port;
                break;
            }
            continue;
        }

        b    = reply[port];
        type = b[0] >> 4;

        if (type != PAD_ID_DIGITAL && type != PAD_ID_ANALOG_STICK &&
            type != PAD_ID_ANALOG) {
            continue;
        }

        now        = (uint16_t)(~(uint16_t)(b[2] | (b[3] << 8)) & 0xffffu);
        p->present = 1;
        p->ready   = 1;
        p->type    = type;
        p->port    = port;

        if ((type == PAD_ID_ANALOG_STICK || type == PAD_ID_ANALOG) &&
            len >= 8) {
            p->analog = 1;
            p->rs_x   = b[4];
            p->rs_y   = b[5];
            p->ls_x   = b[6];
            p->ls_y   = b[7];
        }
        break;
    }

    /* Drive a handshake that is in flight: polls are paused for that port, so
     * this frame loop is what paces it. */
    for (port = 0; port < PORTS; port++) {
        handshake_step((uint32_t)port);
    }

    p->held     = now;
    p->pressed  = (uint16_t)(now & ~old);
    p->released = (uint16_t)(old & ~now);
}

const char *ps1_pad_type_name(int type) {
    if (type < 0 || type > 15) {
        return "?";
    }
    return PAD_TYPE_NAMES[type];
}

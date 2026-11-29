/* spi_pad.c - asynchronous SPI controller driver for the PS1 solver.
 *
 * Adapted from PSn00bSDK's controller polling example
 * (share/psn00bsdk/examples/io/pads/spi.c, (C) 2021 spicyjpeg, MPL-2.0).
 *
 * How it works: timer 2 fires at a fixed rate. On each tick the driver sends
 * the first byte of the next request (or an ordinary pad poll if the queue is
 * empty), and the SPI /ACK interrupt keeps feeding the following bytes while
 * the controller pulls /ACK low. The completed response is handed to the
 * request's callback on the next tick.
 *
 * The request queue is a fixed ring of static slots instead of malloc(): the
 * solver queues at most six commands at once (the DualShock analog-mode
 * handshake) and never needs heap.
 *
 * This driver owns the SPI bus, so the BIOS pad and memory card APIs must not
 * be used alongside it.
 *
 * Licensed under the Mozilla Public License 2.0, like the example it comes
 * from; see THIRD_PARTY_NOTICES.md. The rest of the PS1 port is MIT +
 * attribution.
 *
 * Part of anubis-solver.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include <psxetc.h>
#include <psxapi.h>
#include <psxpad.h>
#include <hwregs_c.h>

#include "spi_pad.h"

#define QUEUE_SLOTS 8

typedef struct {
    uint8_t          data[SPI_PAD_BUFF_LEN];
    uint32_t         len;
    uint32_t         port;
    spi_pad_callback callback;
    int              used;
} request_t;

/* Context of the transfer in flight. */
static uint8_t          tx_buff[SPI_PAD_BUFF_LEN];
static uint8_t          rx_buff[SPI_PAD_BUFF_LEN];
static uint32_t         tx_len;
static uint32_t         rx_len;
static uint32_t         cur_port;

static volatile uint32_t driver_ticks;
static int paused[2];

static spi_pad_callback default_cb;
static spi_pad_callback cur_cb;   /* callback of the transfer in flight */
static request_t        queue[QUEUE_SLOTS];
static int              q_head;
static int              q_count;

/* ------------------------------------------------------------------ */
/* Queue                                                               */
/* ------------------------------------------------------------------ */

static request_t *queue_claim(void) {
    request_t *r;

    if (q_count == QUEUE_SLOTS) {
        return 0;
    }
    r        = &queue[(q_head + q_count) % QUEUE_SLOTS];
    r->used  = 1;
    q_count++;
    return r;
}

static request_t *queue_pop(void) {
    request_t *r;

    if (!q_count) {
        return 0;
    }
    r = &queue[q_head];
    q_head = (q_head + 1) % QUEUE_SLOTS;
    q_count--;
    return r;
}

/* ------------------------------------------------------------------ */
/* Transfers                                                           */
/* ------------------------------------------------------------------ */

static void start_poll(void) {
    tx_buff[0] = 0x01;
    tx_buff[1] = PAD_CMD_READ;
    tx_buff[2] = 0x00;
    tx_buff[3] = 0x00;
    tx_len     = 4;
    rx_len     = 0;
    cur_port  ^= 1;
    /* A paused port is skipped: poll the other one instead, so the pad being
     * handshaked sees nothing at all between stages. */
    if (paused[cur_port]) {
        cur_port ^= 1;
    }
    cur_cb     = default_cb;
}

static void start_request(request_t *r) {
    memcpy(tx_buff, r->data, r->len);
    tx_len    = r->len;
    rx_len    = 0;
    cur_port  = r->port;
    cur_cb    = r->callback;
}

static void poll_irq_handler(void) {
    driver_ticks++;
    if (SIO_STAT(0) & 0x0002) {
        rx_buff[rx_len - 1] = (uint8_t)SIO_DATA(0);
    }

    if (cur_cb) {
        cur_cb(cur_port, rx_buff, rx_len);
    }

    {
        request_t *r = queue_pop();

        if (r) {
            start_request(r);
            r->used = 0;
        } else {
            start_poll();
        }
    }

    /* Put the port back in a state where it can drive /CS low, then address
     * the device. The delays are the example's, tuned for a 250 kHz bus. */
    SIO_CTRL(0) = 0x0010;
    for (uint32_t i = 0; i < 1000; i++) {
        __asm__ volatile("");
    }

    SIO_CTRL(0) = 0x1003 | (cur_port << 13);
    for (uint32_t i = 0; i < 2000; i++) {
        __asm__ volatile("");
    }

    SIO_DATA(0) = tx_buff[0];
}

static void ack_irq_handler(void) {
    while (SIO_STAT(0) & 0x0080) {
        __asm__ volatile("");
    }

    SIO_CTRL(0) = 0x1013 | (cur_port << 13);

    if (!rx_len) {
        /* The echo of the address byte is open bus: flush it. */
        SIO_DATA(0);
    } else if (rx_len <= SPI_PAD_BUFF_LEN) {
        rx_buff[rx_len - 1] = (uint8_t)SIO_DATA(0);
    }

    rx_len++;
    if (rx_len < tx_len) {
        SIO_DATA(0) = tx_buff[rx_len];
    } else {
        SIO_DATA(0) = 0x00;
    }
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

void spi_pad_send(uint32_t port, uint8_t cmd, uint8_t arg1, uint8_t arg2,
                  spi_pad_callback cb) {
    request_t *r = queue_claim();

    if (!r) {
        return; /* queue full: drop, the handshake retries next second */
    }

    r->data[0]  = 0x01;   /* controller address */
    r->data[1]  = cmd;
    r->data[2]  = 0x00;   /* no multitap */
    r->data[3]  = arg1;   /* right motor / config byte 1 */
    r->data[4]  = arg2;   /* left motor / config byte 2 */
    r->data[5]  = 0x00;
    r->data[6]  = 0x00;
    r->data[7]  = 0x00;
    r->data[8]  = 0x00;
    r->len      = 9;
    r->port     = port;
    r->callback = cb;

    /* The config-unlock bytes must be 0xff, everything else 0x00. */
    if (cmd == PAD_CMD_REQUEST_CONFIG) {
        memset(r->data + 5, 0xff, 4);
    }
}

uint32_t spi_pad_ticks(void) {
    return driver_ticks;
}

void spi_pad_set_paused(uint32_t port, int p) {
    if (port < 2) {
        paused[port] = p ? 1 : 0;
    }
}

void spi_pad_set_poll_rate(uint32_t hz) {
    TIMER_CTRL(2) = 0x0258; /* CLK/8, IRQ on reload, repeat */

    if (hz < 65) {
        TIMER_RELOAD(2) = 0xffff;
    } else {
        TIMER_RELOAD(2) = (F_CPU / 8) / hz;
    }
}

void spi_pad_init(spi_pad_callback cb) {
    EnterCriticalSection();
    ChangeClearRCnt(2, 0);
    InterruptCallback(6, &poll_irq_handler);
    InterruptCallback(7, &ack_irq_handler);
    ExitCriticalSection();

    SIO_CTRL(0) = 0x0040; /* reset the port */
    SIO_MODE(0) = 0x000d; /* 1x multiplier, 8 data bits, no parity */
    SIO_BAUD(0) = 0x0088; /* 250000 bps */

    q_head     = 0;
    q_count    = 0;
    cur_port   = 0;
    default_cb = cb;

    spi_pad_set_poll_rate(250);
}

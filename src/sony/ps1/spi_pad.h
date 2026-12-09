/* spi_pad.h - asynchronous SPI controller driver for the PS1 solver.
 *
 * Adapted from PSn00bSDK's controller example (share/psn00bsdk/examples/io/pads,
 * (C) 2021 spicyjpeg, MPL-2.0). The BIOS pad driver that ps1_pad_init() used
 * before cannot send custom commands, so a DualShock can never be asked for
 * analog mode and its sticks never appear. This driver polls the SPI bus
 * itself, which means the whole command set is available - and the sticks with
 * it.
 *
 * Differences from the example: no malloc (a fixed request queue), and the
 * public surface is only what the solver needs (init, poll rate, send).
 *
 * Licensed under the Mozilla Public License 2.0, like the example it comes
 * from; see THIRD_PARTY_NOTICES.md.
 *
 * Part of anubis-solver.
 */
#pragma once

#include <stdint.h>
#include <stddef.h>

/* Longest request/response we ever exchange (a pad reply is 8 bytes). */
#define SPI_PAD_BUFF_LEN 16

typedef void (*spi_pad_callback)(uint32_t port, const volatile uint8_t *buff,
                                 size_t rx_len);

/* Installs the SPI and timer 2 handlers, starts the poll timer, and reports
 * every automatic pad poll to `cb`. */
void spi_pad_init(spi_pad_callback cb);

/* Queue one command for `port`. `cb` may be NULL. */
void spi_pad_send(uint32_t port, uint8_t cmd, uint8_t arg1, uint8_t arg2,
                  spi_pad_callback cb);

/* Free-running driver tick, one per timer interrupt (250 Hz by default).
 * Advances even when no pad answers, so it can time out a stalled pad. */
uint32_t spi_pad_ticks(void);

/* Stop polling one port while a multi-command handshake is being paced out:
 * the other port keeps the bus busy, and the pad being configured is left
 * alone between stages (polling it mid-handshake knocks it out of config
 * mode). */
void spi_pad_set_paused(uint32_t port, int paused);

/* Pads per second per port (the timer tick alternates the two ports). */
void spi_pad_set_poll_rate(uint32_t hz);

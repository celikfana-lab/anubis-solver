/* ui.h - the PS1-style screen on the DM500's 720x576 8bpp vulcanfb.
 *
 * The layout and colour roles mirror src/sony/ps1/ui.c: a purple header bar,
 * a live solving panel (difficulty/nonce, hashes/rate/average/elapsed/ETA, a
 * progress bar and expected/done), and a done panel with the response split
 * over two lines. Text is the same 8x8 face, drawn at 2x.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#include <stdint.h>

void ui_attach(uint8_t *fb, int width, int height, int pitch);
void ui_ready(int port);
void ui_solving(int difficulty, uint32_t nonce, const char *id);
void ui_solving_update(int difficulty, uint32_t nonce, uint64_t attempts,
                       uint32_t rate_hz, uint32_t avg_hz,
                       uint32_t elapsed_s, uint32_t eta_s, int past_avg,
                       int pct);
void ui_done(int difficulty, uint32_t nonce, const uint8_t digest[32],
             uint64_t attempts, uint32_t elapsed_ms, uint32_t rate_hz,
             const char *id);

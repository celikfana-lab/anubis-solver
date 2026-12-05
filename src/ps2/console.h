/* console.h - 80x40 text screen for the PS2 Anubis solver.
 *
 * libdebug (init_scr) gives us a text console on the GS with an 8x8 font and
 * 80x40 cells. We keep a shadow copy of those cells and only push the rows
 * that changed, because scr_putchar is a DMA transfer per character and
 * repainting the whole screen every frame would eat the hash rate.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#include <stdint.h>

#define CON_COLS 78
#define CON_ROWS 40

void con_init(void);

/* 0xRRGGBB. Changing it forces a full repaint (the console has one colour). */
void con_set_color(uint32_t rgb);

void con_clear(void);
void con_puts(int col, int row, const char *s);
void con_puts_right(int right_col, int row, const char *s);
void con_fill(int col, int row, int w, int h, char ch);
void con_flush(void);

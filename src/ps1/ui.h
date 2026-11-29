/* ui.h - the PS1 solver's screen: 320x240, debug font, TILE rectangles.
 *
 * One display, double buffered, ordered per frame: boxes on the upper Z
 * layers, text at Z=0 so it is drawn last.
 *
 * Part of anubis-solver; MIT + attribution, see LICENSE.
 */
#pragma once

#include <stdint.h>

void ui_init(void);
void ui_end(void); /* waits, flips, starts the next frame */

void ui_text(int x, int y, int z, const char *s);
void ui_text_right(int right_x, int y, int z, const char *s);
void ui_box(int x, int y, int w, int h, int r, int g, int b, int z);
void ui_frame(int x, int y, int w, int h, int r, int g, int b, int z);
void ui_bar(int x, int y, int w, int h, int percent, int r, int g, int b,
            int bg_r, int bg_g, int bg_b);
void ui_big_digit(int x, int y, int digit, int scale, int r, int g, int b);
int  ui_text_width(const char *s);

/* ui.h - the PS2 solver's screen: 640x448, PS1-style boxes and text.
 *
 * The PS1 port's 320x240 layout is used unchanged; every coordinate is
 * doubled here, so the same header, 4x4 keypad, seven-segment difficulty
 * digits and progress bars appear at twice the size. Text is the libdebug
 * 8x8 font (the `msx` table) drawn as 2x2 filled rectangles.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

void ui_init(void);

/* Start a new frame: clears the packet, sets the drawing environment and
 * paints the background. */
void ui_begin(void);

/* Wait for the GS, flip the display and start the next frame. */
void ui_end(void);

void ui_text(int x, int y, int z, const char *s);
void ui_text_right(int right_x, int y, int z, const char *s);
void ui_box(int x, int y, int w, int h, int r, int g, int b, int z);
void ui_frame(int x, int y, int w, int h, int r, int g, int b, int z);
void ui_bar(int x, int y, int w, int h, int percent, int r, int g, int b,
            int bg_r, int bg_g, int bg_b);
void ui_big_digit(int x, int y, int digit, int scale, int r, int g, int b);
int  ui_text_width(const char *s);

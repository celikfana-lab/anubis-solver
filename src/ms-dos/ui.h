/* ui.h - the MS-DOS solver's screen: VGA mode 13h, 320x200, 8x8 text.
 *
 * Same layout as the PS1/PS2 ports: coloured header, 4x4 keypad of coloured
 * cells, seven-segment difficulty digits, progress bars and a footer that
 * names the engine. Everything is drawn as filled rectangles and 8x8 glyphs,
 * so there is no text-mode attribute trickery and the colours are the same
 * palette the consoles use.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#define UI_W 320
#define UI_H 200

/* Palette indices (set in ui_init, not the BIOS default palette). */
enum {
    C_BG = 0,
    C_HDR,
    C_HDR2,
    C_ACCENT,
    C_BLUE,
    C_PURPLE,
    C_GREEN,
    C_ORANGE,
    C_WHITE,
    C_GREY,
    C_DARK,
    C_RED,
    C_YELLOW
};

void ui_init(void);          /* mode 13h, palette, clear */
void ui_done(void);          /* back to text mode 3 */

void ui_begin(void);         /* clear the frame */
void ui_end(void);           /* wait for the retrace, so no tearing */

void ui_rect(int x, int y, int w, int h, unsigned char c);
void ui_text(int x, int y, unsigned char c, const char *s);
int  ui_text_w(const char *s);

/* Seven-segment digit drawn from rectangles, as on the consoles. */
void ui_digit(int x, int y, int digit, int scale, unsigned char c);

/* done/total bar; total 0 draws an empty track. */
void ui_bar(int x, int y, int w, int h, unsigned long done,
            unsigned long total, unsigned char c);

void ui_sync(void);          /* vblank wait on its own */

/* console.c - 80x40 text screen for the PS2 Anubis solver.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include "console.h"

#include <debug.h>
#include <string.h>

static char shadow[CON_ROWS][CON_COLS + 1];
static char shown[CON_ROWS][CON_COLS + 1];
static int  force_redraw;
static uint32_t cur_color = 0xffffffffu;

void con_init(void) {
    int i;

    init_scr();
    scr_setCursor(0);
    con_set_color(0xffffff);

    for (i = 0; i < CON_ROWS; i++) {
        memset(shadow[i], ' ', CON_COLS);
        shadow[i][CON_COLS] = '\0';
        /* Nothing has been drawn yet; make every row look different so the
         * first flush paints the whole screen. */
        memset(shown[i], 0, CON_COLS);
        shown[i][CON_COLS] = '\0';
    }
    force_redraw = 1;
}

void con_set_color(uint32_t rgb) {
    if (rgb == cur_color) {
        return;
    }
    scr_setfontcolor(rgb);
    cur_color    = rgb;
    force_redraw = 1;
}

void con_clear(void) {
    int i;

    for (i = 0; i < CON_ROWS; i++) {
        memset(shadow[i], ' ', CON_COLS);
        shadow[i][CON_COLS] = '\0';
    }
}

void con_puts(int col, int row, const char *s) {
    if (row < 0 || row >= CON_ROWS || col < 0) {
        return;
    }
    while (*s && col < CON_COLS) {
        shadow[row][col++] = *s++;
    }
}

void con_puts_right(int right_col, int row, const char *s) {
    int len = (int)strlen(s);

    con_puts(right_col - len, row, s);
}

void con_fill(int col, int row, int w, int h, char ch) {
    int y;

    if (col < 0) {
        w += col;
        col = 0;
    }
    if (col + w > CON_COLS) {
        w = CON_COLS - col;
    }
    if (w <= 0) {
        return;
    }
    for (y = row; y < row + h; y++) {
        if (y >= 0 && y < CON_ROWS) {
            memset(&shadow[y][col], ch, (size_t)w);
        }
    }
}

void con_flush(void) {
    int y;

    for (y = 0; y < CON_ROWS; y++) {
        if (!force_redraw && memcmp(shadow[y], shown[y], CON_COLS) == 0) {
            continue;
        }
        /* Print at most CON_COLS characters: scr_printf wraps (and clears the
         * next line) when X reaches 80, so never let it get there. */
        scr_setXY(0, y);
        scr_printf("%s", shadow[y]);
        memcpy(shown[y], shadow[y], CON_COLS + 1);
    }
    force_redraw = 0;
}

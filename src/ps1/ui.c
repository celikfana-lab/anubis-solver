/* ui.c - the PS1 solver's screen.
 *
 * Part of anubis-solver; MIT + attribution, see LICENSE.
 */
#include "ui.h"

#include <psxetc.h>
#include <psxgpu.h>
#include <string.h>

#define SCREEN_XRES 320
#define SCREEN_YRES 240
#define OT_LEN      8
#define BUF_LEN     16384

typedef struct {
    DISPENV  disp;
    DRAWENV  draw;
    uint32_t ot[OT_LEN];
    uint8_t  buffer[BUF_LEN];
} frame_t;

static frame_t frames[2];
static int     active;
static uint8_t *next_packet;

void ui_init(void) {
    int i;

    ResetGraph(0);

    for (i = 0; i < 2; i++) {
        frame_t *f = &frames[i];

        SetDefDrawEnv(&f->draw, 0, i * SCREEN_YRES, SCREEN_XRES, SCREEN_YRES);
        SetDefDispEnv(&f->disp, 0, i * SCREEN_YRES, SCREEN_XRES, SCREEN_YRES);
        setRGB0(&f->draw, 8, 6, 18);
        f->draw.isbg = 1;
    }

    active      = 0;
    next_packet = frames[0].buffer;
    ClearOTagR(frames[0].ot, OT_LEN);

    PutDrawEnv(&frames[0].draw);
    FntLoad(960, 0);
    SetDispMask(1);
}

static void *new_prim(int z, size_t size) {
    frame_t *f = &frames[active];
    uint8_t *prim = next_packet;

    addPrim(&f->ot[z], prim);
    next_packet += size;
    if (next_packet > &f->buffer[BUF_LEN]) {
        next_packet = &f->buffer[BUF_LEN]; /* stop, do not corrupt */
    }
    return prim;
}

void ui_text(int x, int y, int z, const char *s) {
    frame_t *f = &frames[active];

    next_packet = (uint8_t *)FntSort(&f->ot[z], next_packet, x, y, s);
    if (next_packet > &f->buffer[BUF_LEN]) {
        next_packet = &f->buffer[BUF_LEN];
    }
}

int ui_text_width(const char *s) {
    return (int)strlen(s) * 8;
}

void ui_text_right(int right_x, int y, int z, const char *s) {
    ui_text(right_x - ui_text_width(s), y, z, s);
}

void ui_box(int x, int y, int w, int h, int r, int g, int b, int z) {
    TILE *t = (TILE *)new_prim(z, sizeof(TILE));

    setTile(t);
    setXY0(t, x, y);
    setWH(t, w, h);
    setRGB0(t, r, g, b);
}

void ui_frame(int x, int y, int w, int h, int r, int g, int b, int z) {
    ui_box(x, y, w, 2, r, g, b, z);
    ui_box(x, y + h - 2, w, 2, r, g, b, z);
    ui_box(x, y, 2, h, r, g, b, z);
    ui_box(x + w - 2, y, 2, h, r, g, b, z);
}

void ui_bar(int x, int y, int w, int h, int percent, int r, int g, int b,
            int bg_r, int bg_g, int bg_b) {
    int fill;

    if (percent < 0) {
        percent = 0;
    }
    if (percent > 100) {
        percent = 100;
    }
    fill = (w * percent) / 100;

    ui_box(x, y, w, h, bg_r, bg_g, bg_b, 2);
    if (fill > 0) {
        ui_box(x, y, fill, h, r, g, b, 1);
    }
}

/* Seven-segment digit drawn with TILEs; cell is 5*scale wide, 9*scale tall. */
void ui_big_digit(int x, int y, int digit, int scale, int r, int g, int b) {
    static const uint8_t SEGS[10] = {
        /* a b c d e f g */
        0x3f, 0x06, 0x5b, 0x4f, 0x66, 0x6d, 0x7d, 0x07, 0x7f, 0x6f,
    };
    uint8_t m;
    int s = scale;

    if (digit < 0 || digit > 9) {
        return;
    }
    m = SEGS[digit];

    /* a: top, b: top-right, c: bottom-right, d: bottom, e: bottom-left,
     * f: top-left, g: middle */
    if (m & 0x01) ui_box(x + s,     y,           3 * s, s, r, g, b, 1);
    if (m & 0x02) ui_box(x + 4 * s, y + s,       s, 3 * s, r, g, b, 1);
    if (m & 0x04) ui_box(x + 4 * s, y + 5 * s,   s, 3 * s, r, g, b, 1);
    if (m & 0x08) ui_box(x + s,     y + 8 * s,   3 * s, s, r, g, b, 1);
    if (m & 0x10) ui_box(x,         y + 5 * s,   s, 3 * s, r, g, b, 1);
    if (m & 0x20) ui_box(x,         y + s,       s, 3 * s, r, g, b, 1);
    if (m & 0x40) ui_box(x + s,     y + 4 * s,   3 * s, s, r, g, b, 1);
}

void ui_end(void) {
    /* Wait for the GPU, then for vblank so the flip is clean. */
    DrawSync(0);
    VSync(0);

    {
        frame_t *draw = &frames[active];
        frame_t *disp = &frames[active ^ 1];

        PutDispEnv(&disp->disp);
        DrawOTagEnv(&draw->ot[OT_LEN - 1], &draw->draw);

        active      ^= 1;
        next_packet  = frames[active].buffer;
        ClearOTagR(frames[active].ot, OT_LEN);
    }
}

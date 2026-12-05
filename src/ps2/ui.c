/* ui.c - PS1-style 2D UI for the PS2 solver.
 *
 * libdraw gives us filled rectangles and a GS framebuffer. Text is the 8x8
 * font libdebug uses (`msx`), drawn as horizontal runs of 2x2 rectangles, so
 * an 8x8 glyph becomes 16x16 without a texture atlas. Everything is double
 * buffered: draw into the back buffer, wait, then point DISPFB at it.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include "ui.h"

#include <dma.h>
#include <draw.h>
#include <graph.h>
#include <gs_psm.h>
#include <kernel.h>
#include <packet.h>
#include <string.h>

#define SCREEN_W 640
#define SCREEN_H 448
#define PACKET_QWORDS 65536

/* libdebug's 8x8 font, one 8-byte row per character. */
extern const unsigned char msx[];

static int fb;
static qword_t packet_data[PACKET_QWORDS] __attribute__((aligned(64)));
static packet_t packet_store;
static packet_t *packet = &packet_store;
static qword_t *q;
static framebuffer_t frame;
static zbuffer_t zbuf;

static color_t color_of(int r, int g, int b) {
    color_t c;

    c.r = (unsigned char)r;
    c.g = (unsigned char)g;
    c.b = (unsigned char)b;
    c.a = 0x80;
    c.q = 1.0f;
    return c;
}

void ui_init(void) {
    qword_t *setup;

    dma_channel_initialize(DMA_CHANNEL_GIF, NULL, 0);
    dma_channel_fast_waits(DMA_CHANNEL_GIF);

    fb = graph_vram_allocate(SCREEN_W, SCREEN_H, GS_PSM_32, GRAPH_ALIGN_PAGE);
    graph_initialize(fb, SCREEN_W, SCREEN_H, GS_PSM_32, 0, 0);

    frame.width  = SCREEN_W;
    frame.height = SCREEN_H;
    frame.psm    = GS_PSM_32;
    frame.mask   = 0;
    frame.address = fb;

    zbuf.enable  = 0;
    zbuf.method  = ZTEST_METHOD_GREATER;
    zbuf.address = 0;
    zbuf.mask    = 1;
    zbuf.zsm     = 0;

    packet->qwords = PACKET_QWORDS;
    packet->qwc    = 0;
    packet->type   = PACKET_NORMAL;
    packet->data   = packet_data;

    setup = packet->data;
    setup = draw_setup_environment(setup, 0, &frame, &zbuf);
    setup = draw_finish(setup);
    dma_channel_send_normal(DMA_CHANNEL_GIF, packet->data,
                            (int)(setup - packet->data), 0, 0);
    dma_wait_fast();
}

void ui_begin(void) {
    q = packet->data;
    q = draw_clear(q, 0, 0.0f, 0.0f, (float)SCREEN_W, (float)SCREEN_H,
                   8, 6, 18);
}

void ui_box(int x, int y, int w, int h, int r, int g, int b, int z) {
    rect_t rect;

    (void)z;
    if (w <= 0 || h <= 0 ||
        q > packet_data + PACKET_QWORDS - 8) {
        return;
    }
    rect.v0.x = (float)(x * 2);
    rect.v0.y = (float)(y * 2);
    rect.v0.z = 0;
    rect.v1.x = (float)((x + w) * 2);
    rect.v1.y = (float)((y + h) * 2);
    rect.v1.z = 0;
    rect.color = color_of(r, g, b);
    q = draw_rect_filled(q, 0, &rect);
}

void ui_frame(int x, int y, int w, int h, int r, int g, int b, int z) {
    ui_box(x, y, w, 2, r, g, b, z);
    ui_box(x, y + h - 2, w, 2, r, g, b, z);
    ui_box(x, y, 2, h, r, g, b, z);
    ui_box(x + w - 2, y, 2, h, r, g, b, z);
}

void ui_text(int x, int y, int z, const char *s) {
    color_t c = color_of(235, 235, 235);
    int px = x;

    (void)z;
    while (*s) {
        unsigned char ch = (unsigned char)*s++;
        const unsigned char *glyph = &msx[ch * 8];
        int row;

        if (ch == ' ') {
            px += 8;
            continue;
        }
        for (row = 0; row < 8; row++) {
            unsigned bits = glyph[row];
            int col = 0;

            while (col < 8) {
                int start;
                rect_t rect;

                if (!(bits & (0x80u >> col))) {
                    col++;
                    continue;
                }
                start = col;
                while (col < 8 && (bits & (0x80u >> col))) {
                    col++;
                }
                if (q > packet_data + PACKET_QWORDS - 8) {
                    return;
                }
                rect.v0.x = (float)((px + start) * 2);
                rect.v0.y = (float)((y + row) * 2);
                rect.v0.z = 0;
                rect.v1.x = (float)((px + col) * 2);
                rect.v1.y = (float)((y + row + 1) * 2);
                rect.v1.z = 0;
                rect.color = c;
                q = draw_rect_filled(q, 0, &rect);
            }
        }
        px += 8;
    }
}

int ui_text_width(const char *s) {
    return (int)strlen(s) * 8;
}

void ui_text_right(int right_x, int y, int z, const char *s) {
    ui_text(right_x - ui_text_width(s), y, z, s);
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

/* Seven-segment digit drawn with rectangles; cell is 5*scale wide and
 * 9*scale tall, same geometry as the PS1 screen (coordinates are doubled). */
void ui_big_digit(int x, int y, int digit, int scale, int r, int g, int b) {
    static const unsigned char SEGS[10] = {
        0x3f, 0x06, 0x5b, 0x4f, 0x66, 0x6d, 0x7d, 0x07, 0x7f, 0x6f,
    };
    unsigned char m;
    int s = scale;

    if (digit < 0 || digit > 9) {
        return;
    }
    m = SEGS[digit];

    if (m & 0x01) ui_box(x + s,     y,           3 * s, s, r, g, b, 1);
    if (m & 0x02) ui_box(x + 4 * s, y + s,       s, 3 * s, r, g, b, 1);
    if (m & 0x04) ui_box(x + 4 * s, y + 5 * s,   s, 3 * s, r, g, b, 1);
    if (m & 0x08) ui_box(x + s,     y + 8 * s,   3 * s, s, r, g, b, 1);
    if (m & 0x10) ui_box(x,         y + 5 * s,   s, 3 * s, r, g, b, 1);
    if (m & 0x20) ui_box(x,         y + s,       s, 3 * s, r, g, b, 1);
    if (m & 0x40) ui_box(x + s,     y + 4 * s,   3 * s, s, r, g, b, 1);
}

void ui_end(void) {
    q = draw_finish(q);
    dma_channel_send_normal(DMA_CHANNEL_GIF, packet->data,
                            (int)(q - packet->data), 0, 0);
    dma_wait_fast();
    draw_wait_finish();
    graph_wait_vsync();
}

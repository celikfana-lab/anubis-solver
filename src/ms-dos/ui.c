/* ui.c - VGA mode 13h drawing for the MS-DOS port.
 *
 * The consoles draw their UI with the SDK's 2D helpers; here the equivalent
 * is a far pointer into 0xA000:0000 plus an 8x8 font. The framebuffer is
 * 320x200 with one byte per pixel, so a rectangle is a memset per row.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include "ui.h"

#include <conio.h>
#include <i86.h>
#include <stddef.h>
#include <malloc.h>
#include <stdlib.h>
#include <string.h>

/* Byte-wide port I/O.  Watcom's outp()/inp() move a word, which desyncs the
 * VGA DAC: every write to 0x3C9 must be exactly one byte. */
static unsigned char inb(unsigned port);
#pragma aux inb = "in al, dx" parm [dx] value [al];

static void outb(unsigned port, unsigned char val);
#pragma aux outb = "out dx, al" parm [dx] [al];

#include "font8x8.h"

static unsigned char __far *vram = (unsigned char __far *)0xA0000000UL;
static unsigned char __far *back;      /* 320x200 shadow, allocated in ui_init */
static unsigned char __far *dst;       /* where the drawing goes right now */

/* RGB triples in VGA's 6-bit DAC units (0..63). */
static const unsigned char pal[13][3] = {
    {  2,  2,  5 },   /* C_BG      deep blue-black */
    {  9,  5, 14 },   /* C_HDR     header purple   */
    { 13,  8, 21 },   /* C_HDR2    lighter purple  */
    { 18, 23, 53 },   /* C_ACCENT  divider blue    */
    {  6, 13, 29 },   /* C_BLUE    keypad blue     */
    { 11,  7, 23 },   /* C_PURPLE  keypad purple   */
    {  4, 18, 10 },   /* C_GREEN   keypad green    */
    { 21, 11,  3 },   /* C_ORANGE  keypad orange   */
    { 15, 15, 15 },   /* C_WHITE   light grey text */
    {  9,  9, 10 },   /* C_GREY    dim text        */
    {  5,  4,  7 },   /* C_DARK    track / shadow  */
    { 19,  3,  3 },   /* C_RED     warning box     */
    { 20, 17,  3 }    /* C_YELLOW  cursor          */
};

static void set_palette(void)
{
    int i;

    outb(0x3C8, 0);
    for (i = 0; i < 13; i++) {
        outb(0x3C9, pal[i][0]);
        outb(0x3C9, pal[i][1]);
        outb(0x3C9, pal[i][2]);
    }
}

void ui_init(void)
{
    union REGS r;

    /* mode 13h: 320x200, 256 colours, one byte per pixel at A000:0000 */
    r.w.ax = 0x0013;
    int86(0x10, &r, &r);
    set_palette();

    /* A shadow buffer means a frame is drawn off-screen and copied during
     * the retrace, so a redraw never shows a half-cleared screen (the
     * consoles get this from their double buffered framebuffers). */
    back = (unsigned char __far *)_fmalloc((size_t)UI_W * UI_H);
    dst  = back ? back : vram;

    ui_begin();
    ui_end();
}

void ui_done(void)
{
    union REGS r;

    if (back != NULL) {
        _ffree(back);
        back = NULL;
    }

    r.w.ax = 0x0003;
    int86(0x10, &r, &r);
}

void ui_sync(void)
{
    /* 0x3DA bit 3 is the vertical retrace; waiting for the start of one keeps
     * a frame from being shown half-drawn (the consoles do graph_wait_vsync). */
    while (inb(0x3DA) & 0x08) {
    }
    while (!(inb(0x3DA) & 0x08)) {
    }
}

/* Filled byte by byte: a far memset would need _fmemset and the compiler
 * truncates the far pointer if it is handed to the near memset. */
static void fill(int x, int y, int w, int h, unsigned char c)
{
    int row, col;

    for (row = 0; row < h; row++) {
        unsigned char __far *p = dst + (y + row) * UI_W + x;

        for (col = 0; col < w; col++) {
            p[col] = c;
        }
    }
}

static void clear_screen(unsigned char c)
{
    fill(0, 0, UI_W, UI_H, c);
}

void ui_begin(void)
{
    dst = back ? back : vram;
    clear_screen(C_BG);
}

void ui_end(void)
{
    if (back != NULL) {
        ui_sync();
        _fmemcpy(vram, back, (size_t)UI_W * UI_H);
    }
    ui_sync();
}

void ui_rect(int x, int y, int w, int h, unsigned char c)
{
    int row;

    if (x < 0) { w += x; x = 0; }
    if (y < 0) { h += y; y = 0; }
    if (w <= 0 || h <= 0 || x >= UI_W || y >= UI_H) {
        return;
    }
    if (x + w > UI_W) w = UI_W - x;
    if (y + h > UI_H) h = UI_H - y;

    fill(x, y, w, h, c);
}

static void glyph(int x, int y, unsigned char c, unsigned char col)
{
    const unsigned char *g;
    int row, bit;

    if (c < FONT_FIRST || c > FONT_LAST) {
        c = '?';
    }
    g = font8x8[c - FONT_FIRST];
    for (row = 0; row < 8; row++) {
        unsigned char bits = g[row];
        int py = y + row;

        if (py < 0 || py >= UI_H) {
            continue;
        }
        for (bit = 0; bit < 8; bit++) {
            int px = x + bit;

            if ((bits & (0x80u >> bit)) && px >= 0 && px < UI_W) {
                dst[py * UI_W + px] = col;
            }
        }
    }
}

void ui_text(int x, int y, unsigned char c, const char *s)
{
    while (s != NULL && *s != '\0') {
        glyph(x, y, (unsigned char)*s, c);
        x += 8;
        s++;
    }
}

int ui_text_w(const char *s)
{
    int n = 0;

    while (s != NULL && s[n] != '\0') {
        n++;
    }
    return n * 8;
}

/* Segment masks: bit0 top, 1 top-right, 2 bottom-right, 3 bottom,
 * 4 bottom-left, 5 top-left, 6 middle - the same table the PS1 port uses. */
static const unsigned char seg7[10] = {
    0x3f, 0x06, 0x5b, 0x4f, 0x66, 0x6d, 0x7d, 0x07, 0x7f, 0x6f
};

void ui_digit(int x, int y, int digit, int scale, unsigned char c)
{
    unsigned char m;
    int s = scale;

    if (digit < 0 || digit > 9) {
        return;
    }
    m = seg7[digit];
    if (m & 0x01) ui_rect(x + s,     y,           3 * s, s, c);
    if (m & 0x02) ui_rect(x + 4 * s, y + s,       s, 3 * s, c);
    if (m & 0x04) ui_rect(x + 4 * s, y + 5 * s,   s, 3 * s, c);
    if (m & 0x08) ui_rect(x + s,     y + 8 * s,   3 * s, s, c);
    if (m & 0x10) ui_rect(x,         y + 5 * s,   s, 3 * s, c);
    if (m & 0x20) ui_rect(x,         y + s,       s, 3 * s, c);
    if (m & 0x40) ui_rect(x + s,     y + 4 * s,   3 * s, s, c);
}

void ui_bar(int x, int y, int w, int h, unsigned long done,
            unsigned long total, unsigned char c)
{
    unsigned long filled;

    ui_rect(x, y, w, h, C_DARK);
    if (total == 0) {
        return;
    }
    if (done > total) {
        done = total;
    }
    /* 32-bit maths only: w * done can overflow a 16-bit int. */
    filled = (unsigned long)w * done / total;
    if (filled > 0) {
        ui_rect(x, y, (int)filled, h, c);
    }
}

/* ui.c - PS1-style text UI for the DM500 framebuffer.
 *
 * The DM500's vulcanfb is 720x576 at 8bpp. Text is drawn at 2x from the same
 * 8x8 face the MS-DOS port uses, giving 40 columns in the 640-pixel safe area.
 * The screen is single-buffered, so only the changing lines and the bar are
 * repainted while solving; state changes clear the whole frame once.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include "ui.h"

#include <stdint.h>
#include <stddef.h>

#include "anubis_core.h"
#include "fmt.h"
#include "font8x8.h"
#include "minilib.h"
#include "palette.h"

#define SCREEN_W 720
#define SCREEN_H 576
#define SAFE_X 40
#define SAFE_RIGHT 680
#define TEXT_X 48
#define TEXT_RIGHT 672
#define CW 16
#define CH 16

static uint8_t *screen;
static int screen_w;
static int screen_h;
static int screen_pitch;

void ui_attach(uint8_t *fb, int width, int height, int pitch) {
    screen = fb;
    screen_w = width;
    screen_h = height;
    screen_pitch = pitch;
}

static void ui_clear(void) {
    if (screen != 0) {
        memset(screen, UI_BG, (size_t)screen_pitch * (size_t)screen_h);
    }
}

static void ui_box(int x, int y, int w, int h, int color) {
    int row;

    if (screen == 0 || w <= 0 || h <= 0) {
        return;
    }
    if (x < 0) {
        w += x;
        x = 0;
    }
    if (y < 0) {
        h += y;
        y = 0;
    }
    if (x + w > screen_w) {
        w = screen_w - x;
    }
    if (y + h > screen_h) {
        h = screen_h - y;
    }
    if (w <= 0 || h <= 0) {
        return;
    }
    for (row = 0; row < h; row++) {
        memset(screen + (y + row) * screen_pitch + x, color, (size_t)w);
    }
}

static void ui_char(int x, int y, char c, int color) {
    unsigned char bits;
    unsigned char uc;
    int glyph, row, col;

    if (c >= 'a' && c <= 'z') {
        c = (char)(c - 'a' + 'A');
    }
    uc = (unsigned char)c;
    if (uc < FONT_FIRST || uc > FONT_LAST) {
        c = '?';
    }
    glyph = (int)(unsigned char)c - FONT_FIRST;
    for (row = 0; row < 8; row++) {
        bits = font8x8[glyph][row];
        for (col = 0; col < 8; col++) {
            if (bits & (unsigned char)(0x80u >> col)) {
                int px = x + col * 2;
                int py = y + row * 2;

                if (px >= 0 && px + 1 < screen_w &&
                    py >= 0 && py + 1 < screen_h) {
                    uint8_t *p = screen + py * screen_pitch + px;
                    p[0] = (uint8_t)color;
                    p[1] = (uint8_t)color;
                    p[screen_pitch] = (uint8_t)color;
                    p[screen_pitch + 1] = (uint8_t)color;
                }
            }
        }
    }
}

static void ui_text(int x, int y, const char *s, int color) {
    while (*s != '\0') {
        ui_char(x, y, *s++, color);
        x += CW;
    }
}

static void ui_text_right(int right_x, int y, const char *s, int color) {
    ui_text(right_x - (int)strlen(s) * CW, y, s, color);
}

static void ui_clear_line(int y) {
    ui_box(SAFE_X, y - 2, SAFE_RIGHT - SAFE_X, 20, UI_BG);
}

static void ui_header(const char *mode, int underline) {
    ui_box(SAFE_X, 36, SAFE_RIGHT - SAFE_X, 40, UI_HEADER);
    ui_box(SAFE_X, 76, SAFE_RIGHT - SAFE_X, 4, underline);
    ui_text(TEXT_X, 48, "ANUBIS DM500", UI_WHITE);
    ui_text_right(TEXT_RIGHT, 48, mode, UI_WHITE);
}

static void ui_footer(int y, const char *line1, const char *line2) {
    ui_box(TEXT_X, y, TEXT_RIGHT - TEXT_X, 64, UI_FOOTER);
    ui_text(TEXT_X + 8, y + 12, line1, UI_WHITE);
    ui_text(TEXT_X + 8, y + 34, line2, UI_WHITE);
}

void ui_ready(int port) {
    char buf[80];
    char *p;

    ui_clear();
    ui_header("READY", UI_CYAN);

    p = buf;
    p = fmt_str(p, "TCP :");
    p = fmt_u32(p, (uint32_t)port);
    p = fmt_str(p, "   WAITING FOR PYTHON");
    *p = '\0';
    ui_text(TEXT_X, 110, buf, UI_WHITE);

    ui_text(TEXT_X, 140, "SCAN <HEX> <BITS> [START] [ID]", UI_WHITE);
    ui_text(TEXT_X, 170, "STATUS  STOP  CAPS  PING  HELP  QUIT", UI_WHITE);
    ui_text(TEXT_X, 200, "THE PYTHON SCRIPT OWNS THE CHALLENGE", UI_LIGHT);

    ui_footer(252, "ENIGMA IS STOPPED", "THE PS1 UI IS DRIVING THE TV");

    ui_text(TEXT_X, 360, "DREAMBOX DM500-S / PPC405 / 720X576", UI_LIGHT);
    ui_text(TEXT_X, 382, "READY FOR A SCAN COMMAND", UI_YELLOW);
}

static void ui_solving_title(int difficulty, uint32_t nonce) {
    char buf[80];
    char *p;

    p = buf;
    p = fmt_str(p, "DIFFICULTY ");
    p = fmt_u32(p, (uint32_t)difficulty);
    p = fmt_str(p, "   NONCE 0X");
    p = fmt_hex8(p, nonce);
    *p = '\0';
    ui_text(TEXT_X, 100, buf, UI_WHITE);
}

void ui_solving(int difficulty, uint32_t nonce, const char *id) {
    (void)difficulty;
    (void)nonce;

    ui_clear();
    ui_header("SOLVING", UI_GREEN);
    ui_box(SAFE_X, 124, SAFE_RIGHT - SAFE_X, 2, UI_HEADER);

    ui_text(TEXT_X, 138, "HASHES", UI_WHITE);
    ui_text(TEXT_X, 160, "RATE", UI_WHITE);
    ui_text(TEXT_X, 182, "AVERAGE", UI_WHITE);
    ui_text(TEXT_X, 204, "ELAPSED", UI_WHITE);
    ui_text(TEXT_X, 226, "ETA", UI_WHITE);

    ui_footer(324, "STOP / STATUS FROM PYTHON",
              "THE BOX STILL ANSWERS BETWEEN CHUNKS");

    if (id != 0 && id[0] != '\0') {
        char buf[80];
        char *p = buf;

        p = fmt_str(p, "ID ");
        p = fmt_str(p, id);
        *p = '\0';
        ui_text(TEXT_X, 420, buf, UI_LIGHT);
    } else {
        ui_text(TEXT_X, 420, "PS1 UI / DM500-S / PPC405", UI_LIGHT);
    }
}

void ui_solving_update(int difficulty, uint32_t nonce, uint64_t attempts,
                       uint32_t rate_hz, uint32_t avg_hz,
                       uint32_t elapsed_s, uint32_t eta_s, int past_avg,
                       int pct) {
    char buf[128];
    char *p;

    ui_clear_line(100);
    ui_solving_title(difficulty, nonce);

    p = buf;
    p = fmt_str(p, "HASHES     ");
    p = fmt_commas64(p, attempts);
    *p = '\0';
    ui_clear_line(138);
    ui_text(TEXT_X, 138, buf, UI_WHITE);

    p = buf;
    p = fmt_str(p, "RATE       ");
    p = fmt_rate(p, rate_hz);
    *p = '\0';
    ui_clear_line(160);
    ui_text(TEXT_X, 160, buf, UI_WHITE);

    p = buf;
    p = fmt_str(p, "AVERAGE    ");
    p = fmt_rate(p, avg_hz);
    *p = '\0';
    ui_clear_line(182);
    ui_text(TEXT_X, 182, buf, UI_WHITE);

    p = buf;
    p = fmt_str(p, "ELAPSED    ");
    p = fmt_secs(p, elapsed_s);
    *p = '\0';
    ui_clear_line(204);
    ui_text(TEXT_X, 204, buf, UI_WHITE);

    p = buf;
    if (avg_hz > 0) {
        p = fmt_str(p, "ETA        ~");
        p = fmt_secs(p, eta_s);
        if (past_avg) {
            p = fmt_str(p, " MORE (PAST AVG)");
        }
    } else {
        p = fmt_str(p, "ETA        MEASURING...");
    }
    *p = '\0';
    ui_clear_line(226);
    ui_text(TEXT_X, 226, buf, UI_WHITE);

    /* Progress bar: same semantics as the PS1 port. It fills at the average
     * point and stays full; the number keeps climbing. */
    if (pct < 0) {
        pct = 0;
    }
    if (pct > 100) {
        pct = 100;
    }
    ui_box(TEXT_X, 256, TEXT_RIGHT - TEXT_X, 24, UI_TRACK);
    if (pct > 0) {
        ui_box(TEXT_X, 256, (TEXT_RIGHT - TEXT_X) * pct / 100, 24, UI_CYAN);
    }

    p = buf;
    p = fmt_str(p, "EXPECTED ");
    p = fmt_commas64(p, (uint64_t)1ULL << (difficulty >= 32 ? 32 : difficulty));
    p = fmt_str(p, "   DONE ");
    p = fmt_u32(p, (uint32_t)pct);
    *p++ = '%';
    *p = '\0';
    ui_clear_line(292);
    ui_text(TEXT_X, 292, buf, UI_WHITE);
}

void ui_done(int difficulty, uint32_t nonce, const uint8_t digest[32],
             uint64_t attempts, uint32_t elapsed_ms, uint32_t rate_hz,
             const char *id) {
    char buf[160];
    char resp[65];
    char half[33];
    char *p;
    uint64_t expected = (uint64_t)1ULL << (difficulty >= 32 ? 32 : difficulty);
    uint32_t elapsed_s = elapsed_ms / 1000u;

    ui_clear();
    ui_header("SOLVED", UI_GREEN);

    p = buf;
    p = fmt_str(p, "NONCE  ");
    p = fmt_u64(p, nonce);
    p = fmt_str(p, "   (0X");
    p = fmt_hex8(p, nonce);
    *p++ = ')';
    *p = '\0';
    ui_text(TEXT_X, 100, buf, UI_WHITE);

    ui_text(TEXT_X, 132, "RESPONSE (SHA256)", UI_WHITE);
    anubis_hex(digest, 32, resp);
    memcpy(half, resp, 32);
    half[32] = '\0';
    ui_text(TEXT_X, 156, half, UI_WHITE);
    memcpy(half, resp + 32, 32);
    half[32] = '\0';
    ui_text(TEXT_X, 180, half, UI_WHITE);

    p = buf;
    p = fmt_str(p, "TIME ");
    p = fmt_secs(p, elapsed_s);
    p = fmt_str(p, "   RATE ");
    p = fmt_rate(p, rate_hz);
    *p = '\0';
    ui_text(TEXT_X, 212, buf, UI_WHITE);

    p = buf;
    p = fmt_str(p, "HASHES ");
    p = fmt_commas64(p, attempts);
    *p = '\0';
    ui_text(TEXT_X, 236, buf, UI_WHITE);

    p = buf;
    p = fmt_str(p, "EXPECTED ");
    p = fmt_commas64(p, expected);
    *p = '\0';
    ui_text(TEXT_X, 258, buf, UI_WHITE);

    ui_footer(284, "PASS-CHALLENGE NEEDS THIS RESPONSE",
              "AND THE NONCE ABOVE, AS DECIMAL.");

    ui_text(TEXT_X, 368, "RESULT SENT OVER TCP TO PYTHON", UI_YELLOW);
    ui_text(TEXT_X, 390, "PS1 UI ON A 2004 DREAMBOX DM500-S", UI_LIGHT);
    if (id != 0 && id[0] != '\0') {
        p = buf;
        p = fmt_str(p, "ID ");
        p = fmt_str(p, id);
        *p = '\0';
        ui_text(TEXT_X, 412, buf, UI_LIGHT);
    }
}

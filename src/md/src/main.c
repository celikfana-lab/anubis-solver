/* main.c - Anubis sha256 solver for the Sega Mega Drive / Genesis.
 *
 * What it does:
 *
 *   1. You type the 32-byte Anubis challenge (64 hex digits) with the pad,
 *      on an on-screen 4x4 keypad: d-pad moves, A types, B deletes.
 *   2. You pick the leading-zero-bit difficulty with up/down on the d-pad.
 *   3. It scans nonces, showing hashes/s and an ETA, and prints the winning
 *      nonce and the 32-byte response (the digest) when it finds one.
 *
 * The challenge is always one SHA-256 block (32 bytes + 4-byte nonce), so
 * sha256_md.c can skip the second compression and the 64-bit length math.
 *
 * The screen is 320x224, 40x28 tiles of the SGDK 8x8 font on BG_A over a
 * hand-drawn BG_B (tools/gen_md_ui.py). Text is redrawn only when something
 * changes (or once a second while solving), so the 68000 spends its time on
 * the hash, not on the VDP. The Z80 plays the XGM2 music underneath.
 *
 * Part of anubis-solver; MIT + attribution, see LICENSE.
 */
#include <genesis.h>

#include "sha256_md.h"

#include "music.h"
#include "ui.h"

#define HEX_MAX 64
#define DIFF_MIN 1
#define DIFF_MAX 32
#define CHUNK 32

/* Reserved VRAM tile ranges. The background images use TILE_USER_INDEX.. and
 * end well below 1280; the SGDK font lives at TILE_FONT_INDEX (1440 here). */
#define UI_TILE_INDEX       1280
#define BIGDIGIT_TILE_INDEX 1290

/* Palette 0 is text white, palette 1 is the background image, palette 2 is
 * gold (text and solid UI tiles), palette 3 is the error red. */
#define PAL_BG      RGB8_8_8_TO_VDPCOLOR(4, 4, 10)
#define PAL_WHITE   RGB8_8_8_TO_VDPCOLOR(245, 245, 255)
#define PAL_GOLD    RGB8_8_8_TO_VDPCOLOR(224, 180, 64)
#define PAL_AMBER   RGB8_8_8_TO_VDPCOLOR(90, 68, 28)
#define PAL_RED     RGB8_8_8_TO_VDPCOLOR(240, 70, 80)

typedef enum {
    ST_ENTRY,
    ST_DIFF,
    ST_SOLVE,
    ST_DONE,
    ST_FAIL
} state_t;

static state_t state = ST_ENTRY;
static u16 dirty = 1;
static const Image *cur_bg;

static u16 joy_now;
static u16 joy_prev;
static u16 btn_pressed;
static u16 joy_port = JOY_1;
static u8  joy_type = JOY_TYPE_UNKNOWN;

static char hex[HEX_MAX + 1];
static int  hex_len;
static int  key_sel;

static uint8_t raw[MD_SHA_MAX_RAW];
static int     raw_len;
static int     use_le;

static int    difficulty = 20;
static md_sha_ctx sha;
static int    sha_ready;

static uint32_t nonce;
static unsigned long long attempts;
static uint32_t solve_start_tick;
static uint32_t last_stat_tick;
static uint32_t last_stat_attempts;
static uint32_t last_render_tick;
static uint32_t rate_hz;
static uint32_t avg_hz;
static uint32_t last_rate_hz;

static uint32_t found_nonce;
static uint8_t  found_digest[32] __attribute__((aligned(4)));
static uint32_t done_ticks;
static unsigned long long done_attempts;

static u16 rep_up;
static u16 rep_down;

static char notice[48];
static u16  notice_left;

static uint8_t selftest_rc;
static char    selftest_why[96];

static bool music_on = TRUE;

static const char HEXDIG[] = "0123456789abcdef";

/* ------------------------------------------------------------------ */
/* Small formatters (the SDK has no printf worth linking)              */
/* ------------------------------------------------------------------ */

static char *put_str(char *p, const char *s) {
    while (*s) {
        *p++ = *s++;
    }
    return p;
}

static char *put_u32(char *p, uint32_t v) {
    char tmp[10];
    int n = 0;

    if (v == 0) {
        *p++ = '0';
        return p;
    }
    while (v) {
        tmp[n++] = (char)('0' + (int)(v % 10u));
        v /= 10u;
    }
    while (n) {
        *p++ = tmp[--n];
    }
    return p;
}

static char *put_u64(char *p, unsigned long long v) {
    char tmp[20];
    int n = 0;

    if (v == 0) {
        *p++ = '0';
        return p;
    }
    while (v) {
        tmp[n++] = (char)('0' + (int)(v % 10ull));
        v /= 10ull;
    }
    while (n) {
        *p++ = tmp[--n];
    }
    return p;
}

static char *put_commas64(char *p, unsigned long long v) {
    char tmp[24];
    int n = 0, i;

    if (v == 0) {
        *p++ = '0';
        return p;
    }
    while (v) {
        tmp[n++] = (char)('0' + (int)(v % 10ull));
        v /= 10ull;
    }
    for (i = 0; i < n; i++) {
        *p++ = tmp[n - 1 - i];
        if ((n - 1 - i) % 3 == 0 && i != n - 1) {
            *p++ = ',';
        }
    }
    return p;
}

static char *put_hex8(char *p, uint32_t v) {
    int i;

    for (i = 7; i >= 0; i--) {
        *p++ = HEXDIG[(v >> (i * 4)) & 15u];
    }
    return p;
}

static char *put_secs(char *p, uint32_t s) {
    if (s < 60) {
        p = put_u32(p, s);
        *p++ = 's';
        return p;
    }
    if (s < 3600) {
        p = put_u32(p, s / 60);
        *p++ = 'm';
        *p++ = ' ';
        if ((s % 60) < 10) {
            *p++ = '0';
        }
        p = put_u32(p, s % 60);
        *p++ = 's';
        return p;
    }
    if (s < 86400) {
        p = put_u32(p, s / 3600);
        *p++ = 'h';
        *p++ = ' ';
        if (((s / 60) % 60) < 10) {
            *p++ = '0';
        }
        p = put_u32(p, (s / 60) % 60);
        *p++ = 'm';
        return p;
    }
    p = put_u32(p, s / 86400);
    *p++ = 'd';
    *p++ = ' ';
    if (((s / 3600) % 24) < 10) {
        *p++ = '0';
    }
    p = put_u32(p, (s / 3600) % 24);
    *p++ = 'h';
    return p;
}

static char *put_rate(char *p, uint32_t hz) {
    uint32_t unit = 1;
    const char *name = "H/s";

    if (hz >= 1000000u) {
        unit = 1000000u;
        name = "MH/s";
    } else if (hz >= 1000u) {
        unit = 1000u;
        name = "kH/s";
    }

    p = put_u32(p, hz / unit);
    if (unit > 1) {
        uint32_t frac = (hz % unit) / (unit / 10u);

        *p++ = '.';
        *p++ = (char)('0' + (int)frac);
        *p++ = ' ';
    } else {
        *p++ = ' ';
    }
    return put_str(p, name);
}

static u16 slen(const char *s) {
    u16 n = 0;

    while (s[n]) {
        n++;
    }
    return n;
}

/* ------------------------------------------------------------------ */
/* Text and tile helpers                                               */
/* ------------------------------------------------------------------ */

static void txt(const char *s, u16 x, u16 y, u16 pal) {
    VDP_setTextPalette(pal);
    VDP_drawText(s, x, y);
}

static void txt_right(const char *s, u16 right_x, u16 y, u16 pal) {
    u16 w = (u16)(slen(s) * 8);

    VDP_setTextPalette(pal);
    VDP_drawText(s, (u16)(right_x - (w >> 3)), y);
}

static void txt_fill(const char *s, u16 x, u16 y, u16 w, u16 pal) {
    VDP_setTextPalette(pal);
    VDP_drawTextFill(s, x, y, w);
}

static void solid(u16 x, u16 y, u16 w, u16 h, u16 tile) {
    VDP_fillTileMapRect(BG_A,
                        TILE_ATTR_FULL(PAL2, FALSE, FALSE, FALSE, tile),
                        x, y, w, h);
}

static void screen_begin(const Image *bg) {
    if (bg != cur_bg) {
        VDP_drawImageEx(BG_B, bg,
                        TILE_ATTR_FULL(PAL1, FALSE, FALSE, FALSE,
                                       TILE_USER_INDEX),
                        0, 0, TRUE, DMA);
        cur_bg = bg;
    }
    VDP_clearPlane(BG_A, TRUE);
    VDP_setTextPalette(PAL0);
}

static void draw_digit(int digit, u16 x, u16 y) {
    VDP_setTileMapEx(BG_A, bigdigits.tilemap,
                     TILE_ATTR_FULL(PAL2, FALSE, FALSE, FALSE,
                                    BIGDIGIT_TILE_INDEX),
                     x, y, (u16)(digit * 3), 0, 3, 4, CPU);
}

static void draw_big_number(int value, u16 x, u16 y) {
    int tens = value / 10;
    int ones = value % 10;

    if (tens) {
        draw_digit(tens, x, y);
        draw_digit(ones, (u16)(x + 3), y);
    } else {
        draw_digit(ones, x, y);
    }
}

/* ------------------------------------------------------------------ */
/* Input                                                               */
/* ------------------------------------------------------------------ */

static void pick_pad(void) {
    u8 t1 = JOY_getJoypadType(JOY_1);

    if (t1 != JOY_TYPE_UNKNOWN) {
        joy_port = JOY_1;
        joy_type = t1;
        return;
    }
    {
        u8 t2 = JOY_getJoypadType(JOY_2);

        if (t2 != JOY_TYPE_UNKNOWN) {
            joy_port = JOY_2;
            joy_type = t2;
            return;
        }
    }
    joy_port = JOY_1;
    joy_type = JOY_TYPE_UNKNOWN;
}

static void input_poll(void) {
    joy_prev = joy_now;
    joy_now  = JOY_readJoypad(joy_port);
    btn_pressed = joy_now & (u16)~joy_prev;
}

static const char *pad_name(void) {
    if (joy_type == JOY_TYPE_PAD6) {
        return "6-BUTTON PAD";
    }
    if (joy_type == JOY_TYPE_PAD3) {
        return "3-BUTTON PAD";
    }
    return "NO PAD";
}

/* ------------------------------------------------------------------ */
/* Challenge entry                                                     */
/* ------------------------------------------------------------------ */

static int hexval(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

static int challenge_ready(void) {
    int i;

    if (hex_len < 2 || (hex_len & 1)) {
        return 0;
    }
    for (i = 0; i < hex_len; i++) {
        if (hexval(hex[i]) < 0) {
            return 0;
        }
    }
    return 1;
}

static int prepare_challenge(void) {
    int i;

    raw_len = hex_len / 2;
    if (raw_len > MD_SHA_MAX_RAW) {
        return -1;
    }
    for (i = 0; i < raw_len; i++) {
        raw[i] = (uint8_t)((hexval(hex[i * 2]) << 4) | hexval(hex[i * 2 + 1]));
    }
    use_le = raw_len > 0 && raw[raw_len - 1] >= 0x80;
    if (md_sha_setup(&sha, raw, raw_len, use_le) != 0) {
        return -1;
    }
    sha_ready = 1;
    return 0;
}

static void append_digit(int d) {
    if (d < 0 || hex_len >= HEX_MAX) {
        return;
    }
    hex[hex_len++] = HEXDIG[d];
    hex[hex_len]   = '\0';
}

static void delete_digit(void) {
    if (hex_len > 0) {
        hex_len--;
        hex[hex_len] = '\0';
    }
}

static void set_notice(const char *s) {
    int i;

    for (i = 0; i < (int)sizeof notice - 1 && s[i] != '\0'; i++) {
        notice[i] = s[i];
    }
    notice[i] = '\0';
    notice_left = 120;
}

static void draw_notice(u16 y) {
    if (notice_left > 0) {
        txt_fill(notice, 2, y, 36, PAL3);
    }
}

static void draw_challenge(void) {
    char line[40];
    int i;
    int n;

    n = (hex_len < 32) ? hex_len : 32;
    for (i = 0; i < n; i++) {
        line[i] = hex[i];
    }
    if (hex_len < 32) {
        line[n++] = '_';
    }
    line[n] = '\0';
    txt_fill(line, 2, 9, 36, PAL0);

    if (hex_len >= 32) {
        n = hex_len - 32;
        for (i = 0; i < n; i++) {
            line[i] = hex[32 + i];
        }
        if (hex_len < HEX_MAX) {
            line[n++] = '_';
        }
        line[n] = '\0';
        txt_fill(line, 2, 10, 36, PAL0);
    } else {
        txt_fill("", 2, 10, 36, PAL0);
    }
}

static void draw_keypad(void) {
    char cell[4];
    int row, col;

    for (row = 0; row < 4; row++) {
        for (col = 0; col < 4; col++) {
            int idx = row * 4 + col;
            u16 x = (u16)(3 + col * 9);
            u16 y = (u16)(16 + row * 2);

            if (idx == key_sel) {
                solid((u16)(x - 1), y, 1, 2, UI_TILE_INDEX);
            }
            cell[0] = HEXDIG[idx];
            cell[1] = '\0';
            txt(cell, (u16)(x + 3), y, idx == key_sel ? PAL2 : PAL0);
        }
    }
}

static void draw_entry(void) {
    char buf[48];
    char *p;
    int last = -1;

    screen_begin(&bg_entry);

    txt("CHALLENGE", 2, 6, PAL2);

    p = buf;
    p = put_u32(p, (uint32_t)hex_len);
    *p++ = '/';
    p = put_u32(p, HEX_MAX);
    *p = '\0';
    txt_right(buf, 37, 6, PAL0);

    draw_challenge();

    if (hex_len >= 2) {
        int idx = ((hex_len / 2) - 1) * 2;

        last = (hexval(hex[idx]) << 4) | hexval(hex[idx + 1]);
    }
    p = buf;
    p = put_str(p, "ORDER ");
    if (last >= 0) {
        p = put_str(p, (last >= 0x80) ? "LE" : "BE");
        p = put_str(p, (last >= 0x80) ? "  LAST BYTE >= 80"
                                      : "  LAST BYTE < 80");
    } else {
        p = put_str(p, "?");
    }
    *p = '\0';
    txt(buf, 2, 13, PAL0);

    draw_notice(14);

    draw_keypad();

    txt("D-PAD MOVE  A TYPE  B DEL", 2, 26, PAL0);
    txt("C/START NEXT", 2, 27, PAL2);
    txt_right(pad_name(), 37, 27, PAL0);
    txt_right(music_on ? "MUSIC ON" : "MUSIC OFF", 37, 26, PAL2);
}

/* ------------------------------------------------------------------ */
/* Difficulty                                                          */
/* ------------------------------------------------------------------ */

static unsigned long long expected_hits(void) {
    return (difficulty >= 32) ? (1ull << 32) : (1ull << difficulty);
}

static void draw_difficulty(void) {
    char buf[64];
    char *p;
    unsigned long long expected = expected_hits();
    int marker;

    screen_begin(&bg_diff);

    txt("DIFFICULTY", 2, 6, PAL2);

    draw_big_number(difficulty, 17, 8);

    txt("LEADING ZERO BITS", 12, 13, PAL0);

    p = buf;
    p = put_str(p, "EXPECTED ");
    p = put_commas64(p, expected);
    p = put_str(p, " HASHES");
    *p = '\0';
    txt(buf, 2, 15, PAL0);

    if (last_rate_hz > 0) {
        uint32_t secs = (uint32_t)(expected / last_rate_hz);

        p = buf;
        p = put_str(p, "AT ");
        p = put_rate(p, last_rate_hz);
        p = put_str(p, "  ->  ~");
        p = put_secs(p, secs);
        *p = '\0';
        txt(buf, 2, 16, PAL0);
    } else {
        txt("RATE MEASURED DURING THE FIRST SOLVE", 2, 16, PAL0);
    }

    marker = 4 + (difficulty - DIFF_MIN) * 29 / (DIFF_MAX - DIFF_MIN);
    solid((u16)marker, 17, 1, 1, UI_TILE_INDEX);

    txt("1", 2, 19, PAL0);
    txt("32", 37, 19, PAL0);

    p = buf;
    p = put_str(p, "CHALLENGE ");
    p = put_u32(p, (uint32_t)raw_len);
    p = put_str(p, " BYTES   NONCE ");
    p = put_str(p, use_le ? "LE" : "BE");
    *p = '\0';
    txt(buf, 2, 21, PAL0);

    draw_notice(22);

    txt("UP/DOWN DIFF   A/START SOLVE   B BACK", 2, 24, PAL0);
}

/* ------------------------------------------------------------------ */
/* Solving                                                             */
/* ------------------------------------------------------------------ */

static void update_stats(uint32_t now) {
    uint32_t dt = now - last_stat_tick;
    unsigned long long da = attempts - last_stat_attempts;
    uint32_t total = now - solve_start_tick;

    if (dt > 0) {
        unsigned long long r = da * SUBTICKPERSECOND / dt;

        rate_hz = (r > 0xffffffffull) ? 0xffffffffu : (uint32_t)r;
    }
    if (total > 0) {
        unsigned long long r = attempts * SUBTICKPERSECOND / total;

        avg_hz = (r > 0xffffffffull) ? 0xffffffffu : (uint32_t)r;
    }

    last_stat_tick     = now;
    last_stat_attempts = (uint32_t)attempts;
}

static void draw_solve(void) {
    char buf[96];
    char *p;
    unsigned long long expected = expected_hits();
    unsigned long long pct;
    uint32_t now = getSubTick();
    uint32_t elapsed = (now - solve_start_tick) / SUBTICKPERSECOND;
    static const char spin[] = "|/-\\";
    char sp[2];

    screen_begin(&bg_solve);

    txt("SOLVING", 2, 6, PAL2);
    sp[0] = spin[(now / (SUBTICKPERSECOND / 2)) & 3];
    sp[1] = '\0';
    txt(sp, 37, 6, PAL2);

    txt("DIFFICULTY", 2, 8, PAL2);
    p = buf;
    p = put_u32(p, (uint32_t)difficulty);
    *p = '\0';
    txt_right(buf, 37, 8, PAL0);

    txt("NONCE", 2, 9, PAL2);
    p = buf;
    p = put_hex8(p, nonce);
    *p = '\0';
    txt_right(buf, 37, 9, PAL0);

    txt("HASHES", 2, 11, PAL2);
    p = buf;
    p = put_commas64(p, attempts);
    *p = '\0';
    txt_right(buf, 37, 11, PAL0);

    txt("RATE", 2, 12, PAL2);
    p = buf;
    p = put_rate(p, rate_hz);
    *p = '\0';
    txt_right(buf, 37, 12, PAL0);

    txt("ELAPSED", 2, 13, PAL2);
    p = buf;
    p = put_secs(p, elapsed);
    *p = '\0';
    txt_right(buf, 37, 13, PAL0);

    /* Progress groove (rows 14-15) and a gold fill. */
    pct = expected ? (attempts * 100ull) / expected : 0;
    if (pct > 100) {
        pct = 100;
    }
    solid(3, 14, 33, 2, UI_TILE_INDEX + 1);
    solid(3, 14, (u16)(33 * pct / 100), 2, UI_TILE_INDEX);

    p = buf;
    p = put_u32(p, (uint32_t)pct);
    *p++ = '%';
    *p = '\0';
    txt_right(buf, 37, 16, PAL0);

    txt("EXPECTED", 2, 17, PAL2);
    p = buf;
    p = put_commas64(p, expected);
    p = put_str(p, "   AVG ");
    p = put_rate(p, avg_hz);
    *p = '\0';
    txt_fill(buf, 11, 17, 26, PAL0);

    txt("START STOP AND GO BACK", 2, 20, PAL0);
    txt("THE PAD ANSWERS BETWEEN CHUNKS", 2, 21, PAL0);
    txt(music_on ? "MUSIC ON  -  MODE MUTES"
                 : "MUSIC MUTED  -  MODE PLAYS", 2, 23, PAL2);
}

static void solve_frame(void) {
    uint32_t t0 = getSubTick();

    if (btn_pressed & BUTTON_START) {
        uint32_t now = getSubTick();

        done_ticks    = now - solve_start_tick;
        done_attempts = attempts;
        if (done_ticks == 0) {
            done_ticks = 1;
        }
        last_rate_hz = (uint32_t)((done_attempts * SUBTICKPERSECOND) /
                                  done_ticks);
        update_stats(now);
        state = ST_DIFF;
        dirty = 1;
        set_notice("STOPPED - DIFFICULTY STILL HERE");
        return;
    }

    while ((int32_t)(getSubTick() - t0) <
           (int32_t)(SUBTICKPERSECOND / 60)) {
        uint32_t next = nonce;
        uint32_t tries = 0;
        int hit;

        hit = md_sha_scan(&sha, difficulty, nonce, CHUNK, &next, &tries,
                          found_digest);
        nonce     = next;
        attempts += tries;

        if (hit) {
            uint32_t now = getSubTick();

            found_nonce   = next - 1u;
            done_ticks    = now - solve_start_tick;
            done_attempts = attempts;
            if (done_ticks == 0) {
                done_ticks = 1;
            }
            last_rate_hz = (uint32_t)((done_attempts * SUBTICKPERSECOND) /
                                      done_ticks);
            state = ST_DONE;
            dirty = 1;
            return;
        }
    }

    {
        uint32_t now = getSubTick();

        if ((uint32_t)(now - last_render_tick) >= SUBTICKPERSECOND) {
            update_stats(now);
            last_render_tick = now;
            dirty = 1;
        }
    }
}

/* ------------------------------------------------------------------ */
/* Done                                                                */
/* ------------------------------------------------------------------ */

static void draw_done(void) {
    char buf[96];
    char resp[65];
    char half[33];
    char *p;
    uint32_t secs = done_ticks / SUBTICKPERSECOND;
    uint32_t rate = secs ? (uint32_t)(done_attempts / secs) : 0;
    int i;

    screen_begin(&bg_done);

    txt("SOLVED", 2, 6, PAL2);

    txt("NONCE", 2, 8, PAL2);
    p = buf;
    p = put_u64(p, found_nonce);
    p = put_str(p, "   (0x");
    p = put_hex8(p, found_nonce);
    *p++ = ')';
    *p = '\0';
    txt_fill(buf, 9, 8, 30, PAL0);

    txt("RESPONSE (SHA-256)", 2, 11, PAL2);
    md_sha_format(found_digest, resp);
    for (i = 0; i < 2; i++) {
        int j;

        for (j = 0; j < 32; j++) {
            half[j] = resp[i * 32 + j];
        }
        half[32] = '\0';
        txt(half, 2, (u16)(12 + i), PAL0);
    }

    p = buf;
    p = put_str(p, "TIME ");
    p = put_secs(p, secs);
    p = put_str(p, "   RATE ");
    p = put_rate(p, rate);
    *p = '\0';
    txt(buf, 2, 15, PAL0);

    p = buf;
    p = put_str(p, "HASHES ");
    p = put_commas64(p, done_attempts);
    p = put_str(p, "   EXPECTED ");
    p = put_commas64(p, expected_hits());
    *p = '\0';
    txt(buf, 2, 16, PAL0);

    txt("A SOLVE AGAIN", 2, 19, PAL0);
    txt("B CHANGE DIFFICULTY", 2, 20, PAL0);
    txt("START NEW CHALLENGE", 2, 21, PAL2);
    txt("PASS-CHALLENGE WANTS THIS RESPONSE", 2, 23, PAL0);
}

/* ------------------------------------------------------------------ */
/* Selftest failure                                                    */
/* ------------------------------------------------------------------ */

static void draw_failure(void) {
    char buf[64];
    char *p;

    screen_begin(&bg_solve);

    txt("SELFTEST FAILED", 2, 6, PAL3);
    txt("THE CONSOLE'S SHA-256 DOES NOT MATCH", 2, 9, PAL0);
    txt("THE HOST. DO NOT TRUST A SOLVE.", 2, 10, PAL0);

    p = buf;
    p = put_str(p, "CHECK ");
    p = put_u32(p, (uint32_t)selftest_rc);
    p = put_str(p, ": ");
    p = put_str(p, md_sha_check_name(selftest_rc));
    *p = '\0';
    txt(buf, 2, 12, PAL2);
    txt(selftest_why, 2, 14, PAL3);
}

/* ------------------------------------------------------------------ */
/* Actions                                                             */
/* ------------------------------------------------------------------ */

static void entry_handle(void) {
    if (btn_pressed & BUTTON_A) {
        append_digit(key_sel);
        dirty = 1;
    }
    if (btn_pressed & BUTTON_B) {
        delete_digit();
        dirty = 1;
    }
    if (btn_pressed & BUTTON_UP) {
        key_sel = (key_sel + 12) & 15;
        dirty = 1;
    }
    if (btn_pressed & BUTTON_DOWN) {
        key_sel = (key_sel + 4) & 15;
        dirty = 1;
    }
    if (btn_pressed & BUTTON_LEFT) {
        key_sel = (key_sel + 15) & 15;
        dirty = 1;
    }
    if (btn_pressed & BUTTON_RIGHT) {
        key_sel = (key_sel + 1) & 15;
        dirty = 1;
    }
    if (btn_pressed & (BUTTON_C | BUTTON_START)) {
        if (!challenge_ready()) {
            set_notice("TYPE AN EVEN NUMBER OF HEX DIGITS");
            dirty = 1;
        } else if (prepare_challenge() != 0) {
            set_notice("CHALLENGE IS TOO LONG");
            dirty = 1;
        } else {
            state = ST_DIFF;
            dirty = 1;
        }
    }
}

static void diff_handle(void) {
    int changed = 0;

    if (btn_pressed & BUTTON_UP) {
        difficulty++;
        rep_up = 18;
        changed = 1;
    } else if ((joy_now & BUTTON_UP) && rep_up) {
        rep_up--;
        if (rep_up == 0) {
            difficulty++;
            rep_up = 4;
            changed = 1;
        }
    }
    if (btn_pressed & BUTTON_DOWN) {
        difficulty--;
        rep_down = 18;
        changed = 1;
    } else if ((joy_now & BUTTON_DOWN) && rep_down) {
        rep_down--;
        if (rep_down == 0) {
            difficulty--;
            rep_down = 4;
            changed = 1;
        }
    }

    if (difficulty < DIFF_MIN) difficulty = DIFF_MIN;
    if (difficulty > DIFF_MAX) difficulty = DIFF_MAX;
    if (changed) {
        dirty = 1;
    }

    if (btn_pressed & (BUTTON_A | BUTTON_START)) {
        if (sha_ready) {
            nonce              = 0;
            attempts           = 0;
            rate_hz            = 0;
            avg_hz             = 0;
            solve_start_tick   = getSubTick();
            last_stat_tick     = solve_start_tick;
            last_stat_attempts = 0;
            last_render_tick   = solve_start_tick;
            state = ST_SOLVE;
            dirty = 1;
        }
    }
    if (btn_pressed & BUTTON_B) {
        state = ST_ENTRY;
        dirty = 1;
    }
}

static void done_handle(void) {
    if (btn_pressed & BUTTON_START) {
        hex_len = 0;
        hex[0]  = '\0';
        key_sel = 0;
        state = ST_ENTRY;
        dirty = 1;
        return;
    }
    if (btn_pressed & (BUTTON_A | BUTTON_B)) {
        state = ST_DIFF;
        dirty = 1;
    }
}

/* ------------------------------------------------------------------ */
/* Main                                                                */
/* ------------------------------------------------------------------ */

int main(bool hardReset) {
    (void)hardReset;

    VDP_setScreenWidth320();
    VDP_setScreenHeight224();
    PAL_setColor(0, PAL_BG);
    PAL_setColor(15, PAL_WHITE);
    PAL_setColor(16 + 15, PAL_GOLD);
    PAL_setColor(16 + 14, PAL_AMBER);
    PAL_setColor(32 + 15, PAL_GOLD);
    PAL_setColor(32 + 14, PAL_AMBER);
    PAL_setColor(48 + 15, PAL_RED);
    VDP_setBackgroundColor(0);
    VDP_setTextPlane(BG_A);
    VDP_setTextPalette(PAL0);
    VDP_clearPlane(BG_A, TRUE);
    VDP_clearPlane(BG_B, TRUE);

    VDP_loadTileSet(ui_tiles.tileset, UI_TILE_INDEX, DMA);
    VDP_loadTileSet(bigdigits.tileset, BIGDIGIT_TILE_INDEX, DMA);

    pick_pad();

    /* The Z80 plays the music; the 68000 stays free for the hash. */
    XGM2_play(music);

    selftest_rc = (uint8_t)md_sha_selftest(selftest_why,
                                           (int)sizeof selftest_why);
    if (selftest_rc != 0) {
        state = ST_FAIL;
    }

    hex[0] = '\0';
    hex_len = 0;
    key_sel = 0;
    use_le = 0;
    notice[0] = '\0';

    for (;;) {
        SYS_doVBlankProcess();
        input_poll();

        if (notice_left > 0) {
            notice_left--;
        }

        if (btn_pressed & BUTTON_MODE) {
            if (music_on) {
                XGM2_pause();
            } else {
                XGM2_resume();
            }
            music_on = !music_on;
            dirty = 1;
        }

        switch (state) {
        case ST_ENTRY:
            entry_handle();
            break;
        case ST_DIFF:
            diff_handle();
            break;
        case ST_SOLVE:
            solve_frame();
            break;
        case ST_DONE:
            done_handle();
            break;
        case ST_FAIL:
            break;
        }

        if (dirty) {
            switch (state) {
            case ST_ENTRY:
                draw_entry();
                break;
            case ST_DIFF:
                draw_difficulty();
                break;
            case ST_SOLVE:
                draw_solve();
                break;
            case ST_DONE:
                draw_done();
                break;
            case ST_FAIL:
                draw_failure();
                break;
            }
            dirty = 0;
        }
    }

    return 0;
}

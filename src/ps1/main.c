/* main.c - Anubis sha256 solver for the Sony PlayStation.
 *
 * What it does:
 *
 *   1. You type the 32-byte Anubis challenge (64 hex digits) with the pad,
 *      one button per digit, on an on-screen keypad.
 *   2. You pick the leading-zero-bit difficulty with up/down on the d-pad.
 *   3. It scans nonces, showing hashes/s and an ETA, and prints the winning
 *      nonce and the 32-byte response (the digest) when it finds one.
 *
 * Why the buttons are grouped: there are exactly 16 buttons on a digital pad
 * and exactly 16 hex digits. Digits count 0..3 on the face buttons, 4..7 on
 * the shoulders, 8..B on the d-pad, C..F on Select/L3/R3/Start. The keypad is
 * drawn on screen, so nothing has to be memorised. Digits are committed on
 * release, which makes the two-chord functions (L1+R1 delete, L2+R2 OK)
 * reliable even when the second shoulder arrives a frame late.
 *
 * The challenge is always one SHA-256 block (32 bytes + 4-byte nonce), so
 * sha256_ps1.c can skip the second compression and the 64-bit length math.
 *
 * Part of anubis-solver; MIT + attribution, see LICENSE.
 */
#include <stdint.h>
#include <string.h>

#include <psxetc.h>
#include <psxgpu.h>
#include <psxpad.h>

#include "fmt.h"
#include "pad.h"
#include "sha256_ps1.h"
#include "ui.h"

#define HEX_MAX 64
#define DIFF_MIN 1
#define DIFF_MAX 32
#define CHUNK 128

/* Colours (0-255 per channel) */
#define C_BG_R 8
#define C_BG_G 6
#define C_BG_B 18

static int hexval(char c);

typedef enum {
    ST_ENTRY,
    ST_DIFF,
    ST_SOLVE,
    ST_DONE,
} state_t;

static state_t state = ST_ENTRY;
static ps1_pad_t pad;

static char hex[HEX_MAX + 1];
static int  hex_len;
static uint8_t raw[PS1_SHA_MAX_RAW];
static int  raw_len;
static int  use_le;

static int difficulty = 20;
static ps1_sha_ctx sha;
static int  sha_ready;

static uint32_t nonce;
static uint64_t attempts;
static uint32_t solve_start_frame;
static uint32_t last_stat_frame;
static uint32_t last_stat_attempts;
static uint32_t last_render_frame;
static uint32_t rate_hz;
static uint32_t avg_hz;
static uint32_t last_rate_hz;

static uint32_t found_nonce;
static uint8_t  found_digest[32];
static uint32_t done_frames;
static uint64_t done_attempts;

static int      cursor;        /* insertion point in hex[], 0..hex_len */
static uint32_t ls_next;       /* next frame the left stick may move the caret */
static int      ls_dir;        /* -1 left, +1 right, 0 released */

static uint16_t pending;
static uint16_t consumed;
static int      last_digit;
static uint32_t last_digit_frame;

static char     notice[96];
static uint32_t notice_until;

static int      selftest_rc;
static char     selftest_why[160];

static uint32_t up_next, down_next;
static uint32_t del_next;

/* Spin-to-delete. The right stick has no digit of its own, so a full turn is
 * the one input that can mean "backspace" without stealing a button from the
 * keypad. A turn is counted as four quadrant changes in the same direction,
 * sampled at 60 Hz while the stick is outside the dead zone, so a slow or fast
 * turn both register and a straight flick does not. Left stick is left alone
 * for later use (scrubbing the hex field, maybe). */
#define STICK_MID    128
#define STICK_DEAD   56      /* corner bands: must clear this on both axes */
#define SPIN_STEPS   4       /* quadrants in one direction = one full turn */
#define SPIN_RELEASE 12      /* frames inside the dead zone that reset a turn */

static int      spin_quad = -1;   /* last corner quadrant, -1 = centred */
static int      spin_dir;         /* +1 or -1, 0 unknown */
static int      spin_steps;
static int      spin_idle;        /* frames spent without a quadrant */
static uint32_t spin_fired;

/* The 16 buttons in digit order: 0..F. */
static const uint16_t DIGIT_BTN[16] = {
    PAD_CROSS, PAD_CIRCLE, PAD_TRIANGLE, PAD_SQUARE,
    PAD_L2,    PAD_L1,     PAD_R1,       PAD_R2,
    PAD_UP,    PAD_RIGHT,  PAD_DOWN,     PAD_LEFT,
    PAD_SELECT, PAD_START, PAD_L3,       PAD_R3,
};

static const char *const KEY_LABEL[16] = {
    "X 0",   "O 1",   "TRI 2", "SQR 3",
    "L2 4",  "L1 5",  "R1 6",  "R2 7",
    "UP 8",  "RT 9",  "DN A",  "LT B",
    "SEL C", "STA D", "L3 E",  "R3 F",
};

static const char HEXDIG[] = "0123456789abcdef";

static const uint16_t CH_DEL = PAD_L1 | PAD_R1;
static const uint16_t CH_OK  = PAD_L2 | PAD_R2;

static int refresh_hz(void) {
    return (GetVideoMode() == MODE_PAL) ? 50 : 60;
}

static int digit_from_button(uint16_t b) {
    int i;

    for (i = 0; i < 16; i++) {
        if (DIGIT_BTN[i] == b) {
            return i;
        }
    }
    return -1;
}

static void set_notice(const char *s, uint32_t frame) {
    int i;

    for (i = 0; i < (int)sizeof notice - 1 && s[i] != '\0'; i++) {
        notice[i] = s[i];
    }
    notice[i] = '\0';
    notice_until = frame + refresh_hz() * 2;
}

/* ------------------------------------------------------------------ */
/* Header and chrome                                                   */
/* ------------------------------------------------------------------ */

/* Television sets cut the top and bottom of a 320x240 frame. Everything the
 * player must read stays inside y = 16 .. 222; the rest of the framebuffer is
 * overscan and may not be visible at all. */
static void draw_header(const char *mode, int r, int g, int b) {
    ui_box(0, 16, 320, 18, 32, 18, 58, 2);
    ui_box(0, 34, 320, 2, r, g, b, 2);
    ui_text(6, 21, 0, "ANUBIS PS1");
    ui_text_right(312, 21, 0, mode);
}

static void draw_notice(uint32_t frame) {
    if (notice[0] != '\0' && (int32_t)(notice_until - frame) > 0) {
        ui_box(4, 204, 312, 18, 70, 30, 30, 2);
        ui_text(12, 209, 0, notice);
    }
}

/* ------------------------------------------------------------------ */
/* Entry screen                                                        */
/* ------------------------------------------------------------------ */

static void draw_keypad(uint32_t frame) {
    static const int ROW_R[4] = { 26, 62, 26, 96 };
    static const int ROW_G[4] = { 62, 44, 92, 58 };
    static const int ROW_B[4] = { 140, 120, 70, 26 };
    int i;

    for (i = 0; i < 16; i++) {
        int row = i / 4;
        int col = i % 4;
        int x = 4 + col * 79;
        int y = 86 + row * 24;
        int pressed = (pad.held & DIGIT_BTN[i]) != 0;
        int pending_here = (pending & DIGIT_BTN[i]) != 0;
        int flashing = (last_digit == i) &&
                       ((uint32_t)(frame - last_digit_frame) < 18u);

        ui_box(x, y, 75, 21,
               ROW_R[row] + (pressed ? 45 : 0),
               ROW_G[row] + (pressed ? 40 : 0),
               ROW_B[row] + (pressed ? 35 : 0), 1);

        if (flashing) {
            ui_frame(x, y, 75, 21, 255, 220, 80, 0);
        } else if (pending_here || pressed) {
            ui_frame(x, y, 75, 21, 230, 230, 230, 0);
        }

        ui_text(x + 7, y + 7, 0, KEY_LABEL[i]);
    }
}

static void draw_entry(uint32_t frame) {
    char line[48];
    char buf[48];
    char *p;
    int n1;

    draw_header("CHALLENGE", 120, 80, 190);

    /* count */
    p = buf;
    p = fmt_u32(p, (uint32_t)hex_len);
    *p++ = '/';
    p = fmt_u32(p, HEX_MAX);
    *p = '\0';
    ui_text(8, 42, 0, "CHALLENGE (hex)");
    ui_text_right(312, 42, 0, buf);

    /* two lines of 32 */
    n1 = hex_len < 32 ? hex_len : 32;
    memcpy(line, hex, (size_t)n1);
    line[n1] = '\0';
    if (hex_len <= 32) {
        line[n1]     = '_';
        line[n1 + 1] = '\0';
    }
    ui_text(8, 54, 0, line);

    if (hex_len > 32) {
        int n2 = hex_len - 32;

        memcpy(line, hex + 32, (size_t)n2);
        line[n2] = '\0';
        if (hex_len < HEX_MAX) {
            line[n2]     = '_';
            line[n2 + 1] = '\0';
        }
        ui_text(8, 64, 0, line);
    } else {
        ui_text(8, 64, 0, " ");
    }

    /* caret: a 7x2 bar under the character cell the next digit goes into */
    {
        int c_line = cursor / 32;
        int c_col  = cursor % 32;

        if (c_line > 1) {
            c_line = 1;
            c_col  = 31;
        }
        ui_box(8 + c_col * 8, 54 + c_line * 10 + 9, 7, 2, 255, 210, 80, 1);
    }

    /* nonce order + last digit */
    p = buf;
    p = fmt_str(p, "last ");
    if (last_digit >= 0 && hex_len > 0) {
        *p++ = HEXDIG[last_digit];
    } else {
        *p++ = '-';
    }
    p = fmt_str(p, "   order ");
    if (hex_len >= 2) {
        int idx = ((hex_len / 2) - 1) * 2;
        int b   = (hexval(hex[idx]) << 4) | hexval(hex[idx + 1]);
        int le  = b >= 0x80;

        p = fmt_str(p, le ? "LE" : "BE");
        p = fmt_str(p, le ? " (last byte >=80)" : " (last byte <80)");
    } else {
        p = fmt_str(p, "?");
    }
    *p = '\0';
    ui_text(8, 76, 0, buf);

    draw_keypad(frame);
    /* The spin hint only appears when a pad actually reports stick axes. The
     * BIOS pad driver never asks for analog mode, so on a stock DualShock this
     * stays hidden and the buttons are the whole interface. */
    if (pad.analog) {
        ui_text(8, 184, 0, "spin R stick  delete last digit");
        ui_text(8, 194, 0, "L1+R1 delete (hold)  L2+R2 next");
    } else {
        ui_text(8, 184, 0, "L1+R1 delete (hold)");
        ui_text(8, 194, 0, "L2+R2 next   (one press each)");
    }

    if (pad.present && pad.ready) {
        ui_text(8, 204, 0, ps1_pad_type_name(pad.type));
        ui_text_right(312, 204, 0,
                      pad.analog ? "125 Hz, port 1/2 + sticks"
                                 : "125 Hz, no analog mode");
    } else if (pad.present) {
        /* Talking, but still in config mode: the handshake is running. */
        ui_box(4, 200, 312, 14, 20, 45, 60, 2);
        ui_text(8, 203, 0, "PAD FOUND - ASKING FOR ANALOG MODE");
    } else {
        ui_box(4, 200, 312, 14, 90, 20, 20, 2);
        ui_text(8, 203, 0, "NO CONTROLLER - PORT 1 OR 2");
    }
}
/* ------------------------------------------------------------------ */
/* Difficulty screen                                                   */
/* ------------------------------------------------------------------ */

static void draw_big_number(int value, int x, int y, int scale) {
    int d2 = value % 10;
    int d1 = value / 10;
    int w;

    if (d1 == 0) {
        ui_big_digit(x, y, d2, scale, 255, 210, 80);
    } else {
        w = 5 * scale;
        ui_big_digit(x, y, d1, scale, 255, 210, 80);
        ui_big_digit(x + w + 2 * scale, y, d2, scale, 255, 210, 80);
    }
}

static void draw_diff(uint32_t frame) {
    char buf[96];
    char *p;
    uint64_t expected;
    uint32_t secs = 0;
    int bar_x = 8, bar_w = 304;
    int marker;

    draw_header("DIFFICULTY", 120, 80, 190);
    ui_text(8, 42, 0, "leading zero bits the digest must have");
    {
        int s = 5;
        int w = (difficulty >= 10) ? (12 * s) : (5 * s);

        draw_big_number(difficulty, (320 - w) / 2, 54, s);
    }

    expected = (difficulty >= 32) ? (1ull << 32) : (1ull << difficulty);
    p = buf;
    p = fmt_str(p, "expected ");
    p = fmt_commas64(p, expected);
    p = fmt_str(p, " hashes");
    *p = '\0';
    ui_text(8, 108, 0, buf);

    if (last_rate_hz > 0) {
        secs = (uint32_t)(expected / last_rate_hz);
        p = buf;
        p = fmt_str(p, "at ");
        p = fmt_rate(p, last_rate_hz);
        p = fmt_str(p, "  ->  ~");
        p = fmt_secs(p, secs);
        *p = '\0';
        ui_text(8, 120, 0, buf);
    } else {
        ui_text(8, 120, 0, "rate measured during the first solve");
    }

    /* difficulty scale 1..32 */
    ui_box(bar_x, 138, bar_w, 10, 26, 26, 40, 2);
    marker = bar_x + ((difficulty - 1) * (bar_w - 4)) / (DIFF_MAX - 1);
    ui_box(marker, 135, 4, 16, 255, 210, 80, 1);
    ui_text(8, 148, 0, "UP / DOWN   change difficulty");

    p = buf;
    p = fmt_str(p, "challenge ");
    p = fmt_u32(p, (uint32_t)raw_len);
    p = fmt_str(p, " bytes, nonce ");
    p = fmt_str(p, use_le ? "little-endian" : "big-endian");
    *p = '\0';
    ui_text(8, 160, 0, buf);

    ui_box(8, 174, 304, 26, 18, 50, 30, 2);
    ui_text(16, 180, 0, "X  or  L2+R2   start solving");
    ui_text(16, 190, 0, "L1+R1          back to challenge");

    draw_notice(frame);
}

/* ------------------------------------------------------------------ */
/* Solving screen                                                      */
/* ------------------------------------------------------------------ */

static uint64_t expected_hits(void) {
    return (difficulty >= 32) ? (1ull << 32) : (1ull << difficulty);
}

static void update_stats(uint32_t frame) {
    uint32_t df    = frame - last_stat_frame;
    uint32_t da    = (uint32_t)attempts - last_stat_attempts;
    uint32_t total = frame - solve_start_frame;
    uint32_t r;

    if (df == 0) {
        return;
    }
    r = (uint32_t)(((uint64_t)da * (uint32_t)refresh_hz()) / df);
    rate_hz = r;

    if (total > 0) {
        avg_hz = (uint32_t)((attempts * (uint32_t)refresh_hz()) / total);
        if (avg_hz > 4000000000u) {
            avg_hz = 4000000000u;
        }
    }

    last_stat_frame    = frame;
    last_stat_attempts = (uint32_t)attempts;
}

static void draw_solve(uint32_t frame) {
    char buf[128];
    char *p;
    uint64_t expected = expected_hits();
    uint64_t pct;
    uint32_t elapsed = (frame - solve_start_frame) / (uint32_t)refresh_hz();
    uint32_t eta = 0;

    draw_header("SOLVING", 70, 200, 110);

    p = buf;
    p = fmt_str(p, "difficulty ");
    p = fmt_u32(p, (uint32_t)difficulty);
    p = fmt_str(p, "   nonce 0x");
    p = fmt_hex8(p, nonce);
    *p = '\0';
    ui_text(8, 42, 0, buf);

    ui_box(8, 52, 304, 2, 70, 50, 110, 2);

    p = buf;
    p = fmt_str(p, "hashes   ");
    p = fmt_commas64(p, attempts);
    *p = '\0';
    ui_text(8, 60, 0, buf);

    p = buf;
    p = fmt_str(p, "rate     ");
    p = fmt_rate(p, rate_hz);
    *p = '\0';
    ui_text(8, 72, 0, buf);

    p = buf;
    p = fmt_str(p, "average  ");
    p = fmt_rate(p, avg_hz);
    *p = '\0';
    ui_text(8, 84, 0, buf);

    p = buf;
    p = fmt_str(p, "elapsed  ");
    p = fmt_secs(p, elapsed);
    *p = '\0';
    ui_text(8, 96, 0, buf);

    /* Expected hashes are an average, not a deadline: each nonce is an
     * independent trial, so the mean *remaining* work is 2^difficulty no matter
     * how far the scan has gone. Before the average point count down to it;
     * after it, say so and quote another full average span, instead of sitting
     * at "0s" and looking finished. */
    if (rate_hz > 0) {
        uint64_t remain = attempts < expected ? expected - attempts : expected;

        eta = (uint32_t)(remain / rate_hz);
        p = buf;
        p = fmt_str(p, "ETA      ~");
        p = fmt_secs(p, eta);
        if (attempts >= expected) {
            p = fmt_str(p, " more (past avg)");
        }
        *p = '\0';
    } else {
        p = buf;
        p = fmt_str(p, "ETA      measuring...");
        *p = '\0';
    }
    ui_text(8, 108, 0, buf);

    /* The bar fills at the average point and stays full; the number keeps
     * climbing so an overdue scan is visible as such. */
    pct = expected ? (attempts * 100u) / expected : 0;
    ui_bar(8, 124, 304, 16, pct > 100 ? 100 : (int)pct, 70, 200, 110,
           24, 24, 36);

    p = buf;
    p = fmt_str(p, "expected ");
    p = fmt_commas64(p, expected);
    p = fmt_str(p, "   done ");
    p = fmt_u32(p, (uint32_t)pct);
    *p++ = '%';
    *p = '\0';
    ui_text(8, 146, 0, buf);

    /* The one key that matters while mining. */
    ui_box(8, 162, 304, 34, 70, 24, 24, 2);
    ui_text(20, 170, 0, "X   stop and go back");
    ui_text(20, 182, 0, "the pad still answers between chunks");

    draw_notice(frame);
}

/* ------------------------------------------------------------------ */
/* Done screen                                                         */
/* ------------------------------------------------------------------ */

static void draw_done(uint32_t frame) {
    char buf[128];
    char *p;
    uint32_t secs = done_frames / (uint32_t)refresh_hz();
    uint32_t rate = secs ? (uint32_t)(done_attempts / secs) : 0;
    int i;

    draw_header("SOLVED", 70, 200, 110);

    p = buf;
    p = fmt_str(p, "nonce  ");
    p = fmt_u64(p, found_nonce);
    p = fmt_str(p, "   (0x");
    p = fmt_hex8(p, found_nonce);
    *p++ = ')';
    *p = '\0';
    ui_text(8, 42, 0, buf);

    /* 32 bytes -> 64 hex characters, drawn as two lines of 32. */
    ui_text(8, 54, 0, "response (sha256)");
    {
        char resp[65];
        char half[33];

        ps1_sha_format(found_digest, resp);
        for (i = 0; i < 2; i++) {
            memcpy(half, resp + i * 32, 32);
            half[32] = '\0';
            ui_text(8, 64 + i * 10, 0, half);
        }
    }

    p = buf;
    p = fmt_str(p, "time ");
    p = fmt_secs(p, secs);
    p = fmt_str(p, "   rate ");
    p = fmt_rate(p, rate);
    *p = '\0';
    ui_text(8, 88, 0, buf);

    p = buf;
    p = fmt_str(p, "hashes ");
    p = fmt_commas64(p, done_attempts);
    p = fmt_str(p, "   expected ");
    p = fmt_commas64(p, expected_hits());
    *p = '\0';
    ui_text(8, 98, 0, buf);

    ui_box(8, 110, 304, 34, 18, 50, 30, 2);
    ui_text(16, 116, 0, "pass-challenge needs this response");
    ui_text(16, 126, 0, "and the nonce above, as decimal.");

    ui_text(8, 152, 0, "X      change difficulty, solve again");
    ui_text(8, 164, 0, "START  enter a new challenge");
    ui_text(8, 176, 0, "SELECT back to difficulty");

    ui_text(8, 192, 0, "a proof of work, on a 33 MHz console.");

    draw_notice(frame);
}

/* ------------------------------------------------------------------ */
/* Actions                                                             */
/* ------------------------------------------------------------------ */

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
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
    if (raw_len > PS1_SHA_MAX_RAW) {
        return -1;
    }
    for (i = 0; i < raw_len; i++) {
        raw[i] = (uint8_t)((hexval(hex[i * 2]) << 4) | hexval(hex[i * 2 + 1]));
    }
    use_le = raw_len > 0 && raw[raw_len - 1] >= 0x80;
    if (ps1_sha_setup(&sha, raw, raw_len, use_le) != 0) {
        return -1;
    }
    sha_ready = 1;
    return 0;
}

static void append_digit(int d, uint32_t frame) {
    int i;

    if (d < 0 || hex_len >= HEX_MAX) {
        return;
    }
    /* Insert at the caret, so a digit can be fixed in the middle of a long
     * challenge instead of only at the end. */
    for (i = hex_len; i > cursor; i--) {
        hex[i] = hex[i - 1];
    }
    hex[cursor] = HEXDIG[d];
    hex_len++;
    cursor++;
    hex[hex_len]     = '\0';
    last_digit       = d;
    last_digit_frame = frame;
}

/* Return 1 when the right stick just completed one full turn. */
static int stick_spin(uint32_t frame) {
    int dx = (int)pad.rs_x - STICK_MID;
    int dy = (int)pad.rs_y - STICK_MID;
    int q;

    int far = (dx > STICK_DEAD || dx < -STICK_DEAD) &&
              (dy > STICK_DEAD || dy < -STICK_DEAD);

    if (!pad.analog || !far) {
        /* centred (or no sticks at all): abandon a turn that has stalled */
        if (spin_quad >= 0 && ++spin_idle > SPIN_RELEASE) {
            spin_quad  = -1;
            spin_dir   = 0;
            spin_steps = 0;
        }
        return 0;
    }

    /* quadrants, counting counter-clockwise with y pointing down */
    q = (dx > 0) ? (dy > 0 ? 0 : 3) : (dy > 0 ? 1 : 2);
    spin_idle = 0;

    if (spin_quad < 0) {
        spin_quad  = q;
        spin_steps = 0;
        return 0;
    }
    if (q == spin_quad) {
        return 0;
    }

    {
        int delta = (q - spin_quad + 4) & 3;
        int dir   = (delta == 1) ? 1 : (delta == 3) ? -1 : 0;

        if (dir != 0 && dir == spin_dir) {
            spin_steps++;
        } else if (dir != 0) {
            spin_dir   = dir;
            spin_steps = 1;
        } else {
            /* a two-quadrant jump: the samples are too sparse to trust */
            spin_dir   = 0;
            spin_steps = 0;
        }
        spin_quad = q;

        if (spin_steps >= SPIN_STEPS && (int32_t)(frame - spin_fired) > 10) {
            spin_fired = frame;
            spin_quad  = -1;
            spin_dir   = 0;
            spin_steps = 0;
            return 1;
        }
    }
    return 0;
}

static void delete_digit(uint32_t frame) {
    int i;

    if (cursor > 0 && hex_len > 0) {
        for (i = cursor - 1; i < hex_len - 1; i++) {
            hex[i] = hex[i + 1];
        }
        hex_len--;
        cursor--;
        hex[hex_len] = '\0';
    }
    pending = 0;
    last_digit_frame = frame;
}

/* Left stick slides the caret; holding it scrolls. */
static void cursor_stick(uint32_t frame) {
    int dx = (int)pad.ls_x - 128;
    int dir = 0;

    if (pad.analog) {
        if (dx > 64) {
            dir = 1;
        } else if (dx < -64) {
            dir = -1;
        }
    }

    if (dir == 0) {
        ls_dir = 0;
        return;
    }
    if (dir != ls_dir) {
        ls_dir  = dir;
        ls_next = frame + 14;   /* first nudge is immediate, then it repeats */
    } else if ((int32_t)(frame - ls_next) < 0) {
        return;
    } else {
        ls_next = frame + 3;
    }

    if (dir > 0 && cursor < hex_len) {
        cursor++;
    } else if (dir < 0 && cursor > 0) {
        cursor--;
    }
}

static void begin_solve(uint32_t frame) {
    if (!challenge_ready()) {
        set_notice("enter the challenge first", frame);
        return;
    }
    if (prepare_challenge() != 0) {
        set_notice("challenge is longer than 51 bytes", frame);
        return;
    }

    nonce              = 0;
    attempts           = 0;
    rate_hz            = 0;
    avg_hz             = 0;
    solve_start_frame  = frame;
    last_stat_frame    = frame;
    last_stat_attempts = 0;
    last_render_frame  = frame;
    state              = ST_SOLVE;
    draw_solve(frame);
}

static void entry_handle(uint32_t frame) {
    uint16_t downs;
    uint16_t ups;
    int i;

    consumed = 0;

    cursor_stick(frame);

    /* Spin the right stick one full turn: delete, with no button spent. */
    if (stick_spin(frame)) {
        pending = 0;
        delete_digit(frame);
        return;
    }

    /* L1+R1 deletes; holding it repeats, which is what backspace does when a
     * 64-digit challenge has a typo early on. */
    if ((pad.held & CH_DEL) == CH_DEL) {
        consumed |= CH_DEL;
        pending  &= (uint16_t)~CH_DEL;
        if (pad.pressed & CH_DEL) {
            delete_digit(frame);
            del_next = frame + (uint32_t)(refresh_hz() / 3);
        } else if ((int32_t)(frame - del_next) >= 0) {
            delete_digit(frame);
            del_next = frame + 2;
        }
    } else if (((pad.held & CH_OK) == CH_OK) && (pad.pressed & CH_OK)) {
        consumed |= CH_OK;
        pending  &= (uint16_t)~CH_OK;
        if (challenge_ready()) {
            if (prepare_challenge() == 0) {
                state = ST_DIFF;
            } else {
                set_notice("challenge is longer than 51 bytes", frame);
            }
        } else {
            set_notice("type an even number of hex digits", frame);
        }
        return;
    }

    downs = (uint16_t)(pad.pressed & ~consumed);
    ups   = pad.released;

    for (i = 0; i < 16; i++) {
        uint16_t b = DIGIT_BTN[i];

        if (downs & b) {
            pending |= b;
        }
        if (ups & b) {
            if (pending & b) {
                append_digit(i, frame);
                pending &= (uint16_t)~b;
            }
        }
    }
}

static void diff_handle(uint32_t frame) {
    int changed = 0;

    if (pad.pressed & PAD_UP) {
        difficulty++;
        up_next = frame + 18;
        changed = 1;
    } else if ((pad.held & PAD_UP) && (int32_t)(frame - up_next) >= 0) {
        difficulty++;
        up_next = frame + 4;
        changed = 1;
    }

    if (pad.pressed & PAD_DOWN) {
        difficulty--;
        down_next = frame + 18;
        changed = 1;
    } else if ((pad.held & PAD_DOWN) && (int32_t)(frame - down_next) >= 0) {
        difficulty--;
        down_next = frame + 4;
        changed = 1;
    }

    if (difficulty < DIFF_MIN) difficulty = DIFF_MIN;
    if (difficulty > DIFF_MAX) difficulty = DIFF_MAX;
    (void)changed;

    if ((pad.pressed & PAD_CROSS) ||
        (((pad.held & CH_OK) == CH_OK) && (pad.pressed & CH_OK))) {
        begin_solve(frame);
        return;
    }
    if ((pad.pressed & PAD_START) ||
        (((pad.held & CH_DEL) == CH_DEL) && (pad.pressed & CH_DEL))) {
        state = ST_ENTRY;
        return;
    }
}

static void solve_chunk(void) {
    uint32_t next = nonce;
    uint32_t tries = 0;
    uint32_t frame;
    int hit;

    hit = ps1_sha_scan(&sha, difficulty, nonce, CHUNK, &next, &tries,
                       found_digest);
    nonce     = next;
    attempts += tries;

    if (hit) {
        uint32_t now = (uint32_t)VSync(-1);

        found_nonce   = next - 1u;
        done_frames   = now - solve_start_frame;
        done_attempts = attempts;
        if (done_frames == 0) {
            done_frames = 1;
        }
        last_rate_hz = (uint32_t)(attempts * (uint32_t)refresh_hz() /
                                  done_frames);
        state = ST_DONE;
        return;
    }

    ps1_pad_poll(&pad);

    if (pad.pressed & PAD_CROSS) {
        frame = (uint32_t)VSync(-1);
        done_frames   = frame - solve_start_frame;
        done_attempts = attempts;
        if (done_frames == 0) {
            done_frames = 1;
        }
        last_rate_hz = (uint32_t)(attempts * (uint32_t)refresh_hz() /
                                  done_frames);
        state = ST_DIFF;
        set_notice("stopped; the difficulty is still here", frame);
        return;
    }

    frame = (uint32_t)VSync(-1);
    if ((uint32_t)(frame - last_render_frame) >= 30u) {
        update_stats(frame);
        draw_solve(frame);
        ui_end();
        last_render_frame = frame;
    }
}

static void done_handle(uint32_t frame) {
    if (pad.pressed & PAD_START) {
        hex_len = 0;
        cursor  = 0;
        hex[0]  = '\0';
        last_digit = -1;
        pending = 0;
        state = ST_ENTRY;
        return;
    }
    if (pad.pressed & PAD_CROSS) {
        state = ST_DIFF;
        return;
    }
    if (pad.pressed & PAD_SELECT) {
        state = ST_DIFF;
        return;
    }
    (void)frame;
}

/* ------------------------------------------------------------------ */
/* Selftest screen                                                     */
/* ------------------------------------------------------------------ */

static void draw_selftest_failure(void) {
    char buf[64];
    char *p;

    ui_box(0, 0, 320, 240, 40, 0, 0, 3);
    ui_text(8, 24, 0, "SELFTEST FAILED");
    ui_text(8, 40, 0, "the console's SHA-256 does not match");
    ui_text(8, 50, 0, "the host. do not trust a solve.");

    p = buf;
    p = fmt_str(p, "check ");
    p = fmt_u32(p, (uint32_t)selftest_rc);
    p = fmt_str(p, ": ");
    p = fmt_str(p, ps1_sha_check_name(selftest_rc));
    *p = '\0';
    ui_text(8, 70, 0, buf);
    ui_text(8, 88, 0, selftest_why);
}

/* ------------------------------------------------------------------ */
/* Main                                                                */
/* ------------------------------------------------------------------ */

int main(int argc, const char **argv) {
    uint32_t frame;

    (void)argc;
    (void)argv;

    ui_init();
    ps1_pad_init();

    selftest_rc = ps1_sha_selftest(selftest_why, (int)sizeof selftest_why);
    if (selftest_rc != 0) {
        for (;;) {
            draw_selftest_failure();
            ui_end();
        }
    }

    hex[0]     = '\0';
    cursor     = 0;
    last_digit = -1;
    last_digit_frame = 0;
    notice[0]  = '\0';
    use_le     = 0;
    hex_len    = 0;
    pending    = 0;
    up_next    = 0;
    down_next  = 0;
    del_next   = 0;
    ls_dir     = 0;
    ls_next    = 0;

    for (;;) {
        frame = (uint32_t)VSync(-1);



        if (state == ST_SOLVE) {
            solve_chunk();
            continue;
        }

        ps1_pad_poll(&pad);

        switch (state) {
        case ST_ENTRY:
            entry_handle(frame);
            draw_entry(frame);
            break;
        case ST_DIFF:
            diff_handle(frame);
            draw_diff(frame);
            break;
        case ST_DONE:
            done_handle(frame);
            draw_done(frame);
            break;
        default:
            break;
        }

        ui_end();
    }

    return 0;
}

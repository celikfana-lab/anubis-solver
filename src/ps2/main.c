/* main.c - Anubis sha256 solver for the Sony PlayStation 2.
 *
 * Same job as the PS1 port, with more room and a faster CPU:
 *
 *   1. You type the 32-byte Anubis challenge (64 hex digits) with the pad,
 *      one button per digit, on an on-screen keypad.
 *   2. You pick the leading-zero-bit difficulty with up/down on the d-pad.
 *   3. It scans nonces, showing hashes/s and an ETA, and prints the winning
 *      nonce and the 32-byte response (the digest) when it finds one.
 *
 * The PS2 has exactly the same 16 pad buttons as the PS1, so the digit map is
 * unchanged: 0..3 on the face buttons, 4..7 on the shoulders, 8..B on the
 * d-pad, C..F on Select/L3/R3/Start. Digits are committed on release, which
 * keeps the two-chord functions (L1+R1 delete, L2+R2 OK) reliable even when
 * the second shoulder arrives a frame late.
 *
 * The challenge is always one SHA-256 block (32 bytes + 4-byte nonce), so
 * sha256_ps2.c skips the second compression and the 64-bit length math.
 *
 * Output of the build is an ELF (`anubis-solver.elf`) that ps2link, OPL or
 * PCSX2 can launch directly.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include <graph.h>
#include <kernel.h>
#include <stdint.h>
#include <string.h>
#include <timer.h>

#include <libpad.h>

#include "console.h"
#include "fmt.h"
#include "pad.h"
#include "sha256_ps2.h"
#ifndef PS2_NO_MMI
#include "sha256_ps2_mmi.h"
#endif

#define HEX_MAX 64
#define DIFF_MIN 1
#define DIFF_MAX 32
/* Hashes between pad polls. Big enough that the IOP round trip does not eat
 * the hash rate, small enough that a button press is felt within a frame or
 * two at the EE's rate. */
#define CHUNK 32768

/* Screen colours (0xRRGGBB, libdebug's font colour). */
#define COL_ENTRY 0x9fd0ff
#define COL_DIFF  0xffd479
#define COL_SOLVE 0x8fff9f
#define COL_DONE  0x9ffff0
#define COL_ERROR 0xff8080

typedef enum {
    ST_ENTRY,
    ST_DIFF,
    ST_SOLVE,
    ST_DONE,
} state_t;

static state_t state = ST_ENTRY;
static ps2_pad_t pad;
static int pad_init_rc;

static char hex[HEX_MAX + 1];
static int  hex_len;
static uint8_t raw[PS2_SHA_MAX_RAW];
static int  raw_len;
static int  use_le;

static int difficulty = 20;
static ps2_sha_ctx sha;
static int  sha_ready;

static uint32_t nonce;
static uint64_t attempts;
static uint32_t solve_start_ms;
static uint32_t last_stat_ms;
static uint32_t last_stat_attempts;
static uint32_t last_render_ms;
static uint32_t rate_hz;
static uint32_t avg_hz;
static uint32_t last_rate_hz;

static uint32_t found_nonce;
static uint8_t  found_digest[32];
static uint32_t done_ms;
static uint64_t done_attempts;

static int      cursor;        /* insertion point in hex[], 0..hex_len */
static uint32_t ls_next;       /* next ms the left stick may move the caret */
static int      ls_dir;        /* -1 left, +1 right, 0 released */

static uint16_t pending;
static uint16_t consumed;
static int      last_digit;
static uint32_t last_digit_ms;
static int      default_vector;   /* challenge is the built-in test vector */

static char     notice[96];
static uint32_t notice_until;

static int      selftest_rc;
static char     selftest_why[160];
static int      mmi_ok;
static char     mmi_why[96];

static uint32_t up_next, down_next, del_next;

/* Spin-to-delete. The right stick has no digit of its own, so a full turn is
 * the one input that can mean "backspace" without stealing a button from the
 * keypad. A turn is four quadrant changes in the same direction; the sampling
 * is the pad poll, which during entry is once a frame. */
#define STICK_MID    128
#define STICK_DEAD   56
#define SPIN_STEPS   4
#define SPIN_RELEASE 12

static int      spin_quad = -1;
static int      spin_dir;
static int      spin_steps;
static int      spin_idle;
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
/* Cross + Circle on the entry screen loads the fixed test vector. */
static const uint16_t CH_TEST = PAD_CROSS | PAD_CIRCLE;

/* A 32-byte challenge made of a repeating pattern. The last byte is 0xef, so
 * the nonce is little-endian. Cross+Circle loads it, and the result screen
 * compares the solve against the table below instead of asking a human to
 * check 64 hex digits on a television. */
static const char TEST_VECTOR_HEX[] =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

typedef struct {
    uint32_t nonce;
    const char *response;
} test_answer_t;

/* Filled from the host solver; entries are indexed by difficulty. */
static const test_answer_t TEST_ANSWERS[DIFF_MAX + 1] = {
    [1] = { 1u, "45468928bc0d62a4ad4edf1e001b792f263359455a18d8ccdea88ed390bb759f" },
    [2] = { 3u, "1f880b1657ce907deae6da65f87adb412d191ef0c204433f93383d55b484d6af" },
    [3] = { 3u, "1f880b1657ce907deae6da65f87adb412d191ef0c204433f93383d55b484d6af" },
    [4] = { 8u, "0c824ebe7ee33821d14f18ccc20ec90c84877f86f5b4254b74ff733665e180b8" },
    [5] = { 40u, "06d0999f12f22a98f2beab39a2bb5439b15939829211ee3b9a7064b9480d754f" },
    [6] = { 122u, "0199f20f74552aed89bde8e6eb4c2df0d23ab89f8c9c2cdfcce1ab6688cfccf4" },
    [7] = { 122u, "0199f20f74552aed89bde8e6eb4c2df0d23ab89f8c9c2cdfcce1ab6688cfccf4" },
    [8] = { 802u, "0075a2713d1f712b20912ecc86e0aee3e7b4701fc95b4d2acb9df733c649816c" },
    [9] = { 802u, "0075a2713d1f712b20912ecc86e0aee3e7b4701fc95b4d2acb9df733c649816c" },
    [10] = { 877u, "0039a58027fe3ac22c61695aca5b55d9b4d21d8221bdc5a03140e82d5a13006e" },
    [11] = { 972u, "001ae9378e53277b0ad06596f58765ee2d223818bfea075f45bf84aa215de189" },
    [12] = { 1206u, "00062e31d834e96a68e8095f4ffb2dc2aa07aa92ebeef233110f9b176f3a2eee" },
    [13] = { 1206u, "00062e31d834e96a68e8095f4ffb2dc2aa07aa92ebeef233110f9b176f3a2eee" },
    [14] = { 33547u, "0001c3a17a85fd96d2dbd2002a22e99309a2a44d97b9aaaa76ef45cfe2e641b8" },
    [15] = { 33547u, "0001c3a17a85fd96d2dbd2002a22e99309a2a44d97b9aaaa76ef45cfe2e641b8" },
    [16] = { 88446u, "000081e2b0b9706220737407c47baa30470ac4f670ae1b8a9c5a464e4e01bb68" },
    [17] = { 91880u, "0000035e8dc8ade2fcb30232d8d7c18eeed996f5a3c1c132eb5589449ca8e738" },
    [18] = { 91880u, "0000035e8dc8ade2fcb30232d8d7c18eeed996f5a3c1c132eb5589449ca8e738" },
    [19] = { 91880u, "0000035e8dc8ade2fcb30232d8d7c18eeed996f5a3c1c132eb5589449ca8e738" },
    [20] = { 91880u, "0000035e8dc8ade2fcb30232d8d7c18eeed996f5a3c1c132eb5589449ca8e738" },
    [21] = { 91880u, "0000035e8dc8ade2fcb30232d8d7c18eeed996f5a3c1c132eb5589449ca8e738" },
    [22] = { 91880u, "0000035e8dc8ade2fcb30232d8d7c18eeed996f5a3c1c132eb5589449ca8e738" },
    [23] = { 21259689u, "0000016094edcbc4bc8bbd2a0e4fa8daef4844afce12a434a4bda45d515026b0" },
    [24] = { 26992369u, "0000001395051a12f6598d8f8bf6ef73bc91a0ffce1ad8a3ce5b83d78de4c4e0" },
    [25] = { 26992369u, "0000001395051a12f6598d8f8bf6ef73bc91a0ffce1ad8a3ce5b83d78de4c4e0" },
    [26] = { 26992369u, "0000001395051a12f6598d8f8bf6ef73bc91a0ffce1ad8a3ce5b83d78de4c4e0" },
    [27] = { 26992369u, "0000001395051a12f6598d8f8bf6ef73bc91a0ffce1ad8a3ce5b83d78de4c4e0" },
    [28] = { 103494139u, "000000059bc92597c96568cf4b2119e413cb36bb69c2921addfd84bc780a2835" },
    [29] = { 103494139u, "000000059bc92597c96568cf4b2119e413cb36bb69c2921addfd84bc780a2835" },
    [30] = { 966232523u, "0000000002fff3c25e1f08d7e56d965f9aad32353d96004d7adaf0326d86cde2" },
    [31] = { 966232523u, "0000000002fff3c25e1f08d7e56d965f9aad32353d96004d7adaf0326d86cde2" },
    [32] = { 966232523u, "0000000002fff3c25e1f08d7e56d965f9aad32353d96004d7adaf0326d86cde2" },
};

/* ------------------------------------------------------------------ */
/* Time                                                                */
/* ------------------------------------------------------------------ */

static uint32_t now_ms(void) {
    u32 sec, usec;

    TimerBusClock2USec(GetTimerSystemTime(), &sec, &usec);
    return (uint32_t)(sec * 1000u + usec / 1000u);
}

static void set_notice(const char *s, uint32_t now) {
    int i;

    for (i = 0; i < (int)sizeof notice - 1 && s[i] != '\0'; i++) {
        notice[i] = s[i];
    }
    notice[i] = '\0';
    notice_until = now + 2000u;
}

/* ------------------------------------------------------------------ */
/* Small drawing helpers                                               */
/* ------------------------------------------------------------------ */

static void put_line(int row, const char *s) {
    con_puts(1, row, s);
}

static void draw_header(const char *mode, uint32_t color) {
    con_set_color(color);
    con_puts(1, 0, "ANUBIS PS2");
    con_puts(11, 0, "sha256 proof of work");
    con_puts_right(CON_COLS - 1, 0, mode);
    con_fill(1, 1, CON_COLS - 2, 1, '=');
}

static void draw_notice(uint32_t now) {
    if (notice[0] != '\0' && (int32_t)(notice_until - now) > 0) {
        con_puts(1, 38, "!");
        con_puts(3, 38, notice);
    }
}

static void draw_pad_status(void) {
    char buf[80];
    char *p;

    p = buf;
    p = fmt_str(p, "PAD: ");
    if (pad_init_rc != 0) {
        p = fmt_str(p, "IOP modules failed");
    } else if (!pad.present) {
        p = fmt_str(p, "no controller on port 1 or 2");
    } else {
        p = fmt_str(p, ps2_pad_type_name(pad.type));
        if (pad.analog) {
            p = fmt_str(p, " (analog)");
        }
        p = fmt_str(p, "  port ");
        p = fmt_u32(p, (uint32_t)(pad.port + 1));
    }
    *p = '\0';
    con_puts(1, 37, buf);
}

static void bar_line(int col, int row, int width, uint32_t pct) {
    char buf[96];
    int i;
    int fill;

    if (pct > 100) {
        pct = 100;
    }
    fill = (width * (int)pct) / 100;

    if (width > (int)sizeof buf - 3) {
        width = (int)sizeof buf - 3;
        fill  = (width * (int)pct) / 100;
    }
    buf[0] = '[';
    for (i = 0; i < width; i++) {
        buf[1 + i] = i < fill ? '#' : '.';
    }
    buf[1 + width] = ']';
    buf[2 + width] = '\0';
    con_puts(col, row, buf);
}

/* Seven-segment digit drawn with block characters; cell is 5*scale wide and
 * 9*scale tall, the same geometry as the PS1 UI. */
static void big_digit(int col, int row, int digit, int scale) {
    static const uint8_t SEGS[10] = {
        0x3f, 0x06, 0x5b, 0x4f, 0x66, 0x6d, 0x7d, 0x07, 0x7f, 0x6f,
    };
    uint8_t m;
    int s = scale;

    if (digit < 0 || digit > 9) {
        return;
    }
    m = SEGS[digit];

    if (m & 0x01) con_fill(col + s,       row,           3 * s, s, '#');
    if (m & 0x02) con_fill(col + 4 * s,   row + s,       s, 3 * s, '#');
    if (m & 0x04) con_fill(col + 4 * s,   row + 5 * s,   s, 3 * s, '#');
    if (m & 0x08) con_fill(col + s,       row + 8 * s,   3 * s, s, '#');
    if (m & 0x10) con_fill(col,           row + 5 * s,   s, 3 * s, '#');
    if (m & 0x20) con_fill(col,           row + s,       s, 3 * s, '#');
    if (m & 0x40) con_fill(col + s,       row + 4 * s,   3 * s, s, '#');
}

static void big_number(int value, int col, int row, int scale) {
    int d2 = value % 10;
    int d1 = value / 10;

    if (d1 == 0) {
        big_digit(col, row, d2, scale);
    } else {
        big_digit(col, row, d1, scale);
        big_digit(col + 7 * scale, row, d2, scale);
    }
}

/* ------------------------------------------------------------------ */
/* Entry screen                                                        */
/* ------------------------------------------------------------------ */

static void draw_keypad(uint32_t now) {
    int i;

    for (i = 0; i < 16; i++) {
        char cell[24];
        char *p = cell;
        int x = 3 + (i % 4) * 19;
        int y = 10 + (i / 4);
        int pressed = (pad.held & DIGIT_BTN[i]) != 0;
        int pending_here = (pending & DIGIT_BTN[i]) != 0;
        int flashing = (last_digit == i) &&
                       ((uint32_t)(now - last_digit_ms) < 300u);

        if (pressed) {
            *p++ = '>';
        } else if (pending_here) {
            *p++ = '*';
        } else {
            *p++ = ' ';
        }
        *p++ = '[';
        p = fmt_str(p, KEY_LABEL[i]);
        *p++ = ']';
        if (flashing) {
            *p++ = '<';
        }
        *p = '\0';
        con_puts(x, y, cell);
    }
}

static void draw_entry(uint32_t now) {
    char buf[96];
    char *p;
    int i;

    draw_header("CHALLENGE", COL_ENTRY);

    p = buf;
    p = fmt_str(p, "CHALLENGE (hex)");
    *p = '\0';
    put_line(3, buf);
    p = buf;
    p = fmt_u32(p, (uint32_t)hex_len);
    *p++ = '/';
    p = fmt_u32(p, HEX_MAX);
    *p = '\0';
    con_puts_right(CON_COLS - 2, 3, buf);

    /* The full 64 digits fit one 78-column line, with a caret underneath. */
    for (i = 0; i < hex_len; i++) {
        buf[i] = hex[i];
    }
    if (hex_len < HEX_MAX) {
        buf[hex_len] = '_';
        i = hex_len + 1;
    }
    buf[i] = '\0';
    con_puts(3, 5, buf);
    con_puts(3 + cursor, 6, "^");

    p = buf;
    p = fmt_str(p, "last ");
    if (last_digit >= 0 && hex_len > 0) {
        *p++ = HEXDIG[last_digit];
    } else {
        *p++ = '-';
    }
    p = fmt_str(p, "   nonce order ");
    if (hex_len >= 2) {
        int idx = ((hex_len / 2) - 1) * 2;
        int b   = 0;
        int le;

        if (hex[idx] >= '0' && hex[idx] <= '9') b = (hex[idx] - '0') << 4;
        else b = (hex[idx] - 'a' + 10) << 4;
        if (hex[idx + 1] >= '0' && hex[idx + 1] <= '9') b |= hex[idx + 1] - '0';
        else b |= hex[idx + 1] - 'a' + 10;
        le = b >= 0x80;
        p = fmt_str(p, le ? "LE" : "BE");
        p = fmt_str(p, le ? "  (last byte >=80)" : "  (last byte <80)");
    } else {
        p = fmt_str(p, "?");
    }
    *p = '\0';
    put_line(8, buf);

    draw_keypad(now);

    put_line(15, "L1+R1 delete (hold)       L2+R2 next");
    put_line(16, "right stick: delete       left stick: move caret");
    put_line(18, "L2+R2 when the challenge is complete.");
    put_line(19, "digits commit on release; an even number is needed.");
    put_line(21, "challenge = 64 hex digits (32 bytes) usually.");
    put_line(22, "the last byte picks the nonce order automatically.");

    draw_pad_status();
    draw_notice(now);
}

/* ------------------------------------------------------------------ */
/* Difficulty screen                                                   */
/* ------------------------------------------------------------------ */

static uint64_t expected_hits(void) {
    return (difficulty >= 32) ? (1ull << 32) : (1ull << difficulty);
}

static void draw_diff(uint32_t now) {
    char buf[96];
    char *p;
    uint64_t expected = expected_hits();
    uint32_t secs = 0;

    draw_header("DIFFICULTY", COL_DIFF);
    put_line(2, "leading zero bits the digest must have");

    big_number(difficulty, 29, 4, 2);

    p = buf;
    p = fmt_str(p, "expected ");
    p = fmt_commas64(p, expected);
    p = fmt_str(p, " hashes");
    *p = '\0';
    put_line(23, buf);

    if (last_rate_hz > 0) {
        secs = (uint32_t)(expected / last_rate_hz);
        p = buf;
        p = fmt_str(p, "at ");
        p = fmt_rate(p, last_rate_hz);
        p = fmt_str(p, "  ->  ~");
        p = fmt_secs(p, secs);
        *p = '\0';
        put_line(24, buf);
    } else {
        put_line(24, "rate measured during the first solve");
    }

    bar_line(4, 26, 50, (uint32_t)(((uint64_t)(difficulty - 1) * 100u) /
                                   (DIFF_MAX - 1)));
    put_line(28, "UP / DOWN change difficulty (hold to repeat)");
    put_line(31, mmi_ok ? "engine  MMI four-lane (4 nonces/pass)"
                        : "engine  scalar C");

    p = buf;
    p = fmt_str(p, "challenge ");
    p = fmt_u32(p, (uint32_t)raw_len);
    p = fmt_str(p, " bytes, nonce ");
    p = fmt_str(p, use_le ? "little-endian" : "big-endian");
    *p = '\0';
    put_line(30, buf);

    put_line(32, "X  or  L2+R2    start solving");
    put_line(33, "L1+R1           back to the challenge");

    draw_pad_status();
    draw_notice(now);
}

/* ------------------------------------------------------------------ */
/* Solving screen                                                      */
/* ------------------------------------------------------------------ */

static void update_stats(uint32_t now) {
    uint32_t dt = now - last_stat_ms;
    uint32_t da = (uint32_t)(attempts - last_stat_attempts);
    uint32_t total = now - solve_start_ms;

    if (dt == 0) {
        return;
    }
    rate_hz = (uint32_t)(((uint64_t)da * 1000u) / dt);

    if (total > 0) {
        uint64_t avg = (attempts * 1000u) / total;

        avg_hz = avg > 4000000000u ? 4000000000u : (uint32_t)avg;
    }

    last_stat_ms    = now;
    last_stat_attempts = (uint32_t)attempts;
}

static void draw_solve(uint32_t now) {
    char buf[128];
    char *p;
    uint64_t expected = expected_hits();
    uint64_t pct;
    uint32_t elapsed = (now - solve_start_ms) / 1000u;
    uint32_t eta = 0;

    draw_header("SOLVING", COL_SOLVE);

    p = buf;
    p = fmt_str(p, "difficulty ");
    p = fmt_u32(p, (uint32_t)difficulty);
    p = fmt_str(p, "   nonce 0x");
    p = fmt_hex8(p, nonce);
    *p = '\0';
    put_line(2, buf);

    put_line(3, mmi_ok ? "engine   MMI four-lane (4 nonces/pass)"
                       : "engine   scalar C (MMI unavailable)");

    p = buf;
    p = fmt_str(p, "hashes   ");
    p = fmt_commas64(p, attempts);
    *p = '\0';
    put_line(4, buf);

    p = buf;
    p = fmt_str(p, "rate     ");
    p = fmt_rate(p, rate_hz);
    *p = '\0';
    put_line(5, buf);

    p = buf;
    p = fmt_str(p, "average  ");
    p = fmt_rate(p, avg_hz);
    *p = '\0';
    put_line(6, buf);

    p = buf;
    p = fmt_str(p, "elapsed  ");
    p = fmt_secs(p, elapsed);
    *p = '\0';
    put_line(7, buf);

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
    put_line(8, buf);

    pct = expected ? (attempts * 100u) / expected : 0;
    bar_line(4, 10, 50, pct > 100 ? 100 : (uint32_t)pct);

    p = buf;
    p = fmt_str(p, "expected ");
    p = fmt_commas64(p, expected);
    p = fmt_str(p, "   done ");
    p = fmt_u32(p, (uint32_t)(pct > 100 ? 100 : pct));
    *p++ = '%';
    *p = '\0';
    put_line(11, buf);

    put_line(13, "X   stop and go back");
    put_line(14, "the pad still answers between hash chunks");

    draw_pad_status();
}

/* ------------------------------------------------------------------ */
/* Done screen                                                         */
/* ------------------------------------------------------------------ */

static void draw_done(uint32_t now) {
    char buf[128];
    char *p;
    uint32_t secs = done_ms / 1000u;
    uint32_t rate = secs ? (uint32_t)(done_attempts / secs) : 0;
    char resp[65];
    char half[33];
    int i;

    draw_header("SOLVED", COL_DONE);

    p = buf;
    p = fmt_str(p, "nonce  ");
    p = fmt_u64(p, found_nonce);
    p = fmt_str(p, "   (0x");
    p = fmt_hex8(p, found_nonce);
    *p++ = ')';
    *p = '\0';
    put_line(2, buf);

    put_line(4, "response (sha256)");
    ps2_sha_format(found_digest, resp);
    for (i = 0; i < 2; i++) {
        memcpy(half, resp + i * 32, 32);
        half[32] = '\0';
        con_puts(3, 5 + i, half);
    }

    p = buf;
    p = fmt_str(p, "time ");
    p = fmt_secs(p, secs);
    p = fmt_str(p, "   rate ");
    p = fmt_rate(p, rate);
    *p = '\0';
    put_line(8, buf);

    p = buf;
    p = fmt_str(p, "hashes ");
    p = fmt_commas64(p, done_attempts);
    p = fmt_str(p, "   expected ");
    p = fmt_commas64(p, expected_hits());
    *p = '\0';
    put_line(9, buf);

    put_line(11, "pass-challenge needs this response");
    put_line(12, "and the nonce above, as decimal.");

    put_line(14, "X      change difficulty, solve again");
    put_line(15, "START  enter a new challenge");
    put_line(16, "SELECT back to difficulty");

    put_line(18, "a proof of work, on a 294 MHz console.");

    if (default_vector) {
        const test_answer_t *k = &TEST_ANSWERS[difficulty];

        if (k->response == NULL) {
            put_line(20, "KNOWN ANSWER: no table entry");
        } else if (found_nonce == k->nonce && strcmp(resp, k->response) == 0) {
            put_line(20, "KNOWN ANSWER: PASS");
        } else {
            put_line(20, "KNOWN ANSWER: FAIL");
        }
        put_line(21, mmi_ok ? "engine MMI four-lane" : "engine scalar C");
    }

    draw_pad_status();
    draw_notice(now);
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
    if (raw_len > PS2_SHA_MAX_RAW) {
        return -1;
    }
    for (i = 0; i < raw_len; i++) {
        raw[i] = (uint8_t)((hexval(hex[i * 2]) << 4) | hexval(hex[i * 2 + 1]));
    }
    use_le = raw_len > 0 && raw[raw_len - 1] >= 0x80;
    if (ps2_sha_setup(&sha, raw, raw_len, use_le) != 0) {
        return -1;
    }
    sha_ready = 1;
    return 0;
}

static void append_digit(int d, uint32_t now) {
    int i;

    if (d < 0 || hex_len >= HEX_MAX) {
        return;
    }
    for (i = hex_len; i > cursor; i--) {
        hex[i] = hex[i - 1];
    }
    hex[cursor] = HEXDIG[d];
    default_vector = 0;
    hex_len++;
    cursor++;
    hex[hex_len]     = '\0';
    last_digit       = d;
    last_digit_ms    = now;
}

/* Return 1 when the right stick just completed one full turn. */
static int stick_spin(uint32_t now) {
    int dx = (int)pad.rs_x - STICK_MID;
    int dy = (int)pad.rs_y - STICK_MID;
    int q;
    int far = (dx > STICK_DEAD || dx < -STICK_DEAD) &&
              (dy > STICK_DEAD || dy < -STICK_DEAD);

    if (!pad.analog || !far) {
        if (spin_quad >= 0 && ++spin_idle > SPIN_RELEASE) {
            spin_quad  = -1;
            spin_dir   = 0;
            spin_steps = 0;
        }
        return 0;
    }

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
            spin_dir   = 0;
            spin_steps = 0;
        }
        spin_quad = q;

        if (spin_steps >= SPIN_STEPS && (int32_t)(now - spin_fired) > 200) {
            spin_fired = now;
            spin_quad  = -1;
            spin_dir   = 0;
            spin_steps = 0;
            return 1;
        }
    }
    return 0;
}

static void delete_digit(uint32_t now) {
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
    default_vector = 0;
    last_digit_ms = now;
}

/* Left stick slides the caret; holding it scrolls. */
static void cursor_stick(uint32_t now) {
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
        ls_next = now + 200u;
    } else if ((int32_t)(now - ls_next) < 0) {
        return;
    } else {
        ls_next = now + 50u;
    }

    if (dir > 0 && cursor < hex_len) {
        cursor++;
    } else if (dir < 0 && cursor > 0) {
        cursor--;
    }
}

static void begin_solve(uint32_t now) {
    if (!challenge_ready()) {
        set_notice("enter the challenge first", now);
        return;
    }
    if (prepare_challenge() != 0) {
        set_notice("challenge is longer than 51 bytes", now);
        return;
    }

    nonce              = 0;
    attempts           = 0;
    rate_hz            = 0;
    avg_hz             = 0;
    solve_start_ms     = now;
    last_stat_ms       = now;
    last_stat_attempts = 0;
    last_render_ms     = now;
    state              = ST_SOLVE;

    con_clear();
    draw_header("SOLVING", COL_SOLVE);
    put_line(4, "starting...");
    con_flush();
}

static void load_test_vector(void) {
    int i;

    for (i = 0; i < HEX_MAX; i++) {
        hex[i] = TEST_VECTOR_HEX[i];
    }
    hex[HEX_MAX] = '\0';
    hex_len        = HEX_MAX;
    cursor         = HEX_MAX;
    last_digit     = -1;
    pending        = 0;
    default_vector = 1;
    if (prepare_challenge() == 0) {
        state = ST_DIFF;
    }
}

static void entry_handle(uint32_t now) {
    uint16_t downs;
    uint16_t ups;
    int i;

    consumed = 0;

    cursor_stick(now);

    if (((pad.held & CH_TEST) == CH_TEST) && (pad.pressed & CH_TEST)) {
        consumed |= CH_TEST;
        pending  &= (uint16_t)~CH_TEST;
        load_test_vector();
        set_notice("test vector loaded; pick a difficulty", now);
        return;
    }

    if (stick_spin(now)) {
        pending = 0;
        delete_digit(now);
        return;
    }

    if ((pad.held & CH_DEL) == CH_DEL) {
        consumed |= CH_DEL;
        pending  &= (uint16_t)~CH_DEL;
        if (pad.pressed & CH_DEL) {
            delete_digit(now);
            del_next = now + 330u;
        } else if ((int32_t)(now - del_next) >= 0) {
            delete_digit(now);
            del_next = now + 33u;
        }
    } else if (((pad.held & CH_OK) == CH_OK) && (pad.pressed & CH_OK)) {
        consumed |= CH_OK;
        pending  &= (uint16_t)~CH_OK;
        if (challenge_ready()) {
            if (prepare_challenge() == 0) {
                state = ST_DIFF;
            } else {
                set_notice("challenge is longer than 51 bytes", now);
            }
        } else {
            set_notice("type an even number of hex digits", now);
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
                append_digit(i, now);
                pending &= (uint16_t)~b;
            }
        }
    }
}

static void diff_handle(uint32_t now) {
    if (pad.pressed & PAD_UP) {
        difficulty++;
        up_next = now + 300u;
    } else if ((pad.held & PAD_UP) && (int32_t)(now - up_next) >= 0) {
        difficulty++;
        up_next = now + 70u;
    }

    if (pad.pressed & PAD_DOWN) {
        difficulty--;
        down_next = now + 300u;
    } else if ((pad.held & PAD_DOWN) && (int32_t)(now - down_next) >= 0) {
        difficulty--;
        down_next = now + 70u;
    }

    if (difficulty < DIFF_MIN) difficulty = DIFF_MIN;
    if (difficulty > DIFF_MAX) difficulty = DIFF_MAX;

    if ((pad.pressed & PAD_CROSS) ||
        (((pad.held & CH_OK) == CH_OK) && (pad.pressed & CH_OK))) {
        begin_solve(now);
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
    uint32_t now;
    int hit;

#ifndef PS2_NO_MMI
    if (mmi_ok) {
        hit = ps2_sha_scan_mmi(&sha, difficulty, nonce, CHUNK, &next, &tries,
                               found_digest);
    } else
#endif
    {
        hit = ps2_sha_scan(&sha, difficulty, nonce, CHUNK, &next, &tries,
                           found_digest);
    }
    nonce     = next;
    attempts += tries;

    now = now_ms();

    if (hit) {
        found_nonce   = next - 1u;
        done_ms       = now - solve_start_ms;
        done_attempts = attempts;
        if (done_ms == 0) {
            done_ms = 1;
        }
        last_rate_hz = (uint32_t)((attempts * 1000u) / done_ms);
        state = ST_DONE;
        return;
    }

    ps2_pad_poll(&pad);

    if (pad.pressed & PAD_CROSS) {
        done_ms       = now - solve_start_ms;
        done_attempts = attempts;
        if (done_ms == 0) {
            done_ms = 1;
        }
        last_rate_hz = (uint32_t)((attempts * 1000u) / done_ms);
        state = ST_DIFF;
        set_notice("stopped; the difficulty is still here", now);
        return;
    }

    if ((uint32_t)(now - last_render_ms) >= 500u) {
        update_stats(now);
        con_clear();
        draw_solve(now);
        con_flush();
        last_render_ms = now;
    }
}

static void done_handle(void) {
    if (pad.pressed & PAD_START) {
        hex_len = 0;
        cursor  = 0;
        hex[0]  = '\0';
        last_digit = -1;
        pending = 0;
        default_vector = 0;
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
}

/* ------------------------------------------------------------------ */
/* Selftest screen                                                     */
/* ------------------------------------------------------------------ */

static void draw_selftest_failure(void) {
    char buf[80];
    char *p;

    con_set_color(COL_ERROR);
    con_clear();
    put_line(2, "SELFTEST FAILED");
    put_line(4, "this console's SHA-256 does not match");
    put_line(5, "the host. do not trust a solve.");

    p = buf;
    p = fmt_str(p, "check ");
    p = fmt_u32(p, (uint32_t)selftest_rc);
    p = fmt_str(p, ": ");
    p = fmt_str(p, ps2_sha_check_name(selftest_rc));
    *p = '\0';
    put_line(7, buf);
    put_line(9, selftest_why);
    con_flush();
}

/* ------------------------------------------------------------------ */
/* Main                                                                */
/* ------------------------------------------------------------------ */

int main(void) {
    uint32_t now;

    con_init();

    /* Visible breadcrumb: if PADMAN/SIO2MAN cannot be loaded, padInit() waits
     * for an RPC server forever and the console would otherwise stay black. */
    con_clear();
    con_puts(2, 3, "ANUBIS PS2");
    con_puts(2, 5, "loading SIO2MAN/PADMAN...");
    con_flush();

    pad_init_rc = ps2_pad_init();

    con_puts(2, 7, "scalar SHA-256 self-test...");
    con_flush();
    selftest_rc = ps2_sha_selftest(selftest_why, (int)sizeof selftest_why);
    if (selftest_rc != 0) {
        for (;;) {
            draw_selftest_failure();
            graph_wait_vsync();
        }
    }

#ifndef PS2_NO_MMI
    con_puts(2, 9, "MMI four-lane self-test...");
    con_flush();
    mmi_ok = (ps2_mmi_selftest(mmi_why, (int)sizeof mmi_why) == 0);
#else
    mmi_ok = 0;
    mmi_why[0] = '\0';
#endif

    hex[0]     = '\0';
    cursor     = 0;
    last_digit = -1;
    notice[0]  = '\0';
    use_le     = 0;
    hex_len    = 0;
    pending    = 0;

    if (!mmi_ok) {
        set_notice(mmi_why[0] ? mmi_why : "MMI self-test failed; scalar fallback",
                   now_ms());
    }

#ifdef PS2_DEMO_VECTOR
    {
        int i;

        for (i = 0; i < HEX_MAX; i++) {
            hex[i] = TEST_VECTOR_HEX[i];
        }
        hex[HEX_MAX] = '\0';
        hex_len      = HEX_MAX;
        cursor       = HEX_MAX;
        difficulty   = 12;
        default_vector = 1;
        if (prepare_challenge() == 0) {
            begin_solve(now_ms());
        }
    }
#endif

    for (;;) {
        if (state == ST_SOLVE) {
            solve_chunk();
            continue;
        }

        ps2_pad_poll(&pad);
        now = now_ms();

        switch (state) {
        case ST_ENTRY:
            entry_handle(now);
            con_clear();
            draw_entry(now);
            break;
        case ST_DIFF:
            diff_handle(now);
            con_clear();
            draw_diff(now);
            break;
        case ST_DONE:
            done_handle();
            con_clear();
            draw_done(now);
            break;
        default:
            break;
        }

        con_flush();
        graph_wait_vsync();
    }

    return 0;
}

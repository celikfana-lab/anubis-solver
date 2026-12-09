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

#include "ui.h"
#include "fmt.h"
#include "pad.h"
#include "sha256_ps2.h"
#ifndef PS2_NO_MMI
#include "sha256_ps2_mmi.h"
#include "iop_client.h"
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
static int      iop_ok;        /* the IOP worker module loaded */
static uint32_t iop_rate_hz;   /* its measured rate, for the screen */
static uint32_t iop_count;     /* nonces handed to the IOP this run */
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

static int hexval(char c);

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
/* Header and chrome                                                   */
/* ------------------------------------------------------------------ */

static const char *engine_name(void) {
    if (mmi_ok && iop_ok) {
        return "MMI + IOP";      /* the footer shares its row with a hint */
    }
    if (mmi_ok) {
        return "MMI four-lane";
    }
    return iop_ok ? "scalar + IOP" : "scalar C";
}

static void draw_header(const char *mode, int r, int g, int b) {
    ui_box(0, 16, 320, 18, 32, 18, 58, 2);
    ui_box(0, 34, 320, 2, r, g, b, 2);
    ui_text(6, 21, 0, "ANUBIS PS2");
    ui_text_right(312, 21, 0, mode);
}

static void draw_footer(const char *extra) {
    char buf[64];
    char *p;

    p = buf;
    p = fmt_str(p, "engine  ");
    p = fmt_str(p, engine_name());
    *p = '\0';
    ui_text(6, 216, 0, buf);
    if (extra != NULL) {
        ui_text_right(312, 216, 0, extra);
    }
}

static void draw_notice(uint32_t now) {
    if (notice[0] != '\0' && (int32_t)(notice_until - now) > 0) {
        ui_box(4, 204, 312, 18, 70, 30, 30, 2);
        ui_text(12, 209, 0, notice);
    }
}

static void draw_pad_status(void) {
    char buf[64];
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
            p = fmt_str(p, "  analog");
        }
        p = fmt_str(p, "  port ");
        p = fmt_u32(p, (uint32_t)(pad.port + 1));
    }
    *p = '\0';
    ui_text(6, 204, 0, buf);
}

static void bar_line(int x, int y, int w, int h, uint32_t pct) {
    ui_bar(x, y, w, h, (int)(pct > 100 ? 100 : pct), 70, 200, 110,
           24, 24, 36);
}

/* ------------------------------------------------------------------ */
/* Entry screen                                                        */
/* ------------------------------------------------------------------ */

static void draw_keypad(uint32_t now) {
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
                       ((uint32_t)(now - last_digit_ms) < 300u);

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

static void draw_entry(uint32_t now) {
    char line[48];
    char buf[64];
    char *p;
    int n1;

    draw_header("CHALLENGE", 120, 80, 190);

    p = buf;
    p = fmt_u32(p, (uint32_t)hex_len);
    *p++ = '/';
    p = fmt_u32(p, HEX_MAX);
    *p = '\0';
    ui_text(8, 42, 0, "CHALLENGE (hex)");
    ui_text_right(312, 42, 0, buf);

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

    {
        int c_line = cursor / 32;
        int c_col  = cursor % 32;

        if (c_line > 1) {
            c_line = 1;
            c_col  = 31;
        }
        ui_box(8 + c_col * 8, 54 + c_line * 10 + 9, 7, 2, 255, 210, 80, 1);
    }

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
        p = fmt_str(p, le ? "  (last byte >=80)" : "  (last byte <80)");
    } else {
        p = fmt_str(p, "?");
    }
    *p = '\0';
    ui_text(8, 76, 0, buf);

    draw_keypad(now);

    if (pad.analog) {
        ui_text(8, 184, 0, "spin R delete   X+O test vector");
    } else {
        ui_text(8, 184, 0, "X+O  load the built-in test vector");
    }
    ui_text(8, 194, 0, "L1+R1 delete (hold)   L2+R2 next");

    draw_pad_status();
    draw_footer("X+O test vector");
    draw_notice(now);
}

/* ------------------------------------------------------------------ */
/* Difficulty screen                                                   */
/* ------------------------------------------------------------------ */

static uint64_t expected_hits(void) {
    return (difficulty >= 32) ? (1ull << 32) : (1ull << difficulty);
}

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

static void draw_diff(uint32_t now) {
    char buf[96];
    char *p;
    uint64_t expected = expected_hits();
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

    draw_footer(NULL);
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
    char buf[96];
    char *p;
    uint64_t expected = expected_hits();
    uint64_t pct;
    uint32_t elapsed = (now - solve_start_ms) / 1000u;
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
        p = fmt_str(buf, "ETA      measuring...");
        *p = '\0';
    }
    ui_text(8, 108, 0, buf);

    if (iop_ok && iop_count > 0) {
        p = buf;
        p = fmt_str(p, "iop ");
        p = fmt_rate(p, iop_rate_hz);
        *p = '\0';
        ui_text_right(312, 108, 0, buf);
    }

    pct = expected ? (attempts * 100u) / expected : 0;
    bar_line(8, 124, 304, 16, (uint32_t)(pct > 100 ? 100 : pct));

    p = buf;
    p = fmt_str(p, "expected ");
    p = fmt_commas64(p, expected);
    p = fmt_str(p, "   done ");
    p = fmt_u32(p, (uint32_t)(pct > 100 ? 100 : pct));
    *p++ = '%';
    *p = '\0';
    ui_text(8, 146, 0, buf);

    ui_box(8, 162, 304, 34, 70, 24, 24, 2);
    ui_text(20, 170, 0, "X   stop and go back");
    ui_text(20, 182, 0, "the pad still answers between chunks");

    if (!iop_ok) {
        ui_text(8, 198, 0, "iop: ");
        ui_text(8 + ui_text_width("iop: "), 198, 0, iop_sha_error());
    }

    draw_footer(NULL);
}

/* ------------------------------------------------------------------ */
/* Done screen                                                         */
/* ------------------------------------------------------------------ */

static void draw_done(uint32_t now) {
    char buf[96];
    char *p;
    uint32_t secs = done_ms / 1000u;
    uint32_t rate = done_ms
        ? (uint32_t)(((unsigned long long)done_attempts * 1000ULL) / done_ms)
        : 0;
    char resp[65];
    char half[33];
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

    ps2_sha_format(found_digest, resp);
    ui_text(8, 54, 0, "response (sha256)");
    for (i = 0; i < 2; i++) {
        memcpy(half, resp + i * 32, 32);
        half[32] = '\0';
        ui_text(8, 64 + i * 10, 0, half);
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
    if (!iop_ok) {
        ui_text(8, 198, 0, "iop: ");
        ui_text(8 + ui_text_width("iop: "), 198, 0, iop_sha_error());
    }

    if (default_vector) {
        const test_answer_t *k = &TEST_ANSWERS[difficulty];

        if (k->response == NULL) {
            ui_text(8, 192, 0, "KNOWN ANSWER: no table entry");
        } else if (found_nonce == k->nonce && strcmp(resp, k->response) == 0) {
            ui_text(8, 192, 0, "KNOWN ANSWER: PASS");
        } else {
            ui_text(8, 192, 0, "KNOWN ANSWER: FAIL");
        }
    } else {
        ui_text(8, 192, 0, "a proof of work, on a 294 MHz console.");
    }

    draw_footer(NULL);
    (void)now;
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

    /* The IOP is roughly 1/84 of the MMI core's rate, so give it a slice
     * sized to finish at about the same time as the EE's. */
    iop_count = 0;
    iop_rate_hz = 0;
    if (iop_ok && difficulty >= 8) {
        uint32_t expected = (difficulty >= 32) ? 0xFFFFFFFFu
                                               : (1u << difficulty);

        iop_count = expected / 84u;
        if (iop_count < 64u) {
            iop_count = 64u;
        }
        if (iop_count < expected) {
            iop_sha_start(raw, raw_len, use_le, difficulty, 0, iop_count);
        } else {
            iop_count = 0;
        }
    }

    nonce              = iop_count;
    attempts           = 0;
    rate_hz            = 0;
    avg_hz             = 0;
    solve_start_ms     = now;
    last_stat_ms       = now;
    last_stat_attempts = 0;
    last_render_ms     = now;
    state              = ST_SOLVE;

    ui_begin();
    draw_solve(now);
    ui_end();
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

    if (iop_ok && iop_count > 0) {
        iop_sha_res_t ir;

        if (iop_sha_poll(&ir) && ir.done) {
            if (ir.tries > 0) {
                uint32_t el = now - solve_start_ms;

                iop_rate_hz = el ? (uint32_t)(((unsigned long)ir.tries * 1000UL) / el) : 0;
            }
            if (ir.hit && ps2_sha_digest_ok(ir.digest, difficulty)) {
                memcpy(found_digest, ir.digest, sizeof found_digest);
                found_nonce   = ir.nonce;
                done_ms       = now - solve_start_ms;
                done_attempts = attempts + ir.tries;
                if (done_ms == 0) {
                    done_ms = 1;
                }
                last_rate_hz = (uint32_t)(((unsigned long)done_attempts * 1000UL) / done_ms);
                state = ST_DONE;
                return;
            }
        }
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
        ui_begin();
        draw_solve(now);
        ui_end();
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

    ui_box(0, 0, 320, 240, 40, 0, 0, 3);
    ui_text(8, 24, 0, "SELFTEST FAILED");
    ui_text(8, 40, 0, "this console's SHA-256 does not match");
    ui_text(8, 50, 0, "the host. do not trust a solve.");

    p = buf;
    p = fmt_str(p, "check ");
    p = fmt_u32(p, (uint32_t)selftest_rc);
    p = fmt_str(p, ": ");
    p = fmt_str(p, ps2_sha_check_name(selftest_rc));
    *p = '\0';
    ui_text(8, 70, 0, buf);
    ui_text(8, 88, 0, selftest_why);
}

static void boot_screen(const char *line) {
    ui_begin();
    draw_header("BOOT", 70, 200, 110);
    ui_text(8, 70, 0, "ANUBIS PS2");
    ui_text(8, 90, 0, line);
    ui_end();
}

/* ------------------------------------------------------------------ */
/* Main                                                                */
/* ------------------------------------------------------------------ */

int main(void) {
    uint32_t now;

    ui_init();

    /* Visible breadcrumbs: if PADMAN/SIO2MAN cannot be loaded, padInit()
     * waits for an RPC server forever and the screen would otherwise freeze
     * on the last thing it drew. */
    boot_screen("loading SIO2MAN/PADMAN...");
    pad_init_rc = ps2_pad_init();

    boot_screen("scalar SHA-256 self-test...");
    selftest_rc = ps2_sha_selftest(selftest_why, (int)sizeof selftest_why);
    if (selftest_rc != 0) {
        for (;;) {
            ui_begin();
            draw_selftest_failure();
            ui_end();
        }
    }

#ifndef PS2_NO_MMI
    boot_screen("MMI four-lane self-test...");
    mmi_ok = (ps2_mmi_selftest(mmi_why, (int)sizeof mmi_why) == 0);
#else
    mmi_ok = 0;
    mmi_why[0] = '\0';
#endif

    boot_screen("IOP worker...");
    iop_ok = (iop_sha_init() == 0);
    if (!iop_ok) {
        /* Keep the reason on screen long enough to read on a television. */
        set_notice(iop_sha_error(), now_ms());
        notice_until = now_ms() + 8000u;
    }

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

        ui_begin();
        switch (state) {
        case ST_ENTRY:
            entry_handle(now);
            draw_entry(now);
            break;
        case ST_DIFF:
            diff_handle(now);
            draw_diff(now);
            break;
        case ST_DONE:
            done_handle();
            draw_done(now);
            break;
        default:
            break;
        }
        ui_end();
    }

    return 0;
}

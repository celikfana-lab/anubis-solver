/* main.c - the MS-DOS Anubis solver.
 *
 * Same flow as the PS1 and PS2 ports: type the challenge with the keyboard,
 * pick a difficulty, scan nonces, read the response off the screen. The
 * layout is the consoles' 320-wide UI: coloured header, 4x4 keypad of
 * coloured cells, seven-segment difficulty digits, live rate, progress bar,
 * and a footer that names the engine.
 *
 * It is a single 64-byte SHA-256 block per nonce (raw_challenge || nonce), so
 * the block and its padding are built once and the scan only patches the
 * nonce word. There is no network stack here and no browser: the challenge is
 * typed in, and the response is typed back out.
 *
 * Built with Open Watcom for 16-bit DOS; see the Makefile.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include <conio.h>
#include <i86.h>
#include <stdint.h>
#include <string.h>

#include "sha256.h"
#include "ui.h"

#define HEX_MAX   64
#define DIFF_MIN  1
#define DIFF_MAX  32
#define CHUNK     2048UL       /* nonces per UI update while solving */

/* The consoles' built-in vector: 32 bytes of repeating hex, last byte 0xef so
 * the nonce is little-endian.  TAB loads it. */
static const char TEST_VECTOR_HEX[] =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

typedef struct {
    uint32_t    nonce;
    const char *response;
} test_answer_t;

/* Filled from the host solver; indexed by difficulty. These are the same
 * entries the PS2 port checks, so all three ports agree on the answers. */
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

enum { ST_ENTRY, ST_DIFF, ST_SOLVE, ST_DONE, ST_SELFTEST };

static int      state = ST_ENTRY;
static int      dirty = 1;
static char     hex[HEX_MAX + 1];
static int      hex_len;
static int      difficulty = 12;
static int      use_le;
static dos_sha_ctx sha;

static uint32_t nonce;
static char     response[65];
static unsigned long hashes;       /* nonces tried so far this run */
static unsigned long started_ms;
static unsigned long elapsed_ms;
static unsigned long rate;         /* over the whole run */
static unsigned long last_rate;    /* the last chunk's rate */
static unsigned long expected;
static int      solved;
static char     selftest_msg[80];

/* ------------------------------------------------------------------ */
/* Time: the BIOS tick counter, 18.2 ticks per second at 0040:006C.    */
/* ------------------------------------------------------------------ */
static unsigned long ticks_now(void)
{
    return *(volatile unsigned long __far *)MK_FP(0x40, 0x6C);
}

static unsigned long ticks_to_ms(unsigned long t)
{
    /* 18.2065 ticks/s; the 1000/18.2 integer form drifts by <0.1% per minute. */
    return t * 1000UL / 18UL;
}

/* ------------------------------------------------------------------ */
/* Formatting                                                          */
/* ------------------------------------------------------------------ */
static void fmt_u32(unsigned long v, char *out, int commas)
{
    char tmp[16];
    int n = 0, i = 0, group = 0;

    if (v == 0) {
        tmp[n++] = '0';
    }
    while (v > 0) {
        tmp[n++] = (char)('0' + (int)(v % 10));
        v /= 10;
    }
    while (n > 0) {
        out[i++] = tmp[--n];
        if (commas && n > 0 && (++group % 3) == 0 && n > 2) {
            out[i++] = ',';
        }
    }
    out[i] = '\0';
}

static void fmt_rate(unsigned long h, char *out)
{
    /* one decimal place in kH/s, with commas above 1 MH/s */
    unsigned long whole = h / 1000UL;
    unsigned long frac = (h % 1000UL) / 100UL;
    char num[16];

    if (h < 1000UL) {
        fmt_u32(h, num, 0);
        strcpy(out, num);
        strcat(out, " H/s");
        return;
    }
    if (whole >= 1000UL) {
        fmt_u32(whole, num, 1);
        strcpy(out, num);
        strcat(out, " kH/s");
        return;
    }
    fmt_u32(whole, num, 0);
    {
        char dec[2];

        dec[0] = (char)('0' + (int)frac);
        dec[1] = '\0';
        strcpy(out, num);
        strcat(out, ".");
        strcat(out, dec);
        strcat(out, " kH/s");
    }
}

static void fmt_time(unsigned long ms, char *out)
{
    unsigned long s = ms / 1000UL;
    char num[16];

    if (s < 60UL) {
        fmt_u32(s, num, 0);
        strcpy(out, num);
        strcat(out, "s");
        return;
    }
    fmt_u32(s / 60UL, num, 0);
    strcpy(out, num);
    strcat(out, "m ");
    fmt_u32(s % 60UL, num, 0);
    if (s % 60UL < 10UL) {
        strcat(out, "0");
    }
    strcat(out, num);
    strcat(out, "s");
}

static void fmt_hex64(uint32_t v, char *out)
{
    static const char *h = "0123456789abcdef";
    int i;

    out[0] = '0';
    out[1] = 'x';
    for (i = 0; i < 8; i++) {
        out[2 + i] = h[(v >> (28 - i * 4)) & 15];
    }
    out[10] = '\0';
}

/* ------------------------------------------------------------------ */
/* Drawing                                                             */
/* ------------------------------------------------------------------ */
static const char *state_name(void)
{
    switch (state) {
    case ST_ENTRY:    return "CHALLENGE";
    case ST_DIFF:     return "DIFFICULTY";
    case ST_SOLVE:    return "SOLVING";
    case ST_DONE:     return "SOLVED";
    default:          return "SELF-TEST";
    }
}

static void draw_header(void)
{
    const char *s = state_name();

    ui_rect(0, 0, UI_W, 14, C_HDR);
    ui_text(8, 3, C_WHITE, "ANUBIS DOS");
    ui_text(UI_W - 8 - ui_text_w(s), 3, C_WHITE, s);
    ui_rect(0, 14, UI_W, 2, C_ACCENT);
}

static void draw_footer(const char *hint)
{
    ui_text(8, 189, C_GREY, "engine  386 C");
    ui_text(UI_W - 8 - ui_text_w(hint), 189, C_GREY, hint);
}

static void draw_entry(void)
{
    char num[8];
    int i;

    draw_header();
    ui_text(8, 22, C_WHITE, "CHALLENGE (hex)");
    fmt_u32((unsigned long)hex_len, num, 0);
    strcat(num, "/64");
    ui_text(UI_W - 8 - ui_text_w(num), 22, C_GREY, num);

    /* 64 hex digits over two rows of 32 */
    for (i = 0; i < HEX_MAX; i++) {
        int row = i / 32;
        int col = i % 32;

        if (i < hex_len) {
            char c[2];
            c[0] = hex[i];
            c[1] = '\0';
            ui_text(8 + col * 8, 34 + row * 10, C_YELLOW, c);
        }
    }
    if (hex_len < HEX_MAX) {
        int p = hex_len;
        ui_rect(8 + (p % 32) * 8, 40 + (p / 32) * 10, 7, 2, C_YELLOW);
    }

    /* 4x4 keypad, one coloured cell per hex digit */
    for (i = 0; i < 16; i++) {
        int cx = 8 + (i % 4) * 78;
        int cy = 58 + (i / 4) * 20;
        unsigned char col = (i < 4) ? C_BLUE
                          : (i < 8) ? C_PURPLE
                          : (i < 12) ? C_GREEN : C_ORANGE;
        char c[2];

        ui_rect(cx, cy, 74, 17, col);
        c[0] = "0123456789abcdef"[i];
        c[1] = '\0';
        ui_text(cx + 33, cy + 5, C_WHITE, c);
    }

    ui_text(8, 146, C_WHITE, "type the hex on the keyboard");
    ui_text(8, 158, C_WHITE, "TAB loads the built-in test vector");
    ui_text(8, 170, C_WHITE, "ENTER next    BACKSPACE delete");
    draw_footer("TAB test vector");
}

static void draw_diff(void)
{
    char buf[64];
    int d = difficulty;

    draw_header();
    ui_text(8, 24, C_WHITE, "leading zero bits the digest must have");

    ui_digit(120, 40, d / 10, 5, C_YELLOW);
    ui_digit(160, 40, d % 10, 5, C_YELLOW);

    expected = 1UL << (d > 31 ? 31 : d);
    if (d == 32) {
        expected = 0xFFFFFFFFUL;    /* 2^32, kept as a 32-bit approximation */
    }
    strcpy(buf, "expected ");
    {
        char num[16];
        if (d == 32) {
            strcpy(num, "4,294,967,296");
        } else {
            fmt_u32(expected, num, 1);
        }
        strcat(buf, num);
        strcat(buf, " hashes");
    }
    ui_text(8, 96, C_WHITE, buf);
    ui_text(8, 108, C_GREY, "rate is measured during the first solve");
    ui_text(8, 132, C_WHITE, "UP / DOWN   change difficulty");
    ui_text(8, 144, C_WHITE, "ENTER       start solving");
    ui_text(8, 156, C_WHITE, "ESC         back to the challenge");
    draw_footer("ENTER solve");
}

static void draw_solve(void)
{
    char buf[64], num[16], tm[16];
    unsigned long done_pct;

    draw_header();

    strcpy(buf, "difficulty ");
    fmt_u32((unsigned long)difficulty, num, 0);
    strcat(buf, num);
    ui_text(8, 24, C_WHITE, buf);
    {
        char nx[12];
        fmt_hex64(nonce, nx);
        strcpy(buf, "nonce ");
        strcat(buf, nx);
        ui_text(190, 24, C_WHITE, buf);
    }
    ui_bar(8, 36, UI_W - 16, 6, hashes, expected, C_ACCENT);

    strcpy(buf, "hashes   ");
    fmt_u32(hashes, num, 1);
    strcat(buf, num);
    ui_text(8, 50, C_WHITE, buf);

    fmt_rate(last_rate, buf);
    strcpy(num, "rate     ");
    strcat(num, buf);
    ui_text(8, 62, C_WHITE, num);

    fmt_rate(rate, buf);
    strcpy(num, "average  ");
    strcat(num, buf);
    ui_text(8, 74, C_WHITE, num);

    fmt_time(elapsed_ms, tm);
    strcpy(buf, "elapsed  ");
    strcat(buf, tm);
    ui_text(8, 86, C_WHITE, buf);

    if (rate > 0 && expected > hashes) {
        unsigned long left = expected - hashes;
        unsigned long secs = left / rate;

        if (secs < 86400UL) {
            fmt_time(secs * 1000UL, tm);
            strcpy(buf, "ETA      ~");
            strcat(buf, tm);
            ui_text(8, 98, C_WHITE, buf);
        } else {
            ui_text(8, 98, C_WHITE, "ETA      far");
        }
    } else if (expected > hashes) {
        ui_text(8, 98, C_WHITE, "ETA      ?");
    }

    done_pct = expected ? (hashes * 100UL / expected) : 0;
    strcpy(buf, "expected ");
    fmt_u32(expected, num, 1);
    strcat(buf, num);
    ui_text(8, 116, C_WHITE, buf);
    strcpy(buf, "done ");
    fmt_u32(done_pct, num, 0);
    strcat(buf, num);
    strcat(buf, "%");
    ui_text(220, 116, C_WHITE, buf);

    ui_rect(8, 132, UI_W - 16, 30, C_RED);
    ui_text(16, 138, C_WHITE, "ESC   stop and go back");
    ui_text(16, 150, C_WHITE, "the keyboard still answers between chunks");
    draw_footer("ESC stop");
}

static void draw_done(void)
{
    char buf[70], num[16], tm[16];
    int i;

    draw_header();

    {
        char nx[12];
        fmt_hex64(nonce, nx);
        strcpy(buf, "nonce  ");
        fmt_u32((unsigned long)nonce, num, 0);
        strcat(buf, num);
        strcat(buf, "  ");
        strcat(buf, nx);
        ui_text(8, 24, C_WHITE, buf);
    }

    ui_text(8, 38, C_WHITE, "response (sha256)");
    for (i = 0; i < 2; i++) {
        char line[33];

        memcpy(line, response + i * 32, 32);
        line[32] = '\0';
        ui_text(8, 50 + i * 10, C_YELLOW, line);
    }

    fmt_time(elapsed_ms, tm);
    fmt_rate(rate, num);
    strcpy(buf, "time ");
    strcat(buf, tm);
    strcat(buf, "   rate ");
    strcat(buf, num);
    ui_text(8, 74, C_WHITE, buf);

    strcpy(buf, "hashes ");
    fmt_u32(hashes, num, 1);
    strcat(buf, num);
    ui_text(8, 86, C_WHITE, buf);

    ui_rect(8, 100, UI_W - 16, 26, C_GREEN);
    ui_text(16, 104, C_WHITE, "pass-challenge needs this response");
    ui_text(16, 116, C_WHITE, "and the nonce above, as decimal.");

    if (TEST_ANSWERS[difficulty].response == NULL) {
        ui_text(8, 136, C_GREY, "KNOWN ANSWER: no table entry");
    } else if (TEST_ANSWERS[difficulty].nonce == nonce &&
               strcmp(TEST_ANSWERS[difficulty].response, response) == 0) {
        ui_text(8, 136, C_WHITE, "KNOWN ANSWER: PASS");
    } else {
        ui_text(8, 136, C_WHITE, "KNOWN ANSWER: FAIL");
    }

    ui_text(8, 158, C_WHITE, "ENTER  solve again");
    ui_text(8, 170, C_WHITE, "ESC    back to the difficulty");
    draw_footer("ENTER again");
}

static void draw_selftest(void)
{
    draw_header();
    ui_text(8, 40, C_WHITE, "SHA-256 self-test failed:");
    ui_text(8, 56, C_RED, selftest_msg);
    ui_text(8, 80, C_GREY, "the solver refuses to mine with a wrong hash");
}

static void draw(void)
{
    ui_begin();
    switch (state) {
    case ST_ENTRY:    draw_entry(); break;
    case ST_DIFF:     draw_diff(); break;
    case ST_SOLVE:    draw_solve(); break;
    case ST_DONE:     draw_done(); break;
    default:          draw_selftest(); break;
    }
    ui_end();
}

/* ------------------------------------------------------------------ */
/* Input and state                                                     */
/* ------------------------------------------------------------------ */
static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int prepare(void)
{
    uint8_t raw[51];
    int i, n;

    if (hex_len == 0 || (hex_len & 1)) {
        return -1;
    }
    n = hex_len / 2;
    for (i = 0; i < n; i++) {
        int hi = hexval(hex[i * 2]);
        int lo = hexval(hex[i * 2 + 1]);

        if (hi < 0 || lo < 0) {
            return -1;
        }
        raw[i] = (uint8_t)(hi * 16 + lo);
    }
    use_le = (raw[n - 1] >= 0x80);
    return dos_sha_setup(&sha, raw, n, use_le);
}

static void load_test_vector(void)
{
    memcpy(hex, TEST_VECTOR_HEX, HEX_MAX);
    hex[HEX_MAX] = '\0';
    hex_len = HEX_MAX;
}

static void begin_solve(void)
{
    char formatted[65];

    if (prepare() != 0) {
        return;
    }
    nonce      = 0;
    hashes     = 0;
    solved     = 0;
    response[0] = '\0';
    started_ms = ticks_to_ms(ticks_now());
    elapsed_ms = 0;
    rate       = 0;
    last_rate  = 0;
    expected   = (difficulty >= 32) ? 0xFFFFFFFFUL : (1UL << difficulty);
    (void)formatted;
    state = ST_SOLVE;
}

/* Scan one chunk. Returns 1 on a hit. */
static int solve_chunk(void)
{
    uint32_t next = 0, tries = 0;
    unsigned long t0, dt;
    uint8_t digest[32];
    int hit;

    t0 = ticks_to_ms(ticks_now());
    hit = dos_sha_scan(&sha, difficulty, nonce, CHUNK, &next, &tries, digest);
    dt = ticks_to_ms(ticks_now()) - t0;

    nonce   = next;
    hashes += tries;
    if (hit) {
        solved = 1;
        memcpy(response, "", 1);
        dos_sha_format(digest, response);
    }
    if (dt > 0) {
        last_rate = tries * 1000UL / dt;
    }
    return hit;
}

static void finish_run(void)
{
    elapsed_ms = ticks_to_ms(ticks_now()) - started_ms;
    rate = elapsed_ms ? (hashes * 1000UL / elapsed_ms) : 0;
    if (solved) {
        nonce = nonce - 1UL;      /* the scan returns the winning nonce + 1 */
        state = ST_DONE;
    }
}

/* Returns 1 when the key was consumed. */
static int key(int k)
{
    if (state == ST_ENTRY) {
        int v = hexval(k);

        if (v >= 0) {
            if (hex_len < HEX_MAX) {
                hex[hex_len++] = "0123456789abcdef"[v];
                hex[hex_len] = '\0';
            }
            return 1;
        }
        if (k == 8) {                       /* backspace */
            if (hex_len > 0) {
                hex[--hex_len] = '\0';
            }
            return 1;
        }
        if (k == 9) {                       /* TAB: built-in vector */
            load_test_vector();
            return 1;
        }
        if (k == 13) {                      /* ENTER: to difficulty */
            if (prepare() == 0) {
                state = ST_DIFF;
            }
            return 1;
        }
        return 0;
    }

    if (state == ST_DIFF) {
        if (k == 27) {
            state = ST_ENTRY;
            return 1;
        }
        if (k == 13) {
            begin_solve();
            return 1;
        }
        if (k == 0 || k == 224) {           /* extended key follows */
            int e = getch();

            if (e == 72) {                  /* up */
                if (difficulty < DIFF_MAX) difficulty++;
                return 1;
            }
            if (e == 80) {                  /* down */
                if (difficulty > DIFF_MIN) difficulty--;
                return 1;
            }
            return 1;
        }
        if (k == '+' || k == '=') {
            if (difficulty < DIFF_MAX) difficulty++;
            return 1;
        }
        if (k == '-' || k == '_') {
            if (difficulty > DIFF_MIN) difficulty--;
            return 1;
        }
        return 0;
    }

    if (state == ST_DONE) {
        if (k == 13) {
            begin_solve();
            return 1;
        }
        if (k == 27) {
            state = ST_DIFF;
            return 1;
        }
        return 0;
    }

    return 0;
}

static void wait_key(void)
{
    while (!kbhit()) {
    }
    (void)getch();
}

int main(void)
{
    char why[80];

    ui_init();

    if (dos_sha_selftest(why, (int)sizeof why) != 0) {
        strncpy(selftest_msg, why, sizeof selftest_msg - 1);
        selftest_msg[sizeof selftest_msg - 1] = '\0';
        state = ST_SELFTEST;
        for (;;) {
            draw();
        }
    }

    hex[0]  = '\0';
    hex_len = 0;

    /* Redraw only when something changed: repainting the whole screen every
     * iteration is what makes a mode 13h UI flicker. */
    dirty = 1;
    for (;;) {
        if (dirty) {
            draw();
            dirty = 0;
        }

        if (state == ST_SOLVE) {
            if (solve_chunk()) {
                finish_run();
                dirty = 1;
                continue;
            }
            elapsed_ms = ticks_to_ms(ticks_now()) - started_ms;
            rate = elapsed_ms ? (hashes * 1000UL / elapsed_ms) : 0;
            dirty = 1;
            if (kbhit()) {
                int k = getch();

                if (k == 27 || k == 'x' || k == 'X') {
                    finish_run();
                    if (!solved) {
                        state = ST_DIFF;      /* stopped: keep the difficulty */
                    }
                }
            }
            continue;
        }

        if (!kbhit()) {
            continue;
        }
        if (key(getch())) {
            dirty = 1;
        }
    }
}

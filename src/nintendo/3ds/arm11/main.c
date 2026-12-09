/* main.c - Anubis sha256 solver for the bare-metal 3DS.
 *
 * The top LCD shows the anti-anti-ai mascot. The bottom LCD is the whole UI:
 * a 40x30 text console, a 64-digit hex challenge, a 4x4 hex keyboard, and the
 * live rates. The ARM11 searches even nonces in software; the ARM9 drives the
 * 0x1000A000 SHA engine on odd nonces (or software with X). Hits are
 * re-verified by the portable core before they are accepted.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "anubis_core.h"
#include "hw.h"
#include "sha256_soft.h"
#include "../shared/shared.h"

#define COL_BG     RGB(8, 10, 16)
#define COL_TITLE  RGB(110, 220, 190)
#define COL_TEXT   RGB(210, 220, 225)
#define COL_DIM    RGB(105, 120, 130)
#define COL_OK     RGB(120, 230, 120)
#define COL_BAD    RGB(240, 110, 110)
#define COL_KEY    RGB(255, 205, 110)

#define CHUNK 8192u
#define BOT_COLS 40

extern const unsigned char _binary_mascot_bin_start[];

static anubis_ctx ctx;
static uint8_t raw[32];
static int raw_len = 32;
static int bits = 12;
static char input_hex[65];
static int input_len;
static int key_x, key_y;

static bool soft_ok;
static bool hw_ok;
static bool cpu_only;
static char hw_why[80];

static uint16_t prev_buttons;
static int state;
static uint32_t t_start;
static uint32_t t_last_paint;
static uint32_t rate_t0;
static uint64_t rate_a0;
static uint64_t a11_prev;
static uint64_t a9_prev;

static uint64_t attempts;
static uint32_t rate_hz;
static uint32_t a11_rate;
static uint32_t a9_rate;
static uint32_t found_nonce;
static uint8_t found_digest[32];
static int found_by;
static uint64_t a11_next;
static bool scan_exhausted;
static int demo_result;
static char message[41];

static const char KEYPAD[17] = "0123456789ABCDEF";
static const char DEMO_HEX[] =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const uint8_t DEMO_RAW[32] = {
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
};
static const uint8_t DEMO_DIGEST[32] = {
    0x00, 0x06, 0x2e, 0x31, 0xd8, 0x34, 0xe9, 0x6a,
    0x68, 0xe8, 0x09, 0x5f, 0x4f, 0xfb, 0x2d, 0xc2,
    0xaa, 0x07, 0xaa, 0x92, 0xeb, 0xee, 0xf2, 0x33,
    0x11, 0x0f, 0x9b, 0x17, 0x6f, 0x3a, 0x2e, 0xee,
};

enum {
    ST_KEY = 0,
    ST_SOLVE,
    ST_DONE,
};

static const char *model_name(void) {
    switch (hw_model()) {
    case 0: return "Old 3DS";
    case 1: return "Old 3DS XL";
    case 2: return "New 3DS";
    case 3: return "2DS";
    case 4: return "New 3DS XL";
    case 5: return "New 2DS XL";
    default: return "unknown model";
    }
}

static void line_clear(int row) {
    screen_fill(0, row * 8, SCREEN_BOT_W, 8, COL_BG);
}

static void set_message(const char *text) {
    unsigned i;

    for (i = 0; i + 1 < sizeof message && text[i] != '\0'; i++) {
        message[i] = text[i];
    }
    message[i] = '\0';
}

static void header(void) {
    screen_text(0, 0, "ANUBIS-SOLVER 3DS", COL_TITLE, COL_BG);
    screen_text(0, 1, "model: ", COL_DIM, COL_BG);
    screen_text(7, 1, model_name(), COL_DIM, COL_BG);
    screen_text(0, 2, "SHA-256 pow   difficulty ", COL_DIM, COL_BG);
    screen_num(25, 2, (uint32_t)bits, 2, COL_KEY, COL_BG);
}

static void paint_input(void) {
    int i;

    for (i = 0; i < 64; i++) {
        int row = 4 + i / 32;
        int col = i % 32;

        if (i < input_len) {
            screen_char(col, row, input_hex[i], COL_TEXT, COL_BG);
        } else if (i == input_len) {
            screen_char(col, row, '_', COL_KEY, COL_BG);
        } else {
            screen_char(col, row, ' ', COL_TEXT, COL_BG);
        }
    }
}

static void paint_keypad(void) {
    int ky, kx;

    for (ky = 0; ky < 4; ky++) {
        for (kx = 0; kx < 4; kx++) {
            int row = 7 + ky * 2;
            int col = 2 + kx * 9;
            bool sel = (kx == key_x && ky == key_y);
            uint32_t bg = sel ? COL_KEY : COL_BG;
            uint32_t fg = sel ? COL_BG : COL_TEXT;

            screen_fill(col * 8, row * 8, 24, 8, bg);
            screen_char(col, row, '[', sel ? COL_BG : COL_DIM, bg);
            screen_char(col + 1, row, KEYPAD[ky * 4 + kx], fg, bg);
            screen_char(col + 2, row, ']', sel ? COL_BG : COL_DIM, bg);
        }
    }
}

static void paint_keyboard(void) {
    screen_clear(COL_BG);
    header();
    screen_text(0, 3, "challenge: ", COL_DIM, COL_BG);
    screen_num(11, 3, (uint32_t)input_len, 2, COL_TEXT, COL_BG);
    screen_text(14, 3, "/64", COL_DIM, COL_BG);

    paint_input();
    paint_keypad();

    screen_text(0, 16, "A type  B del  START solve", COL_KEY, COL_BG);
    screen_text(0, 17, "Y demo  X engine  L/R diff", COL_DIM, COL_BG);
    screen_text(0, 18, "SELECT clear", COL_DIM, COL_BG);

    screen_text(0, 20, "ARM9: ", COL_DIM, COL_BG);
    screen_text(6, 20,
                !hw_ok ? "software" : (cpu_only ? "CPU/SW" : "SHA engine"),
                (!hw_ok || cpu_only) ? COL_KEY : COL_OK, COL_BG);
    screen_text(18, 20, "ARM11: software", COL_DIM, COL_BG);

    line_clear(21);
    screen_text(0, 21, message, COL_KEY, COL_BG);
}

static void solve_start(void) {
    anubis_shared_t *s = anubis_shared();

    if (input_len != 64 || anubis_hex_decode(input_hex, raw, 32) != 32) {
        set_message("need 64 hex digits");
        paint_keyboard();
        return;
    }
    raw_len = 32;
    if (anubis_prepare(&ctx, raw, raw_len) != 0) {
        set_message("bad challenge");
        paint_keyboard();
        return;
    }

    t_start = time_ms();
    t_last_paint = t_start;
    rate_t0 = t_start;
    rate_a0 = 0;
    a11_prev = 0;
    a9_prev = 0;
    a11_rate = 0;
    a9_rate = 0;
    attempts = 0;
    rate_hz = 0;
    found_nonce = 0;
    found_by = 0;
    a11_next = 0;
    demo_result = 0;
    scan_exhausted = false;
    set_message("");

    s->cmd = ANUBIS_CMD_IDLE;
    s->stop = 0;
    s->found = 0;
    s->found_by = 0;
    s->found_nonce = 0;
    s->a9_state = ANUBIS_A9_IDLE;
    s->a9_attempts = 0;
    s->a9_nonce = 0;
    s->a11_attempts = 0;
    s->a9_force_sw = cpu_only ? 1u : 0u;
    /* The engine takes 7/8 of the space; software mode stays 50/50. */
    s->a11_mask = (hw_ok && !cpu_only) ? 7u : 1u;
    s->ack = 0;
    s->seq++;
    memset((void *)s->found_digest, 0, sizeof s->found_digest);
    memset((void *)s->a9_digest, 0, sizeof s->a9_digest);
    s->raw_len = 32;
    s->bits = (uint32_t)bits;
    s->use_le = anubis_use_le(raw, raw_len) ? 1u : 0u;
    memcpy((void *)s->raw, raw, 32);
    s->magic = ANUBIS_SHARED_MAGIC;
    s->cmd = ANUBIS_CMD_SCAN;

    state = ST_SOLVE;
    led_rainbow();
}

static void paint_solve(void) {
    screen_clear(COL_BG);
    header();
    screen_text(0, 3, "SOLVING  ", COL_TITLE, COL_BG);
    screen_text(9, 3, !hw_ok ? "ARM9: software" :
                          (cpu_only ? "ARM9: CPU" : "ARM9: SHA engine"),
                (!hw_ok || cpu_only) ? COL_KEY : COL_OK, COL_BG);
    paint_input();

    screen_text(0, 9, "nonce    ", COL_DIM, COL_BG);
    screen_text(0, 10, "attempts ", COL_DIM, COL_BG);
    screen_text(0, 11, "total    ", COL_DIM, COL_BG);
    screen_text(0, 12, "arm11    ", COL_DIM, COL_BG);
    screen_text(0, 13, "arm9     ", COL_DIM, COL_BG);
    screen_text(0, 15, "A = stop", COL_KEY, COL_BG);
}

static uint32_t arm11_scan(void) {
    anubis_shared_t *s = anubis_shared();
    uint64_t n = a11_next;
    uint32_t words[16];
    uint8_t digest[32];
    uint32_t done;

    for (done = 0; done < CHUNK && n < 0x100000000ull; n++) {
        uint32_t nonce;
        uint32_t h0 = 0;

        if ((n & s->a11_mask) != 0) {
            continue;
        }
        nonce = (uint32_t)n;
        done++;
        anubis_nonce_words(&ctx, nonce, words);
        if (bits <= 32) {
            h0 = sw_sha256_words_h0(words);
        } else {
            sw_sha256_words(words, digest);
        }
        attempts++;

        if ((bits <= 32 ? anubis_h0_ok(h0, bits) : anubis_digest_ok(digest, bits))) {
            sw_sha256_words(words, digest);
            if (anubis_digest_ok(digest, bits)) {
                memcpy((void *)s->found_digest, digest, 32);
                s->found_by = 11;
                s->found_nonce = nonce;
                s->found = 1;
                s->stop = 1;
                a11_next = n + 2;
                return nonce;
            }
        }
    }

    a11_next = n;
    s->a11_attempts = (uint32_t)(attempts & 0xFFFFFFFFu);
    if (n >= 0x100000000ull) {
        scan_exhausted = true;
    }
    return 0xFFFFFFFFu;
}

static void finish_solve(int by, uint32_t nonce, const uint8_t digest[32]) {
    anubis_shared_t *s = anubis_shared();
    uint32_t dt = time_ms() - t_start;

    s->cmd = ANUBIS_CMD_STOP;
    s->stop = 1;
    attempts += s->a9_attempts;
    rate_hz = dt != 0 ? (uint32_t)(attempts * 1000u / dt) : 0;
    found_by = by;
    found_nonce = nonce;
    memcpy(found_digest, digest, 32);
    if (memcmp(raw, DEMO_RAW, sizeof raw) == 0 && bits == 12) {
        demo_result = (nonce == 1206 && memcmp(digest, DEMO_DIGEST, 32) == 0) ? 1 : 2;
    }
    state = ST_DONE;
    led_off();

    screen_clear(COL_BG);
    header();
    screen_text(0, 3,
                by == 9 ? (hw_ok && !cpu_only ? "FOUND (ARM9, SHA engine)"
                                              : "FOUND (ARM9, software)")
                        : "FOUND (ARM11, software)",
                COL_OK, COL_BG);

    screen_text(0, 5, "nonce:", COL_TITLE, COL_BG);
    screen_num(7, 5, nonce, 10, COL_TEXT, COL_BG);

    {
        char line[65];
        int i;

        anubis_hex(digest, 32, line);
        screen_text(0, 7, "response:", COL_TITLE, COL_BG);
        for (i = 0; i < 2; i++) {
            screen_text(1, 8 + i, line + i * 32, COL_TEXT, COL_BG);
        }
    }

    screen_text(0, 11, "attempts:", COL_DIM, COL_BG);
    screen_num(10, 11, (uint32_t)attempts, 10, COL_TEXT, COL_BG);
    screen_text(0, 12, "rate:", COL_DIM, COL_BG);
    screen_num(6, 12, rate_hz, 7, COL_TEXT, COL_BG);
    screen_text(14, 12, "hashes/s", COL_DIM, COL_BG);
    screen_text(0, 13, "time:", COL_DIM, COL_BG);
    screen_num(6, 13, dt, 8, COL_TEXT, COL_BG);
    screen_text(15, 13, "ms", COL_DIM, COL_BG);

    if (demo_result != 0) {
        screen_text(0, 15, demo_result == 1 ? "KNOWN ANSWER: PASS" : "KNOWN ANSWER: FAIL",
                    demo_result == 1 ? COL_OK : COL_BAD, COL_BG);
    }
    screen_text(0, 17, "A = again   B = keyboard", COL_KEY, COL_BG);

    screen_text(0, 19, "arm11: ", COL_DIM, COL_BG);
    screen_num(7, 19, a11_rate, 7, COL_DIM, COL_BG);
    screen_text(15, 19, "arm9: ", COL_DIM, COL_BG);
    screen_num(21, 19, a9_rate, 7, COL_DIM, COL_BG);
    screen_text(29, 19, "H/s", COL_DIM, COL_BG);
}

static void paint_solve_numbers(void) {
    anubis_shared_t *s = anubis_shared();
    uint64_t total = attempts + s->a9_attempts;

    line_clear(9);
    screen_text(0, 9, "nonce    ", COL_DIM, COL_BG);
    screen_num(9, 9, (uint32_t)a11_next, 10, COL_TEXT, COL_BG);
    line_clear(10);
    screen_text(0, 10, "attempts ", COL_DIM, COL_BG);
    screen_num(9, 10, (uint32_t)total, 10, COL_TEXT, COL_BG);
    line_clear(11);
    screen_text(0, 11, "total    ", COL_DIM, COL_BG);
    screen_num(9, 11, rate_hz, 7, COL_TEXT, COL_BG);
    screen_text(17, 11, "hashes/s", COL_DIM, COL_BG);
    line_clear(12);
    screen_text(0, 12, "arm11    ", COL_DIM, COL_BG);
    screen_num(9, 12, a11_rate, 7, COL_TEXT, COL_BG);
    screen_text(17, 12, "hashes/s", COL_DIM, COL_BG);
    line_clear(13);
    screen_text(0, 13, "arm9     ", COL_DIM, COL_BG);
    screen_num(9, 13, a9_rate, 7, COL_TEXT, COL_BG);
    screen_text(17, 13, "hashes/s", COL_DIM, COL_BG);
}

int main(void) {
    char why[96];
    anubis_shared_t *s = anubis_shared();

    time_init();
    pad_init();
    screen_init();

    screen_top_image(_binary_mascot_bin_start);

    soft_ok = anubis_selftest(why, sizeof why) == 0;

    s->seq = 0;
    s->cmd = ANUBIS_CMD_IDLE;
    s->stop = 0;
    {
        int wait;

        for (wait = 0; wait < 2000; wait++) {
            if (s->hw_checked == ANUBIS_HW_MAGIC) {
                hw_ok = s->hw_ok != 0;
                if (!hw_ok) {
                    int i;

                    for (i = 0; i < (int)sizeof hw_why - 1 && s->hw_why[i] != '\0'; i++) {
                        hw_why[i] = s->hw_why[i];
                    }
                    hw_why[i] = '\0';
                }
                break;
            }
            delay_ms(1);
        }
    }

    if (!soft_ok) {
        set_message("software self-test FAIL");
    } else if (!hw_ok) {
        set_message(hw_why[0] != '\0' ? hw_why : "SHA engine absent, ARM9 software");
    }

    input_len = 0;
    input_hex[0] = '\0';
    key_x = key_y = 0;
    state = ST_KEY;
    paint_keyboard();

    for (;;) {
        uint16_t now_buttons = pad_buttons();
        uint16_t pressed = (uint16_t)(now_buttons & ~prev_buttons);

        prev_buttons = now_buttons;

        switch (state) {
        case ST_KEY:
            if (pressed & BUTTON_UP) {
                key_y = (key_y + 3) & 3;
                paint_keyboard();
            } else if (pressed & BUTTON_DOWN) {
                key_y = (key_y + 1) & 3;
                paint_keyboard();
            } else if (pressed & BUTTON_LEFT) {
                key_x = (key_x + 3) & 3;
                paint_keyboard();
            } else if (pressed & BUTTON_RIGHT) {
                key_x = (key_x + 1) & 3;
                paint_keyboard();
            } else if (pressed & BUTTON_A) {
                if (input_len < 64) {
                    input_hex[input_len++] = KEYPAD[key_y * 4 + key_x];
                    input_hex[input_len] = '\0';
                    set_message("");
                } else {
                    set_message("challenge is full");
                }
                paint_keyboard();
            } else if (pressed & BUTTON_B) {
                if (input_len > 0) {
                    input_hex[--input_len] = '\0';
                    set_message("");
                }
                paint_keyboard();
            } else if (pressed & BUTTON_Y) {
                memcpy(input_hex, DEMO_HEX, 64);
                input_len = 64;
                input_hex[64] = '\0';
                bits = 12;
                set_message("demo vector loaded");
                paint_keyboard();
            } else if (pressed & BUTTON_X) {
                if (!hw_ok) {
                    set_message("SHA engine self-test failed; ARM9 is software");
                } else {
                    cpu_only = !cpu_only;
                    set_message(cpu_only ? "ARM9: CPU software" : "ARM9: SHA engine");
                }
                paint_keyboard();
            } else if (pressed & BUTTON_R) {
                if (bits < 32) {
                    bits++;
                }
                paint_keyboard();
            } else if (pressed & BUTTON_L) {
                if (bits > 1) {
                    bits--;
                }
                paint_keyboard();
            } else if (pressed & BUTTON_SELECT) {
                input_len = 0;
                input_hex[0] = '\0';
                set_message("");
                paint_keyboard();
            } else if (pressed & BUTTON_START) {
                solve_start();
                if (state == ST_SOLVE) {
                    paint_solve();
                    paint_solve_numbers();
                }
            }
            break;

        case ST_SOLVE: {
            uint32_t nonce;

            if (pressed & BUTTON_A) {
                s->cmd = ANUBIS_CMD_STOP;
                s->stop = 1;
                led_off();
                state = ST_KEY;
                paint_keyboard();
                break;
            }

            nonce = arm11_scan();
            if (nonce != 0xFFFFFFFFu) {
                uint8_t verify[32];
                uint32_t words[16];

                anubis_nonce_words(&ctx, nonce, words);
                sw_sha256_words(words, verify);
                finish_solve(11, nonce, verify);
                break;
            }

            if (s->found) {
                uint8_t verify[32];
                uint32_t words[16];

                anubis_nonce_words(&ctx, s->found_nonce, words);
                sw_sha256_words(words, verify);
                if (anubis_digest_ok(verify, bits)) {
                    finish_solve((int)s->found_by, s->found_nonce, verify);
                } else {
                    s->found = 0;
                }
                break;
            }

            if (scan_exhausted) {
                s->cmd = ANUBIS_CMD_STOP;
                s->stop = 1;
                led_off();
                state = ST_KEY;
                set_message("nonce space exhausted");
                paint_keyboard();
                break;
            }

            if (s->stop) {
                state = ST_KEY;
                paint_keyboard();
                break;
            }

            if ((time_ms() - t_last_paint) >= 250u) {
                uint32_t now = time_ms();

                t_last_paint = now;
                if ((now - rate_t0) >= 500u) {
                    uint64_t total = attempts + s->a9_attempts;
                    uint32_t dt = now - rate_t0;

                    rate_hz = (uint32_t)((total - rate_a0) * 1000u / dt);
                    a11_rate = (uint32_t)((attempts - a11_prev) * 1000u / dt);
                    a9_rate = (uint32_t)((s->a9_attempts - a9_prev) * 1000u / dt);
                    rate_a0 = total;
                    a11_prev = attempts;
                    a9_prev = s->a9_attempts;
                    rate_t0 = now;
                }
                paint_solve_numbers();
            }
            break;
        }

        case ST_DONE:
            if (pressed & BUTTON_A) {
                solve_start();
                if (state == ST_SOLVE) {
                    paint_solve();
                    paint_solve_numbers();
                }
            } else if (pressed & BUTTON_B) {
                state = ST_KEY;
                paint_keyboard();
            }
            break;
        }
    }
}

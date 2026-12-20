/* main.c - Anubis sha256 solver for the Dream Multimedia DM500-S.
 *
 * What it does:
 *
 *   1. Stops the Gemini/Enigma GUI and takes over the 720x576 8bpp vulcanfb
 *      with the PS1 port's text screen.
 *   2. Listens on TCP 8765 for the same line protocol the ESP32-S3 port uses:
 *        SCAN <hex> <bits> [start] [id]
 *        STOP | STATUS | CAPS | PING | HELP | QUIT
 *   3. Scans nonces in software SHA-256, shows hashes/rate/average/elapsed/ETA
 *      and the PS1 progress bar on the television, and sends the nonce and
 *      32-byte response back over the TCP connection.
 *
 * The last job is kept on screen until the next SCAN, STOP or QUIT. A clean
 * QUIT removes /var/etc/.dont_restart_enigma so the image's init loop starts
 * Enigma again; a hard kill leaves the marker and needs a reboot (rcS removes
 * it at the top of the next boot).
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include <stdint.h>
#include <stddef.h>

#include "anubis_config.h"
#include "anubis_core.h"
#include "fmt.h"
#include "minilib.h"
#include "platform.h"
#include "sha256_soft.h"
#include "ui.h"

#define CMD_BUF 768
#define OUT_BUF 1024

static int listen_fd = -1;
static int client_fd = -1;
static char client_buf[CMD_BUF];
static int client_len;

static int running;
static int stop_requested;
static int quit_requested;

static anubis_ctx solve_ctx;
static int difficulty;
static uint32_t start_nonce;
static uint32_t nonce;
static uint64_t attempts;
static uint64_t expected;
static uint32_t solve_start_ms;
static uint32_t last_stat_ms;
static uint64_t last_stat_attempts;
static uint32_t last_report_ms;
static uint32_t last_ui_ms;
static uint32_t rate_hz;
static uint32_t avg_hz;

static char challenge_hex[ANUBIS_MAX_RAW * 2 + 1];
static char job_id[64];
static int has_id;

static uint32_t found_nonce;
static uint8_t found_digest[32];
static uint64_t done_attempts;
static uint32_t done_elapsed_ms;
static uint32_t done_rate_hz;
static int result_ready;

/* ------------------------------------------------------------------ */
/* Small string/parse helpers                                          */
/* ------------------------------------------------------------------ */

static void client_write(int fd, const char *s) {
    int len = (int)strlen(s);
    int off = 0;

    while (off < len) {
        int n = platform_tcp_send(fd, s + off, len - off);

        if (n <= 0) {
            return;
        }
        off += n;
    }
}

static void client_line(const char *s) {
    if (client_fd < 0) {
        return;
    }
    client_write(client_fd, s);
    client_write(client_fd, "\n");
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int parse_u32(const char *s, uint32_t *out) {
    uint32_t v = 0;
    int base = 10;

    if (s == 0 || *s == '\0') {
        return 0;
    }
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        s += 2;
        if (*s == '\0') {
            return 0;
        }
    }
    while (*s != '\0') {
        int d = hexval((unsigned char)*s++);

        if (d < 0 || d >= base) {
            return 0;
        }
        if (v > (0xFFFFFFFFu - (uint32_t)d) / (uint32_t)base) {
            return 0;
        }
        v = v * (uint32_t)base + (uint32_t)d;
    }
    *out = v;
    return 1;
}

static int id_ok(const char *s) {
    size_t n = strlen(s);
    size_t i;

    if (n == 0 || n >= sizeof job_id) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
              c == '~')) {
            return 0;
        }
    }
    return 1;
}

static void copy_id(const char *s) {
    size_t i;

    for (i = 0; s[i] != '\0' && i + 1 < sizeof job_id; i++) {
        job_id[i] = s[i];
    }
    job_id[i] = '\0';
}

/* ------------------------------------------------------------------ */
/* Protocol replies                                                    */
/* ------------------------------------------------------------------ */

static void send_caps(void) {
    char buf[256];
    char *p = buf;

    p = fmt_str(p, "CAPS {\"ok\":true,\"firmware\":\"anubis-dreambox\","
                   "\"version\":\"");
    p = fmt_str(p, ANUBIS_VERSION);
    p = fmt_str(p, "\",\"target\":\"dm500\",\"cpu\":\"ppc405\","
                   "\"kernel\":\"sha-sw\",\"fb\":\"720x576x8\","
                   "\"max_raw\":");
    p = fmt_u32(p, ANUBIS_MAX_RAW);
    p = fmt_str(p, ",\"max_bits\":");
    p = fmt_u32(p, ANUBIS_MAX_BITS);
    p = fmt_str(p, ",\"port\":");
    p = fmt_u32(p, ANUBIS_TCP_PORT);
    p = fmt_str(p, "}");
    *p = '\0';
    client_line(buf);
}

static void send_status(void) {
    char buf[320];
    char *p = buf;
    uint32_t elapsed_ms = 0;
    uint64_t tries = attempts;

    if (running) {
        elapsed_ms = platform_ms() - solve_start_ms;
    } else {
        elapsed_ms = done_elapsed_ms;
    }
    if (result_ready) {
        tries = done_attempts;
    }
    p = fmt_str(p, "STATUS {\"running\":");
    p = fmt_str(p, running ? "true" : "false");
    p = fmt_str(p, ",\"tries\":");
    p = fmt_u64(p, tries);
    p = fmt_str(p, ",\"elapsed_ms\":");
    p = fmt_u32(p, elapsed_ms);
    p = fmt_str(p, ",\"rate_hs\":");
    p = fmt_u32(p, running ? rate_hz : done_rate_hz);
    p = fmt_str(p, ",\"difficulty\":");
    p = fmt_u32(p, (uint32_t)difficulty);
    p = fmt_str(p, ",\"kernel\":\"sha-sw\"");
    if (result_ready) {
        p = fmt_str(p, ",\"solved\":true");
    }
    p = fmt_str(p, "}");
    *p = '\0';
    client_line(buf);
}

static void send_help(void) {
    client_line("LOG commands:");
    client_line("LOG   SCAN <hex> <bits> [start] [id]  solve an Anubis sha256 challenge");
    client_line("LOG   STOP                              stop the running scan");
    client_line("LOG   STATUS                            show tries/rate/state");
    client_line("LOG   CAPS                              show port/UI/caps");
    client_line("LOG   PING                              PONG");
    client_line("LOG   HELP                              this list");
    client_line("LOG   QUIT                              restore Enigma and exit");
}

static void send_progress(uint32_t eta_s) {
    char buf[256];
    char *p = buf;
    uint64_t pct10 = expected ? (attempts * 1000ULL) / expected : 0;

    if (pct10 > 1000ULL) {
        pct10 = 1000ULL;
    }
    p = fmt_str(p, "LOG progress tries=");
    p = fmt_u64(p, attempts);
    p = fmt_str(p, " rate_hs=");
    p = fmt_u32(p, rate_hz);
    p = fmt_str(p, " pct=");
    p = fmt_u32(p, (uint32_t)(pct10 / 10ULL));
    *p++ = '.';
    *p++ = (char)('0' + (int)(pct10 % 10ULL));
    p = fmt_str(p, " eta_avg_s=");
    p = fmt_u32(p, eta_s);
    *p = '\0';
    client_line(buf);
}

static void send_solved(void) {
    char response[65];
    char buf[OUT_BUF];
    char *p = buf;
    uint64_t elapsed_us = (uint64_t)done_elapsed_ms * 1000ULL;

    anubis_hex(found_digest, 32, response);

    p = fmt_str(p, "LOG solved nonce=");
    p = fmt_u32(p, found_nonce);
    p = fmt_str(p, " attempts=");
    p = fmt_u64(p, done_attempts);
    p = fmt_str(p, " elapsed_ms=");
    p = fmt_u32(p, done_elapsed_ms);
    p = fmt_str(p, " rate_hs=");
    p = fmt_u32(p, done_rate_hz);
    *p = '\0';
    client_line(buf);

    p = buf;
    p = fmt_str(p, "SOLVED {\"ok\":true,\"algo\":\"sha256\",\"challenge\":\"");
    p = fmt_str(p, challenge_hex);
    p = fmt_str(p, "\",\"difficulty\":");
    p = fmt_u32(p, (uint32_t)difficulty);
    p = fmt_str(p, ",\"endian\":\"");
    p = fmt_str(p, solve_ctx.use_le ? "le" : "be");
    p = fmt_str(p, "\",\"nonce\":");
    p = fmt_u32(p, found_nonce);
    p = fmt_str(p, ",\"response\":\"");
    p = fmt_str(p, response);
    p = fmt_str(p, "\",\"attempts\":");
    p = fmt_u64(p, done_attempts);
    p = fmt_str(p, ",\"elapsed_ms\":");
    p = fmt_u32(p, done_elapsed_ms);
    p = fmt_str(p, ",\"elapsed_us\":");
    p = fmt_u64(p, elapsed_us);
    p = fmt_str(p, ",\"rate_hs\":");
    p = fmt_u32(p, done_rate_hz);
    p = fmt_str(p, ",\"kernel\":\"sha-sw\"");
    if (has_id) {
        p = fmt_str(p, ",\"id\":\"");
        p = fmt_str(p, job_id);
        *p++ = '"';
    }
    p = fmt_str(p, "}");
    *p = '\0';
    client_line(buf);

    p = buf;
    p = fmt_str(p, "PASS ");
    if (has_id) {
        p = fmt_str(p, "id=");
        p = fmt_str(p, job_id);
        *p++ = '&';
    }
    p = fmt_str(p, "response=");
    p = fmt_str(p, response);
    p = fmt_str(p, "&nonce=");
    p = fmt_u32(p, found_nonce);
    p = fmt_str(p, "&elapsedTime=");
    p = fmt_u32(p, done_elapsed_ms);
    *p = '\0';
    client_line(buf);
}

static void send_stopped(void) {
    char buf[256];
    char *p = buf;

    p = fmt_str(p, "STOPPED {\"ok\":false,\"reason\":\"stopped\",\"tries\":");
    p = fmt_u64(p, attempts);
    p = fmt_str(p, ",\"elapsed_ms\":");
    p = fmt_u32(p, platform_ms() - solve_start_ms);
    p = fmt_str(p, ",\"kernel\":\"sha-sw\"}");
    *p = '\0';
    client_line(buf);
}

static void send_exhausted(void) {
    char buf[256];
    char *p = buf;

    p = fmt_str(p, "EXHAUSTED {\"ok\":false,\"reason\":\"nonce-space-exhausted\","
                   "\"tries\":");
    p = fmt_u64(p, attempts);
    p = fmt_str(p, ",\"elapsed_ms\":");
    p = fmt_u32(p, platform_ms() - solve_start_ms);
    p = fmt_str(p, ",\"kernel\":\"sha-sw\"}");
    *p = '\0';
    client_line(buf);
}

/* ------------------------------------------------------------------ */
/* Solver                                                              */
/* ------------------------------------------------------------------ */

static uint32_t clamp_hz(uint64_t v) {
    return v > 4000000000ULL ? 4000000000u : (uint32_t)v;
}

static void refresh_stats(void) {
    uint32_t now = platform_ms();
    uint32_t dt = now - last_stat_ms;
    uint32_t elapsed_ms = now - solve_start_ms;
    uint64_t da = attempts - last_stat_attempts;

    if (dt > 0) {
        rate_hz = clamp_hz((da * 1000ULL) / (uint64_t)dt);
        last_stat_ms = now;
        last_stat_attempts = attempts;
    }
    if (elapsed_ms > 0) {
        avg_hz = clamp_hz((attempts * 1000ULL) / (uint64_t)elapsed_ms);
    }
}

static uint32_t eta_now(int *past_avg) {
    uint64_t remain;

    *past_avg = 0;
    if (avg_hz == 0) {
        return 0;
    }
    if (attempts < expected) {
        remain = expected - attempts;
    } else {
        remain = expected;
        *past_avg = 1;
    }
    return (uint32_t)(remain / (uint64_t)avg_hz);
}

static void refresh_solve_ui(int send_log) {
    uint32_t now = platform_ms();
    uint32_t elapsed_ms = now - solve_start_ms;
    uint32_t elapsed_s = elapsed_ms / 1000u;
    int past = 0;
    uint32_t eta;
    int pct = expected ? (int)((attempts * 100ULL) / expected) : 0;

    refresh_stats();
    eta = eta_now(&past);
    if (pct > 100) {
        pct = 100;
    }
    if (now - last_ui_ms >= ANUBIS_UI_MS) {
        ui_solving_update(difficulty, nonce, attempts, rate_hz, avg_hz,
                          elapsed_s, eta, past, pct);
        last_ui_ms = now;
    }
    if (send_log && now - last_report_ms >= ANUBIS_PROGRESS_MS) {
        send_progress(eta);
        last_report_ms = now;
    }
}

static void begin_job(const uint8_t *raw, int raw_len, int bits,
                      uint32_t start, const char *id) {
    difficulty = bits;
    start_nonce = start;
    nonce = start;
    attempts = 0;
    expected = bits >= 32 ? (1ULL << 32) : (1ULL << bits);
    rate_hz = 0;
    avg_hz = 0;
    done_attempts = 0;
    done_elapsed_ms = 0;
    done_rate_hz = 0;
    result_ready = 0;
    stop_requested = 0;
    has_id = id != 0 && id[0] != '\0';
    if (has_id) {
        copy_id(id);
    } else {
        job_id[0] = '\0';
    }
    solve_ctx.use_le = 0;
    (void)anubis_prepare(&solve_ctx, raw, raw_len);
    anubis_hex(raw, raw_len, challenge_hex);

    solve_start_ms = platform_ms();
    last_stat_ms = solve_start_ms;
    last_stat_attempts = 0;
    last_report_ms = solve_start_ms;
    last_ui_ms = solve_start_ms - ANUBIS_UI_MS;

    {
        char buf[192];
        char *p = buf;

        p = fmt_str(p, "LOG challenge bytes=");
        p = fmt_u32(p, (uint32_t)raw_len);
        p = fmt_str(p, " difficulty=");
        p = fmt_u32(p, (uint32_t)bits);
        p = fmt_str(p, " endian=");
        p = fmt_str(p, solve_ctx.use_le ? "le" : "be");
        p = fmt_str(p, " start=");
        p = fmt_u32(p, start);
        p = fmt_str(p, " id=");
        p = fmt_str(p, has_id ? job_id : "-");
        *p = '\0';
        client_line(buf);
    }
    client_line("LOG kernel sha-sw");

    ui_solving(difficulty, nonce, job_id);
    refresh_solve_ui(0);
    running = 1;
}

static void finish_job(void) {
    uint32_t elapsed_ms = platform_ms() - solve_start_ms;

    done_attempts = attempts;
    done_elapsed_ms = elapsed_ms;
    done_rate_hz = elapsed_ms ? clamp_hz((attempts * 1000ULL) / elapsed_ms) : 0;
    result_ready = 1;
    running = 0;
    send_solved();
    ui_done(difficulty, found_nonce, found_digest, done_attempts,
            done_elapsed_ms, done_rate_hz, job_id);
}

static void solve_batch(void) {
    uint32_t words[16];
    int i;

    for (i = 0; i < ANUBIS_SCAN_BATCH; i++) {
        uint8_t digest[32];

        anubis_nonce_words(&solve_ctx, nonce, words);
        sw_sha256_words(words, digest);
        attempts++;
        if (anubis_digest_ok(digest, difficulty)) {
            found_nonce = nonce;
            memcpy(found_digest, digest, 32);
            finish_job();
            return;
        }
        if (nonce == 0xFFFFFFFFu) {
            running = 0;
            send_exhausted();
            ui_ready(ANUBIS_TCP_PORT);
            return;
        }
        nonce++;
    }
}

/* ------------------------------------------------------------------ */
/* Client input                                                        */
/* ------------------------------------------------------------------ */

static void close_client(void) {
    if (client_fd >= 0) {
        platform_close(client_fd);
        client_fd = -1;
    }
    client_len = 0;
}

static void accept_client(void) {
    int fd = platform_tcp_accept(listen_fd);

    if (fd < 0) {
        return;
    }
    if (client_fd >= 0) {
        /* One client at a time; a stray second connection gets a short reply
         * rather than stealing the active session. */
        platform_tcp_send(fd, "ERR busy\n", 9);
        platform_close(fd);
        return;
    }
    client_fd = fd;
    client_len = 0;
    client_line("LOG anubis-dreambox ready; send HELP");
}

static char *next_token(char **pp) {
    char *p = *pp;
    char *start;

    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p == '\0') {
        *pp = p;
        return 0;
    }
    start = p;
    while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' &&
           *p != '\n') {
        p++;
    }
    if (*p != '\0') {
        *p++ = '\0';
    }
    *pp = p;
    return start;
}

static void cmd_scan(char *save) {
    uint8_t raw[ANUBIS_MAX_RAW];
    char *hex_s = next_token(&save);
    char *bits_s = next_token(&save);
    char *start_s;
    char *id_s;
    char *extra;
    uint32_t bits, start = 0;
    int raw_len;

    if (hex_s == 0 || bits_s == 0) {
        client_line("ERR usage SCAN <hex> <bits> [start] [id]");
        return;
    }
    if (running) {
        client_line("ERR busy");
        return;
    }
    if (!parse_u32(bits_s, &bits) || bits < 1 || bits > ANUBIS_MAX_BITS) {
        client_line("ERR difficulty must be 1..32 bits");
        return;
    }
    start_s = next_token(&save);
    id_s = next_token(&save);
    extra = next_token(&save);
    if (start_s != 0) {
        uint32_t v;

        if (parse_u32(start_s, &v)) {
            start = v;
        } else {
            if (id_s != 0 || extra != 0) {
                client_line("ERR start must be numeric when an id follows");
                return;
            }
            id_s = start_s;
        }
    }
    if (extra != 0) {
        client_line("ERR too many arguments");
        return;
    }
    if (id_s != 0 && !id_ok(id_s)) {
        client_line("ERR id must be 1..63 of [A-Za-z0-9._~-]");
        return;
    }
    raw_len = anubis_hex_decode(hex_s, raw, (int)sizeof raw);
    if (raw_len <= 0) {
        client_line("ERR challenge must be 2..102 hex digits, even");
        return;
    }
    if (anubis_prepare(&solve_ctx, raw, raw_len) != 0) {
        client_line("ERR challenge too long for one block");
        return;
    }
    begin_job(raw, raw_len, (int)bits, start, id_s);
}

static void process_line(char *line) {
    char *p = line;
    char *cmd;
    char *save;

    while (*p == ' ' || *p == '\t') {
        p++;
    }
    /* Strip CR/LF and trailing whitespace. */
    {
        size_t n = strlen(p);

        while (n > 0 && (p[n - 1] == '\r' || p[n - 1] == '\n' ||
                         p[n - 1] == ' ' || p[n - 1] == '\t')) {
            p[--n] = '\0';
        }
    }
    if (*p == '\0') {
        return;
    }
    save = 0;
    cmd = next_token(&p);
    if (cmd == 0) {
        return;
    }
    if (strcasecmp(cmd, "SCAN") == 0) {
        cmd_scan(p);
    } else if (strcasecmp(cmd, "STOP") == 0) {
        if (running) {
            stop_requested = 1;
            client_line("LOG stop requested");
        } else {
            client_line("ERR idle");
        }
    } else if (strcasecmp(cmd, "STATUS") == 0) {
        send_status();
    } else if (strcasecmp(cmd, "CAPS") == 0) {
        send_caps();
    } else if (strcasecmp(cmd, "PING") == 0) {
        client_line("PONG");
    } else if (strcasecmp(cmd, "HELP") == 0) {
        send_help();
    } else if (strcasecmp(cmd, "QUIT") == 0) {
        client_line("BYE");
        quit_requested = 1;
    } else {
        char buf[128];
        char *q = buf;

        q = fmt_str(q, "ERR unknown command '");
        q = fmt_str(q, cmd);
        q = fmt_str(q, "' (try HELP)");
        *q = '\0';
        client_line(buf);
    }
    (void)save;
}

static void handle_client_input(void) {
    char buf[256];
    long n;
    int i;

    if (client_fd < 0) {
        return;
    }
    n = platform_read(client_fd, buf, sizeof buf);
    if (n <= 0) {
        close_client();
        return;
    }
    if (client_len + (int)n >= (int)sizeof client_buf) {
        client_len = 0;
        client_line("ERR line too long");
        return;
    }
    memcpy(client_buf + client_len, buf, (size_t)n);
    client_len += (int)n;
    for (;;) {
        int line_end = -1;

        for (i = 0; i < client_len; i++) {
            if (client_buf[i] == '\n') {
                line_end = i;
                break;
            }
        }
        if (line_end < 0) {
            break;
        }
        client_buf[line_end] = '\0';
        process_line(client_buf);
        {
            int remain = client_len - (line_end + 1);
            int j;

            for (j = 0; j < remain; j++) {
                client_buf[j] = client_buf[line_end + 1 + j];
            }
            client_len = remain;
        }
        if (client_fd < 0) {
            break;
        }
    }
}

/* ------------------------------------------------------------------ */
/* Main                                                                */
/* ------------------------------------------------------------------ */

int main(void) {
    uint8_t *fb = 0;
    int width = 0, height = 0, pitch = 0;

    listen_fd = platform_tcp_listen(ANUBIS_TCP_PORT);
    if (listen_fd < 0) {
        return 1;
    }

    platform_stop_enigma();
    platform_sleep_ms(150);
    if (platform_fb_init(&fb, &width, &height, &pitch) != 0) {
        platform_restore_enigma();
        platform_close(listen_fd);
        return 1;
    }
    platform_set_palette();
    ui_attach(fb, width, height, pitch);
    ui_ready(ANUBIS_TCP_PORT);

    while (!quit_requested) {
        int events;

        if (running) {
            int fd = client_fd < 0 ? listen_fd : client_fd;

            events = platform_poll_read(fd, -1, 0);
            if (client_fd < 0) {
                if (events & 1) {
                    accept_client();
                }
            } else {
                if (events & 1) {
                    handle_client_input();
                }
            }
            if (stop_requested) {
                uint32_t elapsed_ms = platform_ms() - solve_start_ms;

                stop_requested = 0;
                running = 0;
                done_attempts = attempts;
                done_elapsed_ms = elapsed_ms;
                done_rate_hz = elapsed_ms
                                   ? clamp_hz((attempts * 1000ULL) /
                                              (uint64_t)elapsed_ms)
                                   : 0;
                send_stopped();
                ui_ready(ANUBIS_TCP_PORT);
                continue;
            }
            if (running) {
                solve_batch();
                if (running) {
                    refresh_solve_ui(1);
                }
            }
        } else {
            int a = client_fd < 0 ? listen_fd : -1;
            int b = client_fd;

            events = platform_poll_read(a, b, 200);
            if ((events & 1) && client_fd < 0) {
                accept_client();
            }
            if (events & 2) {
                handle_client_input();
            }
        }
    }

    close_client();
    platform_fb_close();
    platform_restore_enigma();
    platform_close(listen_fd);
    return 0;
}

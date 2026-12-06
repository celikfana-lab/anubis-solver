/* main.c - Anubis sha256 solver for the ESP32-S3.
 *
 * UART line protocol, one challenge at a time:
 *
 *   SCAN <64-hex-challenge> <difficulty-bits> [start-nonce] [id]
 *   STOP
 *   STATUS
 *   CAPS
 *   MODE HW|SW
 *   BENCH
 *   PING
 *   HELP
 *
 * The scan reports LOG lines once a second and finishes with a SOLVED line
 * containing the complete challenge, nonce, response, attempts, time, rate
 * and kernel. When an `id` was supplied it also prints the pass-challenge
 * query string.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "esp_log.h"
#include "esp_timer.h"

#include "anubis_config.h"
#include "anubis_core.h"
#include "sha256_soft.h"
#include "sha_hw.h"
#include "solver.h"
#include "uart_io.h"

static anubis_ctx g_ctx;
static anubis_job_t g_job;

static volatile bool g_running;
static volatile bool g_stop;
static volatile uint64_t g_attempts;
static volatile uint64_t g_elapsed_us;
static volatile double g_rate;

static bool g_hw_ok;
static bool g_force_sw;
static char g_hw_why[96];

static int g_bits;
static uint32_t g_start_nonce;
static char g_challenge_hex[ANUBIS_MAX_RAW * 2 + 1];
static char g_id[64];

static TaskHandle_t g_solver_task;

static uint64_t now_us(void) {
    return (uint64_t)esp_timer_get_time();
}

static uint64_t rate_from(uint64_t attempts, uint64_t elapsed_us) {
    return elapsed_us != 0 ? attempts * 1000000ULL / elapsed_us : 0;
}

static void progress_cb(void *user, const anubis_progress_t *p) {
    (void)user;
    g_attempts = p->attempts;
    g_elapsed_us = p->elapsed_us;
    g_rate = p->rate;
    uart_line("LOG progress tries=%llu rate_hs=%llu pct=%.2f eta_avg_s=%llu",
              (unsigned long long)p->attempts,
              (unsigned long long)(p->rate + 0.5), p->pct,
              (unsigned long long)p->eta_avg_s);
}

static const char *endian_name(const anubis_ctx *ctx) {
    return ctx->use_le ? "le" : "be";
}

static void print_result(const anubis_result_t *res, anubis_solve_status_t st) {
    uint64_t ms = res->elapsed_us / 1000;
    uint64_t rate = rate_from(res->attempts, res->elapsed_us);
    char response[65];

    anubis_hex(res->digest, 32, response);

    if (st == ANUBIS_SOLVE_HIT) {
        uart_line("LOG solved nonce=%lu attempts=%llu elapsed_ms=%llu rate_hs=%llu",
                  (unsigned long)res->nonce,
                  (unsigned long long)res->attempts,
                  (unsigned long long)ms, (unsigned long long)rate);
        if (g_id[0] != '\0') {
            uart_line(
                "SOLVED {\"ok\":true,\"algo\":\"sha256\",\"challenge\":\"%s\","
                "\"difficulty\":%d,\"endian\":\"%s\",\"nonce\":%lu,"
                "\"response\":\"%s\",\"attempts\":%llu,\"elapsed_ms\":%llu,"
                "\"elapsed_us\":%llu,\"rate_hs\":%llu,\"kernel\":\"%s\","
                "\"id\":\"%s\"}",
                g_challenge_hex, g_bits, endian_name(&g_ctx),
                (unsigned long)res->nonce, response,
                (unsigned long long)res->attempts, (unsigned long long)ms,
                (unsigned long long)res->elapsed_us,
                (unsigned long long)rate, anubis_kernel_name(res->kernel),
                g_id);
            uart_line(
                "PASS id=%s&response=%s&nonce=%lu&elapsedTime=%llu", g_id,
                response, (unsigned long)res->nonce, (unsigned long long)ms);
        } else {
            uart_line(
                "SOLVED {\"ok\":true,\"algo\":\"sha256\",\"challenge\":\"%s\","
                "\"difficulty\":%d,\"endian\":\"%s\",\"nonce\":%lu,"
                "\"response\":\"%s\",\"attempts\":%llu,\"elapsed_ms\":%llu,"
                "\"elapsed_us\":%llu,\"rate_hs\":%llu,\"kernel\":\"%s\"}",
                g_challenge_hex, g_bits, endian_name(&g_ctx),
                (unsigned long)res->nonce, response,
                (unsigned long long)res->attempts, (unsigned long long)ms,
                (unsigned long long)res->elapsed_us,
                (unsigned long long)rate, anubis_kernel_name(res->kernel));
            uart_line("PASS response=%s&nonce=%lu&elapsedTime=%llu", response,
                      (unsigned long)res->nonce, (unsigned long long)ms);
        }
    } else if (st == ANUBIS_SOLVE_STOPPED) {
        uart_line(
            "STOPPED {\"ok\":false,\"reason\":\"stopped\",\"tries\":%llu,"
            "\"elapsed_ms\":%llu,\"kernel\":\"%s\"}",
            (unsigned long long)res->attempts, (unsigned long long)ms,
            anubis_kernel_name(res->kernel));
    } else if (st == ANUBIS_SOLVE_EXHAUSTED) {
        uart_line(
            "EXHAUSTED {\"ok\":false,\"reason\":\"nonce-space-exhausted\","
            "\"tries\":%llu,\"elapsed_ms\":%llu,\"kernel\":\"%s\"}",
            (unsigned long long)res->attempts, (unsigned long long)ms,
            anubis_kernel_name(res->kernel));
    } else {
        uart_line(
            "ERR {\"ok\":false,\"reason\":\"sha-hw-timeout\",\"tries\":%llu,"
            "\"elapsed_ms\":%llu,\"kernel\":\"%s\"}",
            (unsigned long long)res->attempts, (unsigned long long)ms,
            anubis_kernel_name(res->kernel));
    }
}

static void solver_task(void *arg) {
    anubis_job_t *job = (anubis_job_t *)arg;
    anubis_result_t res;
    anubis_solve_status_t st = anubis_solve(job, &res);

    print_result(&res, st);
    g_attempts = res.attempts;
    g_elapsed_us = res.elapsed_us;
    g_rate = res.elapsed_us != 0
                 ? (double)res.attempts * 1000000.0 / (double)res.elapsed_us
                 : 0.0;
    g_running = false;
    g_solver_task = NULL;
    vTaskDelete(NULL);
}

static void copy_id(const char *s) {
    size_t n = strlen(s);

    if (n >= sizeof g_id) {
        n = sizeof g_id - 1;
    }
    memcpy(g_id, s, n);
    g_id[n] = '\0';
}

static bool id_ok(const char *s) {
    const unsigned char *p = (const unsigned char *)s;

    if (*p == '\0' || strlen(s) >= sizeof g_id) {
        return false;
    }
    for (; *p != '\0'; p++) {
        if (!(isalnum(*p) || *p == '-' || *p == '_' || *p == '.' || *p == '~')) {
            return false;
        }
    }
    return true;
}

static bool parse_u32(const char *s, uint32_t *out) {
    char *end = NULL;
    unsigned long v;

    if (s == NULL || *s == '\0') {
        return false;
    }
    errno = 0;
    v = strtoul(s, &end, 0);
    if (errno != 0 || end == s || *end != '\0' || v > 0xFFFFFFFFul) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

static void cmd_scan(char *save) {
    uint8_t raw[ANUBIS_MAX_RAW];
    char *hex = strtok_r(NULL, " \t", &save);
    char *bits_s = strtok_r(NULL, " \t", &save);
    char *start_s = strtok_r(NULL, " \t", &save);
    char *id_s = strtok_r(NULL, " \t", &save);
    char *extra = strtok_r(NULL, " \t", &save);
    uint32_t bits, start = 0;
    int raw_len;

    if (hex == NULL || bits_s == NULL) {
        uart_line("ERR usage SCAN <hex> <bits> [start] [id]");
        return;
    }
    if (g_running) {
        uart_line("ERR busy");
        return;
    }
    if (!parse_u32(bits_s, &bits) || bits < 1 || bits > ANUBIS_MAX_BITS) {
        uart_line("ERR difficulty must be 1..%d bits", ANUBIS_MAX_BITS);
        return;
    }
    if (start_s != NULL) {
        uint32_t v;

        if (parse_u32(start_s, &v)) {
            start = v;
        } else {
            /* The optional start was omitted; treat the token as the id. */
            if (id_s != NULL || extra != NULL) {
                uart_line("ERR start must be numeric when an id follows");
                return;
            }
            id_s = start_s;
            start_s = NULL;
        }
    }
    if (extra != NULL) {
        uart_line("ERR too many arguments");
        return;
    }
    if (id_s != NULL && !id_ok(id_s)) {
        uart_line("ERR id must be 1..63 of [A-Za-z0-9._~-]");
        return;
    }

    raw_len = anubis_hex_decode(hex, raw, (int)sizeof raw);
    if (raw_len <= 0) {
        uart_line("ERR challenge must be 2..%d hex digits, even",
                  ANUBIS_MAX_RAW * 2);
        return;
    }
    if (anubis_prepare(&g_ctx, raw, raw_len) != 0) {
        uart_line("ERR challenge too long for one block");
        return;
    }

    g_bits = (int)bits;
    g_start_nonce = start;
    g_challenge_hex[0] = '\0';
    g_id[0] = '\0';
    anubis_hex(raw, raw_len, g_challenge_hex);
    if (id_s != NULL) {
        copy_id(id_s);
    }

    g_stop = false;
    g_attempts = 0;
    g_elapsed_us = 0;
    g_rate = 0.0;
    g_running = true;

    g_job.ctx = &g_ctx;
    g_job.bits = g_bits;
    g_job.start = g_start_nonce;
    g_job.count = 0;
    g_job.kernel = (!g_force_sw && g_hw_ok) ? ANUBIS_KERNEL_HW
                                            : ANUBIS_KERNEL_SW;
    g_job.stop = &g_stop;
    g_job.progress = progress_cb;
    g_job.progress_user = NULL;

    uart_line("LOG challenge bytes=%d difficulty=%d endian=%s start=%lu id=%s",
              raw_len, g_bits, endian_name(&g_ctx),
              (unsigned long)g_start_nonce, g_id[0] ? g_id : "-");
    uart_line("LOG kernel %s%s", anubis_kernel_name(g_job.kernel),
              g_job.kernel == ANUBIS_KERNEL_SW && g_hw_ok && g_force_sw
                  ? " (forced)"
                  : "");

    if (xTaskCreatePinnedToCore(solver_task, "anubis-solve", 8192, &g_job, 6,
                                &g_solver_task, 1) != pdPASS) {
        g_running = false;
        uart_line("ERR could not start solver task");
    }
}

static void cmd_mode(char *save) {
    char *arg = strtok_r(NULL, " \t", &save);

    if (arg == NULL) {
        uart_line("MODE %s", g_force_sw ? "SW" : (g_hw_ok ? "HW" : "SW"));
        return;
    }
    if (strcasecmp(arg, "SW") == 0) {
        g_force_sw = true;
        uart_line("LOG mode sha-sw");
        return;
    }
    if (strcasecmp(arg, "HW") == 0) {
        if (!g_hw_ok) {
            uart_line("ERR sha-hw is not available: %s",
                      g_hw_why[0] ? g_hw_why : "self-test failed");
            return;
        }
        g_force_sw = false;
        uart_line("LOG mode sha-hw");
        return;
    }
    uart_line("ERR usage MODE HW|SW");
}

static uint64_t bench_kernel(anubis_kernel_t kernel, uint32_t *counter) {
    anubis_ctx ctx;
    uint32_t words[16];
    uint32_t h[8];
    uint8_t digest[32];
    uint32_t nonce = 0;
    uint64_t t0, elapsed;

    if (anubis_prepare(&ctx, ANUBIS_KATS[0].raw, ANUBIS_KATS[0].len) != 0) {
        return 0;
    }
    t0 = now_us();
    do {
        anubis_nonce_words(&ctx, nonce++, words);
        if (kernel == ANUBIS_KERNEL_HW) {
            if (!sha_hw_hash(words, h)) {
                elapsed = now_us() - t0;
                *counter = nonce - 1;
                return elapsed != 0 ? (uint64_t)(nonce - 1) * 1000000ULL / elapsed
                                    : 0;
            }
        } else {
            sw_sha256_words(words, digest);
        }
        elapsed = now_us() - t0;
    } while (elapsed < 200000);
    *counter = nonce;
    return nonce * 1000000ULL / elapsed;
}

static void cmd_bench(void) {
    uint32_t n_hw = 0, n_sw = 0;
    uint64_t hw = 0, sw;

    if (g_running) {
        uart_line("ERR busy");
        return;
    }
    if (g_hw_ok) {
        hw = bench_kernel(ANUBIS_KERNEL_HW, &n_hw);
    }
    sw = bench_kernel(ANUBIS_KERNEL_SW, &n_sw);
    uart_line("BENCH {\"hw_hs\":%llu,\"sw_hs\":%llu,\"hw_n\":%lu,\"sw_n\":%lu}",
              (unsigned long long)hw, (unsigned long long)sw,
              (unsigned long)n_hw, (unsigned long)n_sw);
}

static void cmd_caps(void) {
    uart_line(
        "CAPS {\"ok\":true,\"firmware\":\"anubis-s3\",\"version\":\"%s\","
        "\"target\":\"esp32s3\",\"cpu_mhz\":240,\"uart\":\"%s\",\"baud\":%d,"
        "\"sha_hw\":%s,\"hw_why\":\"%s\",\"mode\":\"%s\",\"max_raw\":%d,"
        "\"max_bits\":%d}",
        ANUBIS_VERSION, uart_port_name(), ANUBIS_UART_BAUD,
        g_hw_ok ? "true" : "false", g_hw_why,
        g_force_sw ? "sha-sw" : (g_hw_ok ? "sha-hw" : "sha-sw"),
        ANUBIS_MAX_RAW, ANUBIS_MAX_BITS);
}

static void cmd_status(void) {
    uart_line(
        "STATUS {\"running\":%s,\"tries\":%llu,\"elapsed_ms\":%llu,"
        "\"rate_hs\":%llu,\"difficulty\":%d,\"kernel\":\"%s\"}",
        g_running ? "true" : "false", (unsigned long long)g_attempts,
        (unsigned long long)(g_elapsed_us / 1000),
        (unsigned long long)(g_rate + 0.5), g_bits,
        g_force_sw ? "sha-sw" : (g_hw_ok ? "sha-hw" : "sha-sw"));
}

static void cmd_help(void) {
    uart_line("LOG commands:");
    uart_line("LOG   SCAN <hex> <bits> [start] [id]  solve an Anubis sha256 challenge");
    uart_line("LOG   STOP                              stop the running scan");
    uart_line("LOG   STATUS                            show tries/rate");
    uart_line("LOG   CAPS                              show firmware and SHA engine state");
    uart_line("LOG   MODE HW|SW                        force a kernel");
    uart_line("LOG   BENCH                             compare hardware and software");
    uart_line("LOG   SHADBG                            raw SHA engine registers and digest");
    uart_line("LOG   PING                              PONG");
    uart_line("LOG   HELP                              this list");
}

static void command_task(void *arg) {
    char line[256];

    (void)arg;
    for (;;) {
        char *p, *save, *cmd;

        if (uart_read_line(line, sizeof line) <= 0) {
            continue;
        }
        p = line;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == '\0') {
            continue;
        }
        save = NULL;
        cmd = strtok_r(p, " \t", &save);
        if (cmd == NULL) {
            continue;
        }

        if (strcasecmp(cmd, "SCAN") == 0) {
            cmd_scan(save);
        } else if (strcasecmp(cmd, "STOP") == 0) {
            if (g_running) {
                g_stop = true;
                uart_line("LOG stop requested");
            } else {
                uart_line("ERR idle");
            }
        } else if (strcasecmp(cmd, "STATUS") == 0) {
            cmd_status();
        } else if (strcasecmp(cmd, "CAPS") == 0) {
            cmd_caps();
        } else if (strcasecmp(cmd, "MODE") == 0) {
            cmd_mode(save);
        } else if (strcasecmp(cmd, "SHADBG") == 0) {
            char dbg[384];

            sha_hw_debug(dbg, sizeof dbg);
            uart_line("SHADBG %s", dbg);
        } else if (strcasecmp(cmd, "BENCH") == 0) {
            cmd_bench();
        } else if (strcasecmp(cmd, "PING") == 0) {
            uart_line("PONG");
        } else if (strcasecmp(cmd, "HELP") == 0) {
            cmd_help();
        } else {
            uart_line("ERR unknown command '%s' (try HELP)", cmd);
        }
    }
}

void app_main(void) {
    char why[96];
    int rc;

    esp_log_level_set("*", ESP_LOG_NONE);
    if (uart_io_init() != 0) {
        return;
    }

    uart_line("LOG boot anubis-s3 version=%s target=esp32s3 cpu=240MHz uart=%s baud=%d",
              ANUBIS_VERSION, uart_port_name(), ANUBIS_UART_BAUD);

    why[0] = '\0';
    rc = anubis_selftest(why, sizeof why);
    if (rc != 0) {
        uart_line("LOG selftest FAIL check=%d why=%s", rc, why);
    } else {
        uart_line("LOG selftest ok %d known answers", ANUBIS_KAT_COUNT);
    }

    why[0] = '\0';
    g_hw_ok = sha_hw_init(why, sizeof why);
    if (g_hw_ok) {
        g_hw_why[0] = '\0';
        uart_line("LOG sha-hw ready (SHA-256 mode 2, Typical SHA)");
    } else {
        snprintf(g_hw_why, sizeof g_hw_why, "%s",
                 why[0] ? why : "self-test failed");
        uart_line("LOG sha-hw unavailable: %s; using sha-sw", g_hw_why);
    }

    uart_line("LOG ready; send HELP or SCAN <hex> <bits> [start] [id]");
    xTaskCreatePinnedToCore(command_task, "anubis-cmd", 8192, NULL, 5, NULL, 0);
}

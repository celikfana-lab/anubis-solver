/* solver.c - scan nonces with the ESP32-S3 SHA engine or the C fallback.
 *
 * The scan task is pinned to core 1; the UART command task stays on core 0.
 * The SHA engine is a single shared block, so a second core would not raise
 * the hash rate, but it keeps the logs and STOP responsive.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include "solver.h"

#include <string.h>

#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "anubis_config.h"
#include "sha256_soft.h"
#include "sha_hw.h"

const char *anubis_kernel_name(anubis_kernel_t kernel) {
    return kernel == ANUBIS_KERNEL_HW ? "sha-hw" : "sha-sw";
}

static void digest_from_h(const uint32_t h[8], uint8_t digest[32]) {
    int i;

    for (i = 0; i < 8; i++) {
        digest[i * 4] = (uint8_t)(h[i] >> 24);
        digest[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        digest[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        digest[i * 4 + 3] = (uint8_t)h[i];
    }
}

static void report_progress(const anubis_job_t *job, uint64_t attempts,
                            uint64_t elapsed_us) {
    anubis_progress_t p;
    double space = (double)(1ULL << job->bits);

    memset(&p, 0, sizeof p);
    p.attempts = attempts;
    p.elapsed_us = elapsed_us;
    p.rate = elapsed_us != 0 ? (double)attempts * 1000000.0 / (double)elapsed_us
                             : 0.0;
    p.pct = space > 0.0 ? 100.0 * (double)attempts / space : 0.0;
    if (p.pct > 100.0) {
        p.pct = 100.0;
    }
    if (p.rate > 0.0 && (double)attempts < space) {
        p.eta_avg_s = (uint64_t)((space - (double)attempts) / p.rate + 0.5);
    } else {
        p.eta_avg_s = 0;
    }

    if (job->progress != NULL) {
        job->progress(job->progress_user, &p);
    }
}

anubis_solve_status_t anubis_solve(const anubis_job_t *job, anubis_result_t *out) {
    uint32_t words[16];
    uint32_t nonce;
    uint64_t attempts = 0;
    uint64_t count;
    uint64_t t0, now, last_report, last_yield;
    bool hit = false;

    memset(out, 0, sizeof *out);
    out->kernel = job->kernel;

    count = job->count != 0 ? job->count
                            : ((uint64_t)0xFFFFFFFFu - job->start + 1u);
    nonce = job->start;
    t0 = (uint64_t)esp_timer_get_time();
    last_report = t0;
    last_yield = t0;

    while (attempts < count) {
        uint32_t i;

        for (i = 0; i < ANUBIS_SCAN_BATCH && attempts < count; i++) {
            anubis_nonce_words(job->ctx, nonce, words);

            if (job->kernel == ANUBIS_KERNEL_HW) {
                if (job->bits <= 32) {
                    uint32_t h0;

                    if (!sha_hw_hash_h0(words, &h0)) {
                        out->attempts = attempts;
                        out->elapsed_us = (uint64_t)esp_timer_get_time() - t0;
                        return ANUBIS_SOLVE_ERROR;
                    }
                    attempts++;
                    if (anubis_h0_ok(h0, job->bits)) {
                        uint32_t h[8];

                        sha_hw_read_digest(h);
                        digest_from_h(h, out->digest);
                        if (anubis_digest_ok(out->digest, job->bits)) {
                            hit = true;
                        }
                    }
                } else {
                    uint32_t h[8];

                    if (!sha_hw_hash(words, h)) {
                        out->attempts = attempts;
                        out->elapsed_us = (uint64_t)esp_timer_get_time() - t0;
                        return ANUBIS_SOLVE_ERROR;
                    }
                    attempts++;
                    digest_from_h(h, out->digest);
                    if (anubis_digest_ok(out->digest, job->bits)) {
                        hit = true;
                    }
                }
            } else {
                sw_sha256_words(words, out->digest);
                attempts++;
                if (anubis_digest_ok(out->digest, job->bits)) {
                    hit = true;
                }
            }

            if (hit) {
                out->nonce = nonce;
                out->attempts = attempts;
                out->elapsed_us = (uint64_t)esp_timer_get_time() - t0;
                out->kernel = job->kernel;
                return ANUBIS_SOLVE_HIT;
            }
            nonce++;
        }

        now = (uint64_t)esp_timer_get_time();
        if (job->stop != NULL && *job->stop) {
            out->attempts = attempts;
            out->elapsed_us = now - t0;
            out->stopped = true;
            out->kernel = job->kernel;
            return ANUBIS_SOLVE_STOPPED;
        }
        if (now - last_report >= (uint64_t)ANUBIS_PROGRESS_MS * 1000u) {
            report_progress(job, attempts, now - t0);
            last_report = now;
        }
        if (now - last_yield >= (uint64_t)ANUBIS_YIELD_MS * 1000u) {
            vTaskDelay(pdMS_TO_TICKS(1));
            last_yield = (uint64_t)esp_timer_get_time();
        }
    }

    out->attempts = attempts;
    out->elapsed_us = (uint64_t)esp_timer_get_time() - t0;
    out->exhausted = true;
    out->kernel = job->kernel;
    return ANUBIS_SOLVE_EXHAUSTED;
}

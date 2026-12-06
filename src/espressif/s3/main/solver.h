/* solver.h - the nonce scan, on the SHA engine or in software.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "anubis_core.h"

typedef enum {
    ANUBIS_KERNEL_HW = 0,
    ANUBIS_KERNEL_SW = 1,
} anubis_kernel_t;

typedef enum {
    ANUBIS_SOLVE_HIT = 0,
    ANUBIS_SOLVE_EXHAUSTED,
    ANUBIS_SOLVE_STOPPED,
    ANUBIS_SOLVE_ERROR,
} anubis_solve_status_t;

typedef struct {
    uint64_t attempts;
    uint64_t elapsed_us;
    double rate;
    double pct;
    uint64_t eta_avg_s;
} anubis_progress_t;

typedef void (*anubis_progress_cb)(void *user, const anubis_progress_t *p);

typedef struct {
    const anubis_ctx *ctx;
    int bits;
    uint32_t start;
    uint32_t count; /* 0 means the rest of the uint32 space */
    anubis_kernel_t kernel;
    volatile bool *stop;
    anubis_progress_cb progress;
    void *progress_user;
} anubis_job_t;

typedef struct {
    uint32_t nonce;
    uint8_t digest[32];
    uint64_t attempts;
    uint64_t elapsed_us;
    anubis_kernel_t kernel;
    bool exhausted;
    bool stopped;
} anubis_result_t;

anubis_solve_status_t anubis_solve(const anubis_job_t *job, anubis_result_t *out);

const char *anubis_kernel_name(anubis_kernel_t kernel);

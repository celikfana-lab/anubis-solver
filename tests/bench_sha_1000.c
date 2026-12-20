/*
 * SHA-256 1000-challenge latency benchmark on SM75.
 *
 * Build from the repository root (with libanubis_solver.so built):
 *
 *   cc -O2 -Iinclude -Isrc tests/bench_sha_1000.c -L. -lanubis_solver \
 *      -Wl,-rpath,"$PWD" -lcrypto -lm -o build/bench_sha_1000
 *
 * Run (SASS, then PTX IMAD ILP=2, each in its own process):
 *
 *   ANUBIS_PTX=1 build/bench_sha_1000 20
 *   ANUBIS_PTX=1 ANUBIS_SASS_SHA256=0 ANUBIS_PTX_IMAD=1 build/bench_sha_1000 20
 *
 * 1005 deterministic 64-byte prefixes are generated up front.  The first five
 * solve calls are warmup and excluded; the next 1000 are timed and verified
 * against OpenSSL.  Default chunking (ANUBIS_PTX_CHUNK unset) is used, so at
 * difficulty 20 each challenge usually scans one full 4 MiB-nonce chunk
 * (4,194,304 nonces) before finding its hit.
 */
#define _POSIX_C_SOURCE 200809L
#include <openssl/sha.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "nvidia/ptx/ptx_loader.h"

#define WARMUP 5
#define CHALLENGES 1000
#define MAX_NONCE (32ULL * (1ULL << 20))

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static void make_prefix(unsigned char *p, int len, uint32_t seed) {
    uint32_t x = seed ? seed : 1u;
    for (int i = 0; i < len; i++) {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        p[i] = (unsigned char)(x >> 24);
    }
}

static int lzbits(const unsigned char d[32]) {
    int n = 0;
    for (int i = 0; i < 32; i++) {
        if (!d[i]) { n += 8; continue; }
        for (int b = 7; b >= 0; b--) {
            if (d[i] & (1u << b)) return n;
            n++;
        }
    }
    return n;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

int main(int argc, char **argv) {
    int difficulty = argc > 1 ? atoi(argv[1]) : 20;
    const int plen = 64;
    const int le = 0;
    const int total = WARMUP + CHALLENGES;
    unsigned char *prefixes = (unsigned char *)malloc((size_t)total * (size_t)plen);
    uint32_t (*mids)[8] = malloc((size_t)total * sizeof(*mids));
    double *wall = malloc((size_t)CHALLENGES * sizeof(double));
    double *ktime = malloc((size_t)CHALLENGES * sizeof(double));
    double *sorted = malloc((size_t)CHALLENGES * sizeof(double));
    const char *info = anubis_ptx_info();
    if (!prefixes || !mids || !wall || !ktime || !sorted) return 2;
    for (int i = 0; i < total; i++) {
        make_prefix(prefixes + (size_t)i * (size_t)plen, plen, (uint32_t)(i + 1));
        SHA256_CTX c;
        SHA256_Init(&c);
        SHA256_Update(&c, prefixes + (size_t)i * (size_t)plen, (size_t)plen);
        memcpy(mids[i], c.h, sizeof(uint32_t) * 8);
    }
    /* Warmup excludes CUDA context/module initialization and caches. */
    for (int i = 0; i < WARMUP; i++) {
        uint32_t nonce = 0; char hex[65]; double ms = 0;
        int rc = anubis_ptx_solve(mids[i], (uint32_t)plen, 1, le, difficulty, 1,
                                  MAX_NONCE, 0.0, &nonce, hex, &ms);
        if (rc != 0) { printf("warmup failed rc=%d\n", rc); return 3; }
    }
    double loop0 = now_ms();
    double sum_wall = 0.0, sum_kernel = 0.0;
    int failures = 0;
    for (int i = 0; i < CHALLENGES; i++) {
        int idx = WARMUP + i;
        uint32_t nonce = 0; char hex[65]; double internal_ms = 0;
        double t0 = now_ms();
        int rc = anubis_ptx_solve(mids[idx], (uint32_t)plen, 1, le, difficulty, 1,
                                  MAX_NONCE, 0.0, &nonce, hex, &internal_ms);
        double w = now_ms() - t0;
        double k = anubis_ptx_last_kernel_ms();
        if (rc != 0) { failures++; continue; }
        unsigned char buf[68], dig[32]; char cpu[65];
        memcpy(buf, prefixes + (size_t)idx * (size_t)plen, (size_t)plen);
        buf[64] = (unsigned char)(nonce >> 24);
        buf[65] = (unsigned char)(nonce >> 16);
        buf[66] = (unsigned char)(nonce >> 8);
        buf[67] = (unsigned char)(nonce);
        SHA256(buf, 68, dig);
        for (int j = 0; j < 32; j++) snprintf(cpu + 2 * j, 3, "%02x", dig[j]);
        if (strcmp(cpu, hex) != 0 || lzbits(dig) < difficulty) {
            failures++;
        }
        wall[i] = w;
        ktime[i] = k;
        sorted[i] = w;
        sum_wall += w;
        sum_kernel += k;
    }
    double loop_ms = now_ms() - loop0;
    qsort(sorted, (size_t)CHALLENGES, sizeof(double), cmp_double);
    double mean = sum_wall / CHALLENGES;
    double median = sorted[CHALLENGES / 2];
    double p95 = sorted[(int)(0.95 * (CHALLENGES - 1))];
    double max = sorted[CHALLENGES - 1];
    printf("backend: %s\n", info ? info : "(null)");
    printf("{\n");
    printf("  \"difficulty\": %d,\n", difficulty);
    printf("  \"challenges\": %d,\n", CHALLENGES);
    printf("  \"warmup\": %d,\n", WARMUP);
    printf("  \"max_nonce\": %llu,\n", (unsigned long long)MAX_NONCE);
    printf("  \"failures\": %d,\n", failures);
    printf("  \"loop_wall_s\": %.6f,\n", loop_ms / 1000.0);
    printf("  \"sum_solve_wall_s\": %.6f,\n", sum_wall / 1000.0);
    printf("  \"sum_kernel_s\": %.6f,\n", sum_kernel / 1000.0);
    printf("  \"mean_wall_ms\": %.6f,\n", mean);
    printf("  \"median_wall_ms\": %.6f,\n", median);
    printf("  \"p95_wall_ms\": %.6f,\n", p95);
    printf("  \"max_wall_ms\": %.6f,\n", max);
    printf("  \"mean_kernel_ms\": %.6f,\n", sum_kernel / CHALLENGES);
    printf("}\n");
    free(prefixes); free(mids); free(wall); free(ktime); free(sorted);
    return failures ? 1 : 0;
}

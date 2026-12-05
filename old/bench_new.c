/*
 * bench_new.c — benchmark the current libanubis_solver.so on the same four
 * challenges bench_old.c uses, through the public C API.
 *
 * This is deliberately the same measurement as bench_old.c: one solve per
 * repetition at a fixed difficulty, wall time and winning nonce per
 * repetition (the work done is nonce+1 for both, because the search starts at
 * 0 and both stop at the first hit any lane finds). It also re-verifies every
 * hit with anubis_verify_*() and reports the kernel the library picked.
 *
 * Set the ANUBIS_*_MIN_WORK variables to an out-of-reach value to force the
 * CPU paths; see compare.py.
 */
#include <anubis-solver.h>

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_ms(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static int cmp_double(const void *a, const void *b){
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

int main(int argc, char **argv){
    const char *alg = argc > 1 ? argv[1] : "fast";
    int difficulty = argc > 2 ? atoi(argv[2]) : 4;
    int reps       = argc > 3 ? atoi(argv[3]) : 10;
    int threads    = argc > 4 ? atoi(argv[4]) : 8;
    const char *challenge = argc > 5 ? argv[5] : NULL;

    static const char fast_challenge[] =
        "bench-old-vs-new-fast-challenge-0123456789abcdef0123456789abcdef";
    static const char hex_challenge[] =
        "9f2c4a71b3d60e58c1a7f4026d8b5e39a4c7f10d2b6e8359c0a1f4d7e2b9c685"
        "3e7a1c4f9b2d6085a3c6e1f804b7d295c8a0e3f6b1d4c7925a8e0f3c6b9d2a74";

    int nibbles = (!strcmp(alg, "fast") || !strcmp(alg, "slow"));
    const char *chal = challenge ? challenge
                                 : (nibbles ? fast_challenge : hex_challenge);

    double *samples = calloc((size_t)reps, sizeof *samples);
    uint64_t *nzs = calloc((size_t)reps, sizeof *nzs);
    double *rates = calloc((size_t)reps, sizeof *rates);
    if(!samples || !nzs || !rates) return 2;

    int solved = 0, verified = 0;
    uint64_t last_nonce = 0;
    char last_hex[65] = {0};

    for(int i = 0; i < reps; i++){
        uint32_t nonce32 = 0;
        char hex[65] = {0};
        double ms = 0.0;
        double t0 = now_ms();
        int rc;
        if(nibbles){
            rc = anubis_solve_nibbles(chal, difficulty, threads, 0, 0.0,
                                      &last_nonce, hex, &ms);
        } else if(!strcmp(alg, "sha256")){
            rc = anubis_solve_bits(chal, difficulty, threads, 0.0,
                                   &nonce32, hex, &ms);
            last_nonce = nonce32;
        } else if(!strcmp(alg, "argon2id")){
            rc = anubis_solve_argon2id(chal, difficulty, threads, 0.0,
                                       &nonce32, hex, &ms);
            last_nonce = nonce32;
        } else if(!strcmp(alg, "hashx")){
            rc = anubis_solve_hashx(chal, difficulty, threads, 0.0,
                                    &nonce32, hex, &ms);
            last_nonce = nonce32;
        } else {
            fprintf(stderr, "unknown algorithm '%s'\n", alg);
            free(samples); free(nzs); free(rates);
            return 2;
        }
        double t1 = now_ms();
        samples[i] = (ms > 0.0) ? ms : (t1 - t0);
        if(rc == ANUBIS_OK){
            solved++;
            nzs[i] = last_nonce;
            char want[65] = {0};
            int vrc;
            if(nibbles)
                vrc = anubis_verify_nibbles(chal, last_nonce, difficulty, want);
            else if(!strcmp(alg, "sha256"))
                vrc = anubis_verify_bits(chal, (uint32_t)last_nonce, difficulty, want);
            else if(!strcmp(alg, "argon2id"))
                vrc = anubis_verify_argon2id(chal, (uint32_t)last_nonce, difficulty, want);
            else
                vrc = anubis_verify_hashx(chal, (uint32_t)last_nonce, difficulty, want);
            if(vrc == ANUBIS_OK && !strcmp(want, hex)){
                verified++;
                memcpy(last_hex, hex, sizeof last_hex);
            }
        }
    }

    for(int i = 0; i < reps; i++)
        rates[i] = (nzs[i] > 0 && samples[i] > 0.0)
                 ? ((double)nzs[i] + 1.0) / (samples[i] / 1000.0) : 0.0;

    /* keep the original (time, nonce) pairing for the samples array; qsort
       would scramble it and the comparison script pairs them per repetition */
    double *orig = malloc((size_t)reps * sizeof *orig);
    if(!orig) return 2;
    memcpy(orig, samples, (size_t)reps * sizeof *orig);

    qsort(samples, (size_t)reps, sizeof *samples, cmp_double);
    qsort(rates, (size_t)reps, sizeof *rates, cmp_double);
    double median = reps % 2 ? samples[reps/2]
                             : 0.5 * (samples[reps/2 - 1] + samples[reps/2]);
    double median_rate = reps % 2 ? rates[reps/2]
                                  : 0.5 * (rates[reps/2 - 1] + rates[reps/2]);

    double expected = nibbles ? pow(16.0, difficulty) : pow(2.0, difficulty);
    double work = (double)last_nonce + 1.0;

    printf("{\"impl\":\"new-libanubis\",\"algorithm\":\"%s\",\"difficulty\":%d,"
           "\"threads\":%d,\"reps\":%d,\"median_ms\":%.3f,\"min_ms\":%.3f,"
           "\"max_ms\":%.3f,\"expected_hashes\":%.0f,\"work_hashes\":%.0f,"
           "\"hashes_per_sec\":%.0f,\"solved\":%d,\"verified\":%d,"
           "\"nonce\":%llu,\"response\":\"%s\",\"kernel\":\"%s\","
           "\"batch_width\":%d,\"default_threads\":%d,\"version\":\"%s\","
           "\"samples\":[",
           alg, difficulty, threads, reps, median, samples[0], samples[reps-1],
           expected, work, median_rate, solved, verified,
           (unsigned long long)last_nonce, last_hex,
           anubis_active_kernel() ? anubis_active_kernel() : "unknown",
           anubis_batch_width(), anubis_default_threads(),
           anubis_solver_version());
    for(int i = 0; i < reps; i++)
        printf("%s[%.3f,%llu]", i ? "," : "", orig[i], (unsigned long long)nzs[i]);
    printf("]}\n");

    free(samples); free(orig); free(nzs); free(rates);
    return (solved == reps && verified == reps) ? 0 : 1;
}

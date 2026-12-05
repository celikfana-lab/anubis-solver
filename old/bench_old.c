/*
 * bench_old.c — benchmark the 2026-10 flixbrute Anubis solver, unmodified.
 *
 * The snapshot in src/ is the solver as it shipped inside flixbrute: the
 * public entry point is anubis_pass_url(), not a solve() function. This
 * harness therefore builds the same synthetic challenge page the browser
 * extension would hand it, calls anubis_pass_url() once per repetition and
 * times the call. The returned pass-challenge URL is parsed back and the
 * nonce is re-hashed so a "fast" benchmark cannot silently measure a solver
 * that returns garbage.
 *
 * One JSON object per run. `samples` is [wall_ms, winning_nonce] per
 * repetition; the comparison script turns each pair into its own rate because
 * the winning nonce (and therefore the work actually done) varies with which
 * lane finds the first hit.
 *
 *   ./bench_old fast 5 20 8
 *   ./bench_old sha256 25 20 8
 *   ./bench_old argon2id 5 8 8
 *   ./bench_old hashx 24 20 8
 */
#include "anubis.h"
#include "hashx.h"
#include "util.h"

#include <openssl/sha.h>
#include <argon2.h>

#include <math.h>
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

static int hexval(int c){
    if(c >= '0' && c <= '9') return c - '0';
    if(c >= 'a' && c <= 'f') return c - 'a' + 10;
    if(c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t hex_decode(const char *hex, unsigned char *out, size_t max){
    size_t n = 0;
    for(const char *p = hex; p[0] && p[1] && n < max; p += 2){
        int a = hexval(p[0]), b = hexval(p[1]);
        if(a < 0 || b < 0) break;
        out[n++] = (unsigned char)((a << 4) | b);
    }
    return n;
}

static int check_hex(const unsigned char *h, int nibbles){
    for(int i = 0; i < nibbles; i++){
        int nib = (i & 1) ? (h[i >> 1] & 0x0f) : (h[i >> 1] >> 4);
        if(nib) return 0;
    }
    return 1;
}

static int check_bits(const unsigned char *h, int bits){
    int remaining = bits;
    for(int i = 0; i < SHA256_DIGEST_LENGTH && remaining > 0; i++){
        if(remaining >= 8){ if(h[i] != 0) return 0; remaining -= 8; }
        else { unsigned mask = 0xFFu << (8 - remaining); if(h[i] & mask) return 0; remaining = 0; }
    }
    return 1;
}

/* Parse "nonce=" and "response=" out of the pass-challenge URL. */
static int url_param_u64(const char *url, const char *key, unsigned long long *out){
    char needle[32];
    snprintf(needle, sizeof needle, "%s=", key);
    const char *p = strstr(url, needle);
    if(!p) return 0;
    p += strlen(needle);
    char *end = NULL;
    unsigned long long v = strtoull(p, &end, 10);
    if(end == p) return 0;
    *out = v;
    return 1;
}

static int url_param_hex(const char *url, const char *key, char out[65]){
    char needle[32];
    snprintf(needle, sizeof needle, "%s=", key);
    const char *p = strstr(url, needle);
    if(!p) return 0;
    p += strlen(needle);
    size_t n = 0;
    while(n < 64 && hexval((unsigned char)p[n]) >= 0) n++;
    if(n != 64) return 0;
    memcpy(out, p, 64);
    out[64] = 0;
    return 1;
}

/* Recompute the digest of a claimed nonce with the same primitives the solver
   used, and check it against the challenge difficulty. */
static int verify_old(const char *alg, int difficulty, const char *randomData,
                      unsigned long long nonce, const char *hex)
{
    unsigned char h[SHA256_DIGEST_LENGTH];
    unsigned char data[4096];
    size_t dlen = hex_decode(randomData, data, sizeof data);

    if(!strcmp(alg, "fast") || !strcmp(alg, "slow")){
        char msg[8192];
        int n = snprintf(msg, sizeof msg, "%s%llu", randomData, nonce);
        if(n <= 0 || (size_t)n >= sizeof msg) return 0;
        SHA256((const unsigned char *)msg, (size_t)n, h);
        return check_hex(h, difficulty);
    }
    if(!strcmp(alg, "sha256")){
        int use_le = (dlen > 0 && data[dlen - 1] >= 128);
        uint32_t n32 = (uint32_t)nonce;
        unsigned char msg[8192];
        if(dlen + 4 > sizeof msg) return 0;
        memcpy(msg, data, dlen);
        if(use_le){ msg[dlen+0]=n32; msg[dlen+1]=n32>>8; msg[dlen+2]=n32>>16; msg[dlen+3]=n32>>24; }
        else      { msg[dlen+0]=n32>>24; msg[dlen+1]=n32>>16; msg[dlen+2]=n32>>8; msg[dlen+3]=n32; }
        SHA256(msg, dlen + 4, h);
        if(!check_bits(h, difficulty)) return 0;
        char want[65];
        for(int i = 0; i < 32; i++) snprintf(want + 2*i, 3, "%02x", h[i]);
        return strcmp(want, hex) == 0;
    }
    if(!strcmp(alg, "hashx")){
        if(!hashx_hash_to_bytes(data, dlen, nonce, h)) return 0;
        if(!check_bits(h, difficulty)) return 0;
        char want[65];
        for(int i = 0; i < 32; i++) snprintf(want + 2*i, 3, "%02x", h[i]);
        return strcmp(want, hex) == 0;
    }
    if(!strcmp(alg, "argon2id")){
        int use_le = (dlen > 0 && data[dlen - 1] >= 128);
        unsigned char salt[8];
        for(int i = 0; i < 8; i++)
            salt[i] = use_le ? (unsigned char)(nonce >> (8*i))
                             : (unsigned char)(nonce >> (8*(7-i)));
        if(argon2id_hash_raw(2, 19456, 1, data, dlen, salt, 8, h, 32) != ARGON2_OK)
            return 0;
        if(!check_bits(h, difficulty)) return 0;
        char want[65];
        for(int i = 0; i < 32; i++) snprintf(want + 2*i, 3, "%02x", h[i]);
        return strcmp(want, hex) == 0;
    }
    return 0;
}

int main(int argc, char **argv){
    const char *alg = argc > 1 ? argv[1] : "fast";
    int difficulty = argc > 2 ? atoi(argv[2]) : 4;
    int reps       = argc > 3 ? atoi(argv[3]) : 10;
    int threads    = argc > 4 ? atoi(argv[4]) : 8;
    const char *challenge = argc > 5 ? argv[5] : NULL;

    /* Same deterministic challenges as bench_new.c. fast/slow takes ASCII
       randomData; the wasm algorithms take hex. 64 bytes is what Anubis
       actually issues. */
    static const char fast_challenge[] =
        "bench-old-vs-new-fast-challenge-0123456789abcdef0123456789abcdef";
    static const char hex_challenge[] =
        "9f2c4a71b3d60e58c1a7f4026d8b5e39a4c7f10d2b6e8359c0a1f4d7e2b9c685"
        "3e7a1c4f9b2d6085a3c6e1f804b7d295c8a0e3f6b1d4c7925a8e0f3c6b9d2a74";

    char randomData[1024];
    if(challenge){
        snprintf(randomData, sizeof randomData, "%s", challenge);
    } else if(!strcmp(alg, "fast") || !strcmp(alg, "slow")){
        snprintf(randomData, sizeof randomData, "%s", fast_challenge);
    } else {
        snprintf(randomData, sizeof randomData, "%s", hex_challenge);
    }

    char env_threads[16];
    snprintf(env_threads, sizeof env_threads, "%d", threads);
    setenv("FB_ANUBIS_THREADS", env_threads, 1);

    /* The synthetic body: the browser extension replaces main.mjs with this
       minimal page carrying the challenge JSON. */
    char body[4096];
    snprintf(body, sizeof body,
        "<!doctype html><html><head><title>Making sure you're not a bot</title>"
        "<script id=\"anubis_challenge\" type=\"application/json\">"
        "{\"challenge\":\"bench\",\"rules\":{\"algorithm\":\"%s\",\"difficulty\":%d},"
        "\"randomData\":\"%s\",\"id\":\"bench-old\",\"extensions\":[]}"
        "</script></head><body><p>cmd/anubis</p></body></html>",
        alg, difficulty, randomData);

    const char *url = "http://bench.local/challenge/page";

    double *samples = calloc((size_t)reps, sizeof *samples);
    unsigned long long *nzs = calloc((size_t)reps, sizeof *nzs);
    double *rates = calloc((size_t)reps, sizeof *rates);
    if(!samples || !nzs || !rates) return 2;

    int solved = 0, verified = 0;
    unsigned long long last_nonce = 0;
    char last_hex[65] = {0};
    int reported_difficulty = -1;

    for(int i = 0; i < reps; i++){
        double t0 = now_ms();
        char *pass = anubis_pass_url(url, body, &reported_difficulty);
        double t1 = now_ms();
        samples[i] = t1 - t0;
        if(pass){
            solved++;
            unsigned long long nonce = 0;
            char hex[65];
            if(url_param_u64(pass, "nonce", &nonce) && url_param_hex(pass, "response", hex)){
                nzs[i] = nonce;
                if(verify_old(alg, difficulty, randomData, nonce, hex)){
                    verified++;
                    last_nonce = nonce;
                    memcpy(last_hex, hex, sizeof last_hex);
                }
            }
            free(pass);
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

    double expected = (!strcmp(alg, "fast") || !strcmp(alg, "slow"))
                    ? pow(16.0, difficulty) : pow(2.0, difficulty);
    double work = (double)last_nonce + 1.0;

    printf("{\"impl\":\"old-flixbrute\",\"algorithm\":\"%s\",\"difficulty\":%d,"
           "\"threads\":%d,\"reps\":%d,\"median_ms\":%.3f,\"min_ms\":%.3f,"
           "\"max_ms\":%.3f,\"expected_hashes\":%.0f,\"work_hashes\":%.0f,"
           "\"hashes_per_sec\":%.0f,\"solved\":%d,\"verified\":%d,"
           "\"nonce\":%llu,\"response\":\"%s\",\"reported_difficulty\":%d,"
           "\"samples\":[",
           alg, difficulty, threads, reps, median, samples[0], samples[reps-1],
           expected, work, median_rate, solved, verified, last_nonce, last_hex,
           reported_difficulty);
    for(int i = 0; i < reps; i++)
        printf("%s[%.3f,%llu]", i ? "," : "", orig[i], nzs[i]);
    printf("]}\n");

    free(samples); free(orig); free(nzs); free(rates);
    return (solved == reps && verified == reps) ? 0 : 1;
}

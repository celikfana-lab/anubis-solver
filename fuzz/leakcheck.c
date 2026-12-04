/*
 * leakcheck.c — run the public entry points in a loop and look for growth.
 *
 * libFuzzer answers "does input break it"; this answers "does a working call
 * leave memory behind". It runs against an ASan build on purpose: LeakSanitizer
 * reports anything unreachable at exit, and the counter from
 * <sanitizer/allocator_interface.h> reports the slower case where every call
 * leaks a little and the pointer is still reachable somewhere.
 *
 *     build-fuzz/leakcheck corpus/parse/ corpus/solve/
 *
 * Exit status 0 means the live heap did not grow and LeakSanitizer was quiet.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sanitizer/allocator_interface.h>

#include "anubis-solver.h"
#include "anubis_fetch.h"
#include "fetch_impersonate.h"

#define WARMUP 200
#define ROUNDS 5000
/* ASan's own bookkeeping moves a little; anything past this is a real leak
 * rather than noise. Per-round, that is well under one byte. */
#define GROWTH_LIMIT (16 * 1024)

typedef struct {
    char *data;
    size_t len;
} seed;

static seed *seeds;
static size_t nseeds;

static int load_seed(const char *path) {
    FILE *f = fopen(path, "rb");
    long n;
    seed *s;

    if (f == NULL) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    n = ftell(f);
    if (n < 0) { fclose(f); return -1; }
    rewind(f);
    s = realloc(seeds, (nseeds + 1) * sizeof *seeds);
    if (s == NULL) { fclose(f); return -1; }
    seeds = s;
    s = &seeds[nseeds];
    s->len = (size_t)n;
    s->data = malloc(s->len + 1);
    if (s->data == NULL) { fclose(f); return -1; }
    if (fread(s->data, 1, s->len, f) != s->len) {
        free(s->data);
        fclose(f);
        return -1;
    }
    s->data[s->len] = '\0';
    fclose(f);
    nseeds++;
    return 0;
}

/* Every entry point with no network behind it, on one seed. Nothing here may
 * be skipped: a leak is defined by which call left the block, so each call gets
 * its own line in the report. */
static void exercise(const seed *s, int imp_ready) {
    anubis_raw_challenge ch;
    anubis_raw_solution sol;
    char err[256];
    char hex[65];
    uint32_t mid[8];
    uint32_t nonce = 0;

    memset(&ch, 0, sizeof ch);
    (void)anubis_parse_challenge_input(s->data, s->len, &ch, err, sizeof err);
    (void)anubis_parse_challenge_input(s->data, s->len, &ch, NULL, 0);

    if (ch.difficulty >= 0 && ch.difficulty <= 4) {
        memset(&sol, 0, sizeof sol);
        (void)anubis_solve_challenge_input(s->data, s->len, 1, 10.0, &sol, err,
                                           sizeof err);
    }

    memset(hex, 0, sizeof hex);
    (void)anubis_sha256_hex(s->data, s->len, hex);
    (void)anubis_sha256_midstate(s->data, s->len, mid);
    (void)anubis_verify_bits(s->data, nonce, ch.difficulty > 0 ? 1 : 0, hex);

    if (imp_ready) {
        anubis_imp_handle *h = anubis_imp_open("chrome", err, sizeof err);
        if (h != NULL) {
            char *jar = NULL;
            anubis_imp_set_cookies(h, "techaro.lol-anubis-auth=abc; x=y");
            (void)anubis_imp_cookies(h, &jar);   /* malloc'd even on failure */
            free(jar);
            anubis_imp_close(h);
        }
    }
}

int main(int argc, char **argv) {
    size_t before, after, i, round;
    int imp_ready;

    for (int a = 1; a < argc; a++) {
        if (load_seed(argv[a]) != 0) {
            fprintf(stderr, "leakcheck: cannot read %s\n", argv[a]);
            return 2;
        }
    }
    if (nseeds == 0) {
        fprintf(stderr, "leakcheck: no seeds\n");
        return 2;
    }

    imp_ready = anubis_imp_load(NULL, 0) == 0;

    /* Warm-up: first-call allocations (dlopen, the OpenSSL tables, the CPU
     * dispatch cache) are one-time and must not count as growth. */
    for (round = 0; round < WARMUP; round++) {
        for (i = 0; i < nseeds; i++) exercise(&seeds[i], imp_ready);
    }

    before = __sanitizer_get_current_allocated_bytes();
    for (round = 0; round < ROUNDS; round++) {
        for (i = 0; i < nseeds; i++) exercise(&seeds[i], imp_ready);
    }
    after = __sanitizer_get_current_allocated_bytes();

    printf("leakcheck: %zu seeds x %d rounds, live heap %zu -> %zu bytes "
           "(delta %+zd)\n",
           nseeds, ROUNDS, before, after, (ssize_t)after - (ssize_t)before);

    for (i = 0; i < nseeds; i++) free(seeds[i].data);
    free(seeds);

    if (after > before && after - before > GROWTH_LIMIT) {
        fprintf(stderr, "leakcheck: FAIL, live heap grew by %zu bytes\n",
                after - before);
        return 1;
    }
    printf("leakcheck: PASS (growth limit %d bytes)\n", GROWTH_LIMIT);
    return 0;
}

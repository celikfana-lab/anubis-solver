/*
 * bench_ptx.c -- the PTX tier's benchmark, in C.
 *
 * This replaces the ctypes drivers in this directory (kaggle_bench_ptx.py,
 * kaggle_bench_hashx_ptx.py, kaggle_bench_hashx_ptx_jit.py, kaggle_ab.py) for
 * the on-GPU measurement: it links libanubis_solver.so and calls the same
 * functions a user does, so there is no interpreter between the kernel and
 * the number. The Python scripts remain as the offline/reference harness.
 *
 * What it reports, per row:
 *   hashes       nonces the search covered (the solve returns the first hit,
 *                and the scan starts at 0, so this is nonce + 1)
 *   wall_ms      the call the user made
 *   kernel_ms    CUDA-event time around the launch(es); excludes memset and
 *                the copy-back, i.e. the hashcat-comparable number
 *   mh_s         hashes / wall
 *   kernel_mh_s  hashes / kernel
 *   verified     the winning nonce re-derived by anubis_verify_*
 *
 * Build:
 *   make bench-ptx
 *   ./build/bench_ptx --reps 3 --out /tmp/bench_ptx.json
 *
 * Environment (the library reads these):
 *   ANUBIS_PTX=1              force SHA-256 onto the PTX backend
 *   ANUBIS_PTX_HASHX=1        enable the HashX accelerator
 *   ANUBIS_PTX_HASHX_JIT=0    use the interpreter instead of the JIT
 *   ANUBIS_PTX_BLOCK, ANUBIS_PTX_CHUNK ...   kernel knobs
 */

#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "anubis-solver.h"
#include "hashx.h"
#include "nvidia/ptx/ptx_backend.h"
#include "nvidia/ptx/ptx_loader.h"

#define MAX_ROWS 64

typedef struct {
    const char *algo;
    const char *kernel;
    int difficulty;
    uint32_t nonce;
    uint64_t hashes;
    double wall_ms;
    double kernel_ms;
    double gen_ms;
    char hex[65];
    int verified;
    int rc;
    const char *note;
} row;

static row g_rows[MAX_ROWS];
static int g_nrows;

static int leading_zero_bits(const uint8_t d[32]) {
    int n = 0;

    for (int i = 0; i < 32; i++) {
        if (d[i] == 0) {
            n += 8;
            continue;
        }
        for (int b = 7; b >= 0; b--) {
            if (d[i] & (1u << b)) {
                return n;
            }
            n++;
        }
        break;
    }
    return n;
}

static void clock_now(int *sm, int *max) {
    FILE *f;
    char line[256];

    *sm = *max = 0;
    f = popen("nvidia-smi --query-gpu=clocks.sm,clocks.max.sm "
              "--format=csv,noheader,nounits 2>/dev/null", "r");
    if (f == NULL) {
        return;
    }
    if (fgets(line, sizeof(line), f) != NULL) {
        (void)sscanf(line, "%d, %d", sm, max);
    }
    pclose(f);
}

static void json_escape(const char *s, char *out, size_t cap) {
    size_t j = 0;

    if (s == NULL) {
        s = "";
    }
    for (size_t i = 0; s[i] != '\0' && j + 2 < cap; i++) {
        unsigned char c = (unsigned char)s[i];

        if (c == '"' || c == '\\') {
            out[j++] = '\\';
            out[j++] = (char)c;
        } else if (c < 0x20) {
            j += (size_t)snprintf(out + j, cap - j, "\\u%04x", c);
        } else {
            out[j++] = (char)c;
        }
    }
    out[j] = '\0';
}

static void note_row(const char *algo, const char *kernel, int difficulty,
                     int rc, const char *note) {
    row *r;

    if (g_nrows >= MAX_ROWS) {
        return;
    }
    r = &g_rows[g_nrows++];
    memset(r, 0, sizeof(*r));
    r->algo = algo;
    r->kernel = kernel;
    r->difficulty = difficulty;
    r->rc = rc;
    r->note = note;
}

/* ------------------------------------------------------------------ */
/* SHA-256: leading zero bits, the `sha256` Anubis tier                */
/* ------------------------------------------------------------------ */

static void bench_sha256(int difficulty, int reps, int threads) {
    /* 64 bytes of 0x42 keeps the prefix a whole number of blocks, which is
     * what the PTX kernels take; the nonce is appended big-endian. */
    char challenge[129];
    double best = 0.0;

    for (int i = 0; i < 128; i += 2) {
        challenge[i] = '4';
        challenge[i + 1] = '2';
    }
    challenge[128] = '\0';

    for (int rep = 0; rep < reps; rep++) {
        uint32_t nonce = 0;
        char hex[65];
        double ms = 0.0;
        double kernel_ms;
        uint64_t hashes;
        char vhex[65];
        int rc;
        row *r;

        hex[0] = '\0';
        rc = anubis_solve_bits(challenge, difficulty, threads, 120000.0,
                               &nonce, hex, &ms);
        kernel_ms = anubis_ptx_last_kernel_ms();
        if (rc != ANUBIS_OK || ms <= 0.0) {
            note_row("sha256", "ptx", difficulty, rc, "no hit / no device");
            fprintf(stderr, "  sha256 %2d bits: rc=%d (%s)\n", difficulty, rc,
                    hex);
            return;
        }
        hashes = (uint64_t)nonce + 1u;
        vhex[0] = '\0';
        if (anubis_verify_bits(challenge, nonce, difficulty, vhex) != ANUBIS_OK ||
            strcmp(vhex, hex) != 0) {
            note_row("sha256", "ptx", difficulty, -1, "digest mismatch");
            fprintf(stderr, "  sha256 %2d bits: DIGEST MISMATCH\n", difficulty);
            return;
        }

        if (g_nrows < MAX_ROWS) {
            r = &g_rows[g_nrows++];
            memset(r, 0, sizeof(*r));
            r->algo = "sha256";
            r->kernel = "ptx";
            r->difficulty = difficulty;
            r->nonce = nonce;
            r->hashes = hashes;
            r->wall_ms = ms;
            r->kernel_ms = kernel_ms;
            r->verified = 1;
            r->rc = 0;
            snprintf(r->hex, sizeof(r->hex), "%s", hex);
            if (ms > 0.0 && hashes / (ms / 1000.0) / 1e6 > best) {
                best = hashes / (ms / 1000.0) / 1e6;
            }
        }
        fprintf(stderr,
                "  sha256 %2d bits: nonce=%-9u %8.2f ms wall %10.1f MH/s"
                "  kernel %10.1f MH/s\n",
                difficulty, nonce, ms, hashes / (ms / 1000.0) / 1e6,
                kernel_ms > 0.0 ? hashes / (kernel_ms / 1000.0) / 1e6 : 0.0);
    }
    (void)best;
}

/* ------------------------------------------------------------------ */
/* HashX: interpreter and program-specialized kernel, one program      */
/* ------------------------------------------------------------------ */

static void bench_hashx(int count_bits, int reps, int jit) {
    uint8_t seed[32];
    void *state = NULL;
    size_t state_size = 0;
    uint64_t count = 1ull << count_bits;
    const char *kname = jit ? "ptx-jit" : "ptx-interp";
    double gen_ms = 0.0;

    for (int i = 0; i < 32; i++) {
        seed[i] = (uint8_t)(0x30 + i);
    }
    if (hashx_init(seed, sizeof(seed), &state, &state_size) != 0) {
        note_row("hashx", kname, 32, -1, "hashx_init failed");
        return;
    }
    if (!jit) {
        /* Load the interpreter once; reloading it inside every rep would
         * charge the driver's PTX compile to the kernel. */
        uint64_t keys[4];
        uint32_t prog[4 * 512];
        size_t n = 0;

        if (hashx_export(state, state_size, keys, prog, &n) != 0 ||
            anubis_ptx_hashx_set_program(keys, prog, (uint32_t)n) != 0 ||
            anubis_ptx_hashx_use_interpreter() != 0) {
            note_row("hashx", kname, 32, -1, "interpreter setup failed");
            hashx_free(state);
            return;
        }
    }

    /* One real hit first, so the digest is checked on this device before any
     * throughput number is quoted. For the JIT this also pays the driver
     * compile once, outside the timed runs. */
    {
        uint32_t nonce = 0;
        char hex[65] = { 0 };
        double ms = 0.0;
        int rc;

        if (jit) {
            rc = anubis_ptx_hashx_solve_state(state, state_size, 8,
                                              1ull << 20, 0.0, 1, &nonce,
                                              hex, &ms);
        } else {
            rc = anubis_ptx_hashx_solve(8, 0, 1ull << 20, &nonce, hex, &ms);
        }
        if (rc == 0) {
            uint8_t digest[32];
            char dhex[65] = { 0 };

            hashx_hash(state, state_size, nonce, digest);
            for (int i = 0; i < 32; i++) {
                snprintf(dhex + 2 * i, 3, "%02x", digest[i]);
            }
            if (strcmp(dhex, hex) != 0 || leading_zero_bits(digest) < 8) {
                note_row("hashx", kname, 8, -1, "digest mismatch");
                fprintf(stderr, "  hashx %s: DIGEST MISMATCH\n", kname);
                hashx_free(state);
                return;
            }
            fprintf(stderr, "  hashx %-9s 8-bit hit nonce=%u digest ok%s\n",
                    kname, nonce,
                    jit ? " (driver JIT compiled here)" : "");
        } else {
            fprintf(stderr, "  hashx %-9s 8-bit hit: rc=%d (no digest check)\n",
                    kname, rc);
        }
        if (jit) {
            gen_ms = anubis_ptx_hashx_jit_last_gen_ms();
        }
    }

    /* Fixed work, not first-hit: the kernel scans exactly `count` nonces at a
     * difficulty so high that a hit is unlikely, so the rate is not inflated
     * or deflated by where the first solution happened to land. */
    for (int rep = 0; rep < reps; rep++) {
        uint32_t nonce = 0;
        char hex[65] = { 0 };
        double ms = 0.0;
        uint64_t hashes = count;
        int rc;
        int verified = 1;
        row *r;

        if (jit) {
            rc = anubis_ptx_hashx_solve_state(state, state_size, 32,
                                              count - 1, 0.0, 1, &nonce, hex,
                                              &ms);
        } else {
            rc = anubis_ptx_hashx_solve(32, 0, count - 1, &nonce, hex, &ms);
        }
        if (rc == 0) {
            uint8_t digest[32];

            hashes = (uint64_t)nonce + 1u;
            hashx_hash(state, state_size, nonce, digest);
            verified = leading_zero_bits(digest) >= 32;
        } else if (rc != 1) {
            note_row("hashx", kname, 32, rc, "backend unavailable/failed");
            fprintf(stderr, "  hashx %s fixed: rc=%d\n", kname, rc);
            hashx_free(state);
            return;
        }
        if (ms <= 0.0) {
            note_row("hashx", kname, 32, -1, "no elapsed time");
            hashx_free(state);
            return;
        }

        if (g_nrows < MAX_ROWS) {
            r = &g_rows[g_nrows++];
            memset(r, 0, sizeof(*r));
            r->algo = "hashx";
            r->kernel = kname;
            r->difficulty = 32;
            r->nonce = nonce;
            r->hashes = hashes;
            r->wall_ms = ms;
            r->gen_ms = gen_ms;
            r->verified = verified;
            r->rc = rc;
            r->note = "fixed work";
            snprintf(r->hex, sizeof(r->hex), "%s", hex);
        }
        fprintf(stderr,
                "  hashx %-9s 2^%d nonces: %8.2f Mhashes %8.2f ms  "
                "%10.1f MH/s%s\n",
                kname, count_bits, (double)hashes / 1e6, ms,
                (double)hashes / (ms / 1000.0) / 1e6,
                rep == 0 ? "  (first rep)" : "");
    }
    hashx_free(state);
}

/* The library path: anubis_solve_hashx picks the accelerator itself. */
static void bench_hashx_public(int difficulty) {
    char challenge[65];
    uint32_t nonce = 0;
    char hex[65];
    double ms = 0.0;
    int rc;

    for (int i = 0; i < 64; i += 2) {
        challenge[i] = '3';
        challenge[i + 1] = '3';
    }
    challenge[64] = '\0';
    setenv("ANUBIS_GPU_HASHX", "1", 0);
    setenv("ANUBIS_PTX_HASHX", "1", 0);

    hex[0] = '\0';
    rc = anubis_solve_hashx(challenge, difficulty, 1, 120000.0, &nonce, hex,
                            &ms);
    if (rc != ANUBIS_OK) {
        fprintf(stderr, "  hashx public %2d bits: rc=%d\n", difficulty, rc);
        return;
    }
    fprintf(stderr, "  hashx public %2d bits: nonce=%u %.2f ms  %.1f MH/s\n",
            difficulty, nonce, ms,
            (double)(nonce + 1u) / (ms / 1000.0) / 1e6);
}

/* ------------------------------------------------------------------ */

static void write_json(const char *path, int sm0, int max0, int sm1) {
    char info[512];
    char ptx[512];
    char esc[1024];
    FILE *f = stdout;
    char *started;

    json_escape(anubis_gpu_info(), info, sizeof(info));
    json_escape(anubis_ptx_info(), ptx, sizeof(ptx));
    started = getenv("ANUBIS_BENCH_STARTED");
    json_escape(started ? started : "", esc, sizeof(esc));

    if (path != NULL && path[0] != '\0') {
        f = fopen(path, "w");
        if (f == NULL) {
            fprintf(stderr, "bench_ptx: cannot write %s\n", path);
            f = stdout;
        }
    }

    fprintf(f, "{\n");
    fprintf(f, "  \"tool\": \"bench_ptx\",\n");
    fprintf(f, "  \"version\": \"%s\",\n", anubis_solver_version());
    fprintf(f, "  \"started\": \"%s\",\n", esc);
    fprintf(f, "  \"gpu_info\": \"%s\",\n", info);
    fprintf(f, "  \"ptx_info\": \"%s\",\n", ptx);
    fprintf(f, "  \"ptx_available\": %d,\n", anubis_ptx_available());
    fprintf(f, "  \"backends_compiled\": %d,\n", anubis_backends_compiled());
    fprintf(f, "  \"backends_available\": %d,\n", anubis_backends_available());
    fprintf(f, "  \"sm_clock_before_mhz\": %d,\n", sm0);
    fprintf(f, "  \"sm_clock_max_mhz\": %d,\n", max0);
    fprintf(f, "  \"sm_clock_after_mhz\": %d,\n", sm1);
    fprintf(f, "  \"rows\": [");
    for (int i = 0; i < g_nrows; i++) {
        row *r = &g_rows[i];
        double mh = r->wall_ms > 0.0 ? r->hashes / (r->wall_ms / 1000.0) / 1e6
                                     : 0.0;
        double kmh = r->kernel_ms > 0.0
                         ? r->hashes / (r->kernel_ms / 1000.0) / 1e6
                         : 0.0;

        fprintf(f, "%s\n    {\"algo\": \"%s\", \"kernel\": \"%s\", "
                   "\"difficulty\": %d, \"nonce\": %u, \"hashes\": %llu, "
                   "\"wall_ms\": %.3f, \"kernel_ms\": %.3f, "
                   "\"gen_ms\": %.3f, \"mh_s\": %.1f, \"kernel_mh_s\": %.1f, "
                   "\"verified\": %s, \"rc\": %d, \"note\": \"%s\"}",
                i ? "," : "", r->algo, r->kernel, r->difficulty, r->nonce,
                (unsigned long long)r->hashes, r->wall_ms, r->kernel_ms,
                r->gen_ms, mh, kmh, r->verified ? "true" : "false", r->rc,
                r->note ? r->note : "");
    }
    fprintf(f, "%s]\n}\n", g_nrows ? "\n  " : "");
    if (f != stdout) {
        fclose(f);
    }
}

int main(int argc, char **argv) {
    int reps = 3;
    int do_sha = 1;
    int do_hashx = 1;
    int sm0 = 0, max0 = 0, sm1 = 0;
    const char *out = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--reps") == 0 && i + 1 < argc) {
            reps = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out = argv[++i];
        } else if (strcmp(argv[i], "--algo") == 0 && i + 1 < argc) {
            const char *a = argv[++i];

            do_sha = strcmp(a, "sha256") == 0 || strcmp(a, "both") == 0;
            do_hashx = strcmp(a, "hashx") == 0 || strcmp(a, "both") == 0;
        } else if (strcmp(argv[i], "--no-force") == 0) {
            /* leave ANUBIS_PTX unset: let the library pick */
        } else if (strcmp(argv[i], "--help") == 0) {
            fprintf(stderr,
                    "usage: %s [--algo sha256|hashx|both] [--reps N] "
                    "[--out FILE]\n",
                    argv[0]);
            return 0;
        }
    }
    if (reps < 1) {
        reps = 1;
    }

    /* Force the PTX tier for the SHA-256 rows; the HashX rows call the
     * backend directly, so they do not depend on this. */
    setenv("ANUBIS_PTX", "1", 1);
    /* Biggest launch per device: fewer host round trips in the fixed-work
     * rows, which is where the JIT's kernel time is small enough to notice. */
    setenv("ANUBIS_PTX_CHUNK", "16777216", 0);

    clock_now(&sm0, &max0);
    fprintf(stderr, "bench_ptx: %s\n", anubis_solver_version());
    fprintf(stderr, "  gpu: %s\n", anubis_gpu_info());
    fprintf(stderr, "  ptx: %s\n", anubis_ptx_info());
    fprintf(stderr, "  ptx available: %d, backends available: 0x%x\n",
            anubis_ptx_available(), anubis_backends_available());
    fprintf(stderr, "  sm clock: %d / %d MHz\n", sm0, max0);

    if (do_sha && anubis_ptx_available()) {
        fprintf(stderr, "\n== SHA-256 (PTX) ==\n");
        bench_sha256(24, reps, 1);
        bench_sha256(28, reps, 1);
    } else if (do_sha) {
        fprintf(stderr, "\n== SHA-256 (PTX): skipped, no device ==\n");
        note_row("sha256", "ptx", 24, -1, "no CUDA device");
    }

    if (do_hashx && anubis_ptx_hashx_jit_available()) {
        fprintf(stderr, "\n== HashX: interpreter vs JIT ==\n");
        /* 20 and 24 bits keep the interpreter run bounded (<1 s per rep at
         * ~60 MH/s for 24 bits is ~280 ms, so this is fine). */
        bench_hashx(26, reps, 0);
        bench_hashx(26, reps, 1);
        fprintf(stderr, "\n== HashX: public anubis_solve_hashx() ==\n");
        bench_hashx_public(20);
    } else if (do_hashx) {
        fprintf(stderr, "\n== HashX (PTX): skipped, no device ==\n");
        note_row("hashx", "ptx-jit", 20, -1, "no CUDA device");
    }

    clock_now(&sm1, &max0);
    write_json(out, sm0, max0, sm1);
    return 0;
}

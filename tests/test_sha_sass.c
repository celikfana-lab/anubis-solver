/*
 * Direct-SASS SHA-256 regression test on SM75.
 *
 * Build from the repository root (with libanubis_solver.so built):
 *
 *   cc -O2 -Iinclude -Isrc tests/test_sha_sass.c -L. -lanubis_solver \
 *      -Wl,-rpath,"$PWD" -lcrypto -lm -o build/test_sha_sass
 *
 * Run:
 *
 *   ANUBIS_PTX=1 build/test_sha_sass
 *
 * The test covers every 64-byte-multiple prefix length up to 192, both nonce
 * endiannesses, difficulties 0..24, an isolated no-hit search on the >32-bit
 * check path, and a sweep checked against a CPU brute force.  It requires a
 * working SM75 device with the direct-SASS SHA-256 kernel loaded (the info
 * string must contain "sha-sass").
 */
#define _POSIX_C_SOURCE 200809L
#include <openssl/sha.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "nvidia/ptx/ptx_loader.h"

static int lzbits(const unsigned char d[32]) {
    int n = 0;
    for (int i = 0; i < 32; i++) {
        if (!d[i]) {
            n += 8;
            continue;
        }
        for (int b = 7; b >= 0; b--) {
            if (d[i] & (1u << b)) {
                return n;
            }
            n++;
        }
    }
    return n;
}

static void make_prefix(unsigned char *p, int len, uint32_t seed) {
    uint32_t x = seed ? seed : 1u;
    for (int i = 0; i < len; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        p[i] = (unsigned char)(x >> 24);
    }
}

static void make_mid(const unsigned char *prefix, int plen, uint32_t mid[8]) {
    SHA256_CTX c;
    SHA256_Init(&c);
    SHA256_Update(&c, prefix, (size_t)plen);
    memcpy(mid, c.h, sizeof(uint32_t) * 8);
}

static int solve_case(int plen, int le, int diff, int seed) {
    unsigned char prefix[256];
    uint32_t mid[8], nonce = 0;
    char hex[65], cpu[65];
    double ms = 0.0;

    if (plen > (int)sizeof(prefix)) {
        return 0;
    }
    make_prefix(prefix, plen, (uint32_t)seed);
    make_mid(prefix, plen, mid);

    int rc = anubis_ptx_solve(mid, (uint32_t)plen, 1, le, diff, 1,
                              (uint64_t)1 << 28, 0.0, &nonce, hex, &ms);
    if (rc != 0) {
        printf("FAIL rc=%d plen=%d le=%d d=%d\n", rc, plen, le, diff);
        return 0;
    }

    unsigned char buf[260], dig[32];
    memcpy(buf, prefix, (size_t)plen);
    if (le) {
        buf[plen + 0] = (unsigned char)nonce;
        buf[plen + 1] = (unsigned char)(nonce >> 8);
        buf[plen + 2] = (unsigned char)(nonce >> 16);
        buf[plen + 3] = (unsigned char)(nonce >> 24);
    } else {
        buf[plen + 0] = (unsigned char)(nonce >> 24);
        buf[plen + 1] = (unsigned char)(nonce >> 16);
        buf[plen + 2] = (unsigned char)(nonce >> 8);
        buf[plen + 3] = (unsigned char)nonce;
    }
    SHA256(buf, (size_t)(plen + 4), dig);
    for (int i = 0; i < 32; i++) {
        snprintf(cpu + 2 * i, 3, "%02x", dig[i]);
    }
    int lz = lzbits(dig);
    int ok = (strcmp(cpu, hex) == 0 && lz >= diff);
    printf("%s case plen=%d le=%d d=%d nonce=%u lz=%d ms=%.3f\n",
           ok ? "PASS" : "FAIL", plen, le, diff, nonce, lz, ms);
    if (!ok) {
        printf("  gpu=%s\n  cpu=%s\n", hex, cpu);
    }
    return ok;
}

static int no_hit_case(int diff, uint64_t maxn) {
    unsigned char prefix[64];
    uint32_t mid[8], nonce = 0;
    char hex[65];
    double ms = 0.0;

    make_prefix(prefix, 64, 12345u);
    make_mid(prefix, 64, mid);
    int rc = anubis_ptx_solve(mid, 64, 1, 0, diff, 1, maxn, 0.0,
                              &nonce, hex, &ms);
    int ok = (rc == 1);
    printf("%s no-hit d=%d rc=%d ms=%.3f\n",
           ok ? "PASS" : "FAIL", diff, rc, ms);
    return ok;
}

static int sweep_case(void) {
    const int plen = 128, le = 0, minb = 12, topb = 16;
    unsigned char prefix[128];
    uint32_t mid[8];
    uint64_t levels[33], maxn = (uint64_t)1 << 20;
    int complete = 0;
    double ms = 0.0;

    make_prefix(prefix, plen, 777u);
    make_mid(prefix, plen, mid);
    for (int i = 0; i < 33; i++) {
        levels[i] = ANUBIS_PTX_NO_NONCE;
    }
    setenv("ANUBIS_PTX_CHUNK", "4096", 1);
    int rc = anubis_ptx_sweep(mid, (uint32_t)plen, le, minb, topb,
                              maxn, levels, &complete, &ms);
    int ok = (rc == 0 && complete == 1);
    printf("%s sweep rc=%d complete=%d ms=%.3f\n",
           ok ? "PASS" : "FAIL", rc, complete, ms);
    if (!ok) {
        return 0;
    }
    for (int d = minb; d <= topb; d++) {
        printf("  level %d = %llu\n", d,
               (unsigned long long)levels[d]);
        if (levels[d] == ANUBIS_PTX_NO_NONCE) {
            ok = 0;
        }
    }

    /* Verify every recorded nonce and minimality up to the top hit. */
    uint64_t top = levels[topb];
    uint64_t first[17];
    for (int i = 0; i < 17; i++) {
        first[i] = ANUBIS_PTX_NO_NONCE;
    }
    for (uint64_t n = 0; n <= top; n++) {
        unsigned char buf[132], dig[32];
        memcpy(buf, prefix, plen);
        buf[plen + 0] = (unsigned char)(n >> 24);
        buf[plen + 1] = (unsigned char)(n >> 16);
        buf[plen + 2] = (unsigned char)(n >> 8);
        buf[plen + 3] = (unsigned char)n;
        SHA256(buf, (size_t)plen + 4, dig);
        int lz = lzbits(dig);
        for (int d = minb; d <= topb && d <= lz; d++) {
            if (first[d] == ANUBIS_PTX_NO_NONCE) {
                first[d] = n;
            }
        }
    }
    for (int d = minb; d <= topb; d++) {
        if (levels[d] != first[d]) {
            printf("  FAIL level %d sweep=%llu cpu=%llu\n", d,
                   (unsigned long long)levels[d],
                   (unsigned long long)first[d]);
            ok = 0;
        }
    }
    return ok;
}

int main(void) {
    setenv("ANUBIS_PTX_CHUNK", "65536", 1);
    const char *info = anubis_ptx_info();
    printf("backend: %s\n", info);
    if (info == NULL || strstr(info, "sha-sass") == NULL) {
        printf("FAIL: direct-SASS SHA-256 backend is not active\n");
        return 1;
    }

    int ok = 1;
    const int plens[] = {0, 64, 128, 192};
    const int diffs[] = {0, 8, 12, 16, 20, 24};
    int seed = 1;
    for (int pi = 0; pi < 4; pi++) {
        for (int le = 0; le < 2; le++) {
            for (int di = 0; di < 6; di++) {
                ok &= solve_case(plens[pi], le, diffs[di], seed++);
            }
        }
    }
    ok &= no_hit_case(33, (uint64_t)1 << 20);
    ok &= no_hit_case(64, (uint64_t)1 << 20);
    ok &= sweep_case();
    printf("RESULT %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

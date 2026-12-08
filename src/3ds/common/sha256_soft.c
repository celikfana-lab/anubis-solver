/* sha256_soft.c - portable SHA-256, adapted from the UEFI port's reference.
 *
 * The UEFI port's `sha256.c` was checked against hashlib before it was used
 * here. The PS1/MS-DOS ports use the same message construction and their
 * known answers agree; this file is the portable one-block reference for the
 * ESP32-S3 host tests and the software fallback.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include "sha256_soft.h"

#include <string.h>

static const uint32_t K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
    0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
    0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
    0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sw_compress(uint32_t h[8], const uint32_t in[16]) {
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, hh;
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = in[i];
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = h[0];
    b = h[1];
    c = h[2];
    d = h[3];
    e = h[4];
    f = h[5];
    g = h[6];
    hh = h[7];

    for (i = 0; i < 64; i++) {
        uint32_t S1 = ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + K[i] + w[i];
        uint32_t S0 = ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
}

static void load_be_words(uint32_t out[16], const uint8_t block[64]) {
    int i;

    for (i = 0; i < 16; i++) {
        out[i] = ((uint32_t)block[i * 4] << 24) |
                 ((uint32_t)block[i * 4 + 1] << 16) |
                 ((uint32_t)block[i * 4 + 2] << 8) |
                 (uint32_t)block[i * 4 + 3];
    }
}

void sw_sha256_block(uint32_t h[8], const uint8_t block[64]) {
    uint32_t w[16];

    load_be_words(w, block);
    sw_compress(h, w);
}

void sw_sha256_words(const uint32_t words[16], uint8_t out[32]) {
    uint32_t h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                     0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    int i;

    sw_compress(h, words);
    for (i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)h[i];
    }
}

uint32_t sw_sha256_words_h0(const uint32_t words[16]) {
    uint32_t h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                     0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};

    sw_compress(h, words);
    return h[0];
}

void sw_sha256(const void *data, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                     0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    const uint8_t *p = (const uint8_t *)data;
    uint8_t tail[128];
    size_t full = len / 64, rem = len % 64, total, i;

    for (i = 0; i < full; i++) {
        sw_sha256_block(h, p + i * 64);
    }

    memset(tail, 0, sizeof tail);
    if (rem != 0) {
        memcpy(tail, p + full * 64, rem);
    }
    tail[rem] = 0x80u;
    total = (rem + 1 + 8 + 63) & ~(size_t)63;
    if (total > 128) {
        total = 128;
    }
    {
        uint64_t bits = (uint64_t)len * 8u;

        tail[total - 8] = (uint8_t)(bits >> 56);
        tail[total - 7] = (uint8_t)(bits >> 48);
        tail[total - 6] = (uint8_t)(bits >> 40);
        tail[total - 5] = (uint8_t)(bits >> 32);
        tail[total - 4] = (uint8_t)(bits >> 24);
        tail[total - 3] = (uint8_t)(bits >> 16);
        tail[total - 2] = (uint8_t)(bits >> 8);
        tail[total - 1] = (uint8_t)bits;
    }
    for (i = 0; i < total; i += 64) {
        sw_sha256_block(h, tail + i);
    }

    for (i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)h[i];
    }
}

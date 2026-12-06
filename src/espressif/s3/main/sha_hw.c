/* sha_hw.c - ESP32-S3 SHA accelerator, Typical SHA mode.
 *
 * Register map: TRM v1.8 chapter 18 and the S3 memory map (Table 4.3-3).
 * The engine is clocked from CRYPTO_PWM_CLK (160 MHz when the CPU runs from
 * PLL), while the CPU is at 240 MHz and APB at 80 MHz.
 *
 * The scan deliberately writes all 16 words on every nonce instead of relying
 * on the M registers retaining their previous contents. That is the safe path
 * the TRM guarantees; the faster one-word/pipelined variant can be measured
 * later without changing the protocol.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include "sha_hw.h"

#include <stdio.h>
#include <string.h>

#include "anubis_core.h"
#include "esp_rom_sys.h"

/* SHA accelerator (TRM 18.5). */
#define ANUBIS_SHA_BASE       0x6003B000u
#define ANUBIS_SHA_MODE       (ANUBIS_SHA_BASE + 0x00u)
#define ANUBIS_SHA_START      (ANUBIS_SHA_BASE + 0x10u)
#define ANUBIS_SHA_BUSY       (ANUBIS_SHA_BASE + 0x18u)
#define ANUBIS_SHA_CLEAR_IRQ  (ANUBIS_SHA_BASE + 0x24u)
#define ANUBIS_SHA_INT_ENA    (ANUBIS_SHA_BASE + 0x28u)
#define ANUBIS_SHA_H_BASE     (ANUBIS_SHA_BASE + 0x40u)
#define ANUBIS_SHA_TEXT_BASE  (ANUBIS_SHA_BASE + 0x80u)

/* System clock/reset (SYSTEM_PERIP_CLK_EN1_REG / SYSTEM_PERIP_RST_EN1_REG). */
#define ANUBIS_SYSTEM_BASE      0x600C0000u
#define ANUBIS_SYSTEM_CLK_EN1   (ANUBIS_SYSTEM_BASE + 0x1Cu)
#define ANUBIS_SYSTEM_RST_EN1   (ANUBIS_SYSTEM_BASE + 0x24u)

#define BIT(n) (1u << (n))
#define SHA_CLK_EN_BIT   BIT(2)
#define SHA_RST_BIT      BIT(2)
#define DS_RST_BIT       BIT(4)
#define HMAC_RST_BIT     BIT(5)

#define REG32(addr) (*(volatile uint32_t *)(uintptr_t)(addr))

static bool s_ready;

/* The S3 SHA register interface is little-endian: M registers take the bytes
 * of each 32-bit message word in little-endian order, and H registers return
 * digest words the same way. The block builder and the rest of the solver use
 * standard big-endian SHA-256 words, so swap on both sides. */
static uint32_t bswap32(uint32_t x) {
    return ((x & 0x000000ffu) << 24) | ((x & 0x0000ff00u) << 8) |
           ((x & 0x00ff0000u) >> 8) | ((x & 0xff000000u) >> 24);
}

static bool sha_wait(void) {
    uint32_t spin = 0;

    while (REG32(ANUBIS_SHA_BUSY) != 0) {
        if (++spin > 2000000u) {
            return false;
        }
    }
    return true;
}

static void sha_load(const uint32_t words[16]) {
    int i;

    for (i = 0; i < 16; i++) {
        REG32(ANUBIS_SHA_TEXT_BASE + (uint32_t)i * 4u) = bswap32(words[i]);
    }
    __asm__ volatile("" ::: "memory");
}

static void sha_start(void) {
    REG32(ANUBIS_SHA_START) = 1;
    __asm__ volatile("" ::: "memory");
}

void sha_hw_read_digest(uint32_t h[8]) {
    int i;

    for (i = 0; i < 8; i++) {
        h[i] = bswap32(REG32(ANUBIS_SHA_H_BASE + (uint32_t)i * 4u));
    }
}

static bool sha_hw_hash_raw(const uint32_t words[16], uint32_t h[8]) {
    sha_load(words);
    sha_start();
    if (!sha_wait()) {
        return false;
    }
    sha_hw_read_digest(h);
    return true;
}

bool sha_hw_hash(const uint32_t words[16], uint32_t h[8]) {
    if (!s_ready) {
        return false;
    }
    return sha_hw_hash_raw(words, h);
}

bool sha_hw_hash_h0(const uint32_t words[16], uint32_t *h0) {
    if (!s_ready) {
        return false;
    }
    sha_load(words);
    sha_start();
    if (!sha_wait()) {
        return false;
    }
    *h0 = bswap32(REG32(ANUBIS_SHA_H_BASE));
    return true;
}

void sha_hw_debug(char *out, size_t n) {
    anubis_ctx ctx;
    uint32_t words[16];
    uint32_t h[8] = {0};
    uint8_t digest[32];
    char got[65];
    bool ok;
    int i;

    if (out == NULL || n == 0) {
        return;
    }
    ok = false;
    if (anubis_prepare(&ctx, ANUBIS_KATS[1].raw, ANUBIS_KATS[1].len) == 0) {
        anubis_nonce_words(&ctx, ANUBIS_KATS[1].nonce, words);
        ok = sha_hw_hash_raw(words, h);
    }
    if (ok) {
        for (i = 0; i < 8; i++) {
            digest[i * 4] = (uint8_t)(h[i] >> 24);
            digest[i * 4 + 1] = (uint8_t)(h[i] >> 16);
            digest[i * 4 + 2] = (uint8_t)(h[i] >> 8);
            digest[i * 4 + 3] = (uint8_t)h[i];
        }
        anubis_hex(digest, 32, got);
    } else {
        snprintf(got, sizeof got, "<timeout>");
    }
    snprintf(out, n,
             "clk=%08lx rst=%08lx mode=%08lx busy=%08lx ok=%d "
             "h=%08lx,%08lx,%08lx,%08lx,%08lx,%08lx,%08lx,%08lx got=%s want=%s",
             (unsigned long)REG32(ANUBIS_SYSTEM_CLK_EN1),
             (unsigned long)REG32(ANUBIS_SYSTEM_RST_EN1),
             (unsigned long)REG32(ANUBIS_SHA_MODE),
             (unsigned long)REG32(ANUBIS_SHA_BUSY), (int)ok,
             (unsigned long)h[0], (unsigned long)h[1], (unsigned long)h[2],
             (unsigned long)h[3], (unsigned long)h[4], (unsigned long)h[5],
             (unsigned long)h[6], (unsigned long)h[7], got,
             ANUBIS_KATS[1].digest);
}

static bool hw_check(const anubis_ctx *ctx, uint32_t nonce, const char *want) {
    uint32_t words[16];
    uint32_t h[8];
    uint8_t digest[32];
    char got[65];
    int i;

    anubis_nonce_words(ctx, nonce, words);
    if (!sha_hw_hash(words, h)) {
        return false;
    }
    for (i = 0; i < 8; i++) {
        digest[i * 4] = (uint8_t)(h[i] >> 24);
        digest[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        digest[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        digest[i * 4 + 3] = (uint8_t)h[i];
    }
    anubis_hex(digest, 32, got);
    return strcmp(got, want) == 0;
}

bool sha_hw_init(char *why, size_t why_len) {
    anubis_ctx ctx;
    uint32_t clk, rst;

    if (why != NULL && why_len > 0) {
        why[0] = '\0';
    }

    clk = REG32(ANUBIS_SYSTEM_CLK_EN1);
    REG32(ANUBIS_SYSTEM_CLK_EN1) = clk | SHA_CLK_EN_BIT;

    rst = REG32(ANUBIS_SYSTEM_RST_EN1);
    REG32(ANUBIS_SYSTEM_RST_EN1) = rst | SHA_RST_BIT;
    esp_rom_delay_us(10);
    /* Release SHA, DS and HMAC: the latter two hold SHA in reset while their
     * reset bits are asserted. */
    REG32(ANUBIS_SYSTEM_RST_EN1) =
        (rst | SHA_RST_BIT) & ~(SHA_RST_BIT | DS_RST_BIT | HMAC_RST_BIT);
    esp_rom_delay_us(10);

    REG32(ANUBIS_SHA_MODE) = 2; /* SHA-256 */
    REG32(ANUBIS_SHA_INT_ENA) = 0;
    REG32(ANUBIS_SHA_CLEAR_IRQ) = 1;
    esp_rom_delay_us(10);

    /* hw_check() goes through the same public path as the scan, which is
     * gated on s_ready; mark the engine ready for the duration of the test
     * and drop it again if any vector fails. */
    s_ready = true;

    /* Exercise the paths the scan uses: 32-byte aligned BE, 32-byte aligned
     * LE, and a 5-byte unaligned challenge. */
    if (anubis_prepare(&ctx, ANUBIS_KATS[1].raw, ANUBIS_KATS[1].len) != 0 ||
        !hw_check(&ctx, ANUBIS_KATS[1].nonce, ANUBIS_KATS[1].digest)) {
        if (why != NULL && why_len > 0) {
            snprintf(why, why_len, "SHA-256 BE self-test failed");
        }
        s_ready = false;
        return false;
    }
    if (anubis_prepare(&ctx, ANUBIS_KATS[2].raw, ANUBIS_KATS[2].len) != 0 ||
        !hw_check(&ctx, ANUBIS_KATS[2].nonce, ANUBIS_KATS[2].digest)) {
        if (why != NULL && why_len > 0) {
            snprintf(why, why_len, "SHA-256 LE self-test failed");
        }
        s_ready = false;
        return false;
    }
    if (anubis_prepare(&ctx, ANUBIS_KATS[6].raw, ANUBIS_KATS[6].len) != 0 ||
        !hw_check(&ctx, ANUBIS_KATS[6].nonce, ANUBIS_KATS[6].digest)) {
        if (why != NULL && why_len > 0) {
            snprintf(why, why_len, "SHA-256 unaligned self-test failed");
        }
        s_ready = false;
        return false;
    }

    return true;
}

bool sha_hw_ready(void) {
    return s_ready;
}

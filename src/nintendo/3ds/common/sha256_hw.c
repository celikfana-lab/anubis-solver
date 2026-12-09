#include "sha256_hw.h"

#include <string.h>

#include "sha256_soft.h"

/* Two regs windows exist for this block:
 *
 *   ARM9  : SHA_CNT 0x1000A000, SHA_HASH 0x1000A040, FIFO 0x1000A080
 *   ARM11 : SHA_CNT 0x10101000, SHA_HASH 0x10101040, FIFO 0x10301000
 *
 * The ARM9 window is the one 3dbrew documents and GodMode9 uses. The ARM11
 * window is what libn3ds uses; it is compiled in only for the optional
 * ANUBIS_3DS_ARM11_SHA experiment because an unmapped window would fault
 * during bring-up. The default 3DS build runs the engine from the ARM9.
 */
#if defined(ANUBIS_3DS_ARM9)
#define SHA_REGS_BASE 0x10000000u
#define SHA_REG_OFS   0xA000u
#define SHA_FIFO_ADDR 0x1000A080u
#elif defined(ANUBIS_3DS_ARM11)
#define SHA_REGS_BASE 0x10100000u
#define SHA_REG_OFS   0x1000u
#define SHA_FIFO_ADDR 0x10301000u
#endif

#if !defined(ANUBIS_3DS_ARM9) && !defined(ANUBIS_3DS_ARM11)

bool sha3ds_hw_init(char *why, unsigned why_len) {
    if (why != NULL && why_len > 0) {
        why[0] = '\0';
    }
    (void)why_len;
    return true;
}

bool sha3ds_hw_ready(void) {
    return true;
}

bool sha3ds_hw_busy(void) {
    return false;
}

void sha3ds_hw_hash(const uint32_t *words, unsigned bytes, uint8_t out[32]) {
    uint8_t raw[128];
    unsigned i;

    if (bytes > sizeof raw) {
        bytes = sizeof raw;
    }
    for (i = 0; i < bytes; i += 4) {
        uint32_t w = words[i / 4];

        raw[i + 0] = (uint8_t)(w >> 24);
        raw[i + 1] = (uint8_t)(w >> 16);
        raw[i + 2] = (uint8_t)(w >> 8);
        raw[i + 3] = (uint8_t)w;
    }
    sw_sha256(raw, bytes, out);
}

#else

#define SHA_CNT      (*(volatile uint32_t *)(SHA_REGS_BASE + SHA_REG_OFS))
#define SHA_BLKCNT   (*(volatile uint32_t *)(SHA_REGS_BASE + SHA_REG_OFS + 0x04))
#define SHA_HASH     ((volatile uint32_t *)(SHA_REGS_BASE + SHA_REG_OFS + 0x40))
#define SHA_FIFO     ((volatile uint32_t *)SHA_FIFO_ADDR)

#define SHA_CNT_BUSY   (1u << 0)
#define SHA_CNT_FINAL  (1u << 1)
#define SHA_CNT_OUT_BIG (1u << 3)
#define SHA_CNT_MODE   (3u << 4)
#define SHA_CNT_SHA256 (0u << 4)

/* The FIFO is a byte stream. `words` are big-endian SHA-256 message words
 * (0x00010203 for bytes 00 01 02 03), but a 32-bit store on the little-endian
 * ARM9 sends its bytes least-significant first. Swapping each word here makes
 * the FIFO receive the message in order; without it the engine hashes every
 * four-byte group reversed and the self-test fails. */
static inline uint32_t fifo_word(uint32_t w) {
    return __builtin_bswap32(w);
}

static bool hw_ok;

static bool wait_flag(uint32_t mask, bool set, uint32_t limit) {
    while (((SHA_CNT & mask) != 0) != set) {
        if (--limit == 0) {
            return false;
        }
    }
    return true;
}

bool sha3ds_hw_init(char *why, unsigned why_len) {
    /* A 36-byte message: 32 challenge bytes plus a nonce. If the block is not
     * there, the reads return 0/0xFF or the busy bit never moves, and the
     * comparison fails. */
    static const uint32_t words[9] = {
        0x00010203u, 0x04050607u, 0x08090a0bu, 0x0c0d0e0fu,
        0x10111213u, 0x14151617u, 0x18191a1bu, 0x1c1d1e1fu,
        0x12345678u,
    };
    uint8_t raw[36];
    uint8_t want[32];
    uint8_t got[32];
    unsigned i;

    hw_ok = false;
    if (why != NULL && why_len > 0) {
        why[0] = '\0';
    }

    for (i = 0; i < 9; i++) {
        raw[i * 4 + 0] = (uint8_t)(words[i] >> 24);
        raw[i * 4 + 1] = (uint8_t)(words[i] >> 16);
        raw[i * 4 + 2] = (uint8_t)(words[i] >> 8);
        raw[i * 4 + 3] = (uint8_t)words[i];
    }
    sw_sha256(raw, sizeof raw, want);

    /* Start in SHA-256/normal mode with big-endian digest words, then feed
     * the message. A write while the engine is still busy is what the
     * register documentation warns about, so every step waits for bit 0. */
    SHA_CNT = SHA_CNT_SHA256 | SHA_CNT_OUT_BIG | SHA_CNT_BUSY;
    if (!wait_flag(SHA_CNT_BUSY, false, 1000000u)) {
        if (why != NULL && why_len > 0) {
            strcpy(why, "SHA engine stuck after start");
        }
        return false;
    }

    for (i = 0; i < 9; i++) {
        SHA_FIFO[i] = fifo_word(words[i]);
    }

    SHA_CNT = (SHA_CNT & SHA_CNT_MODE) | SHA_CNT_OUT_BIG | SHA_CNT_FINAL;
    if (!wait_flag(SHA_CNT_FINAL, false, 1000000u) ||
        !wait_flag(SHA_CNT_BUSY, false, 1000000u)) {
        if (why != NULL && why_len > 0) {
            strcpy(why, "SHA engine stuck in the final round");
        }
        return false;
    }

    {
        unsigned w;

        for (w = 0; w < 8; w++) {
            ((uint32_t *)got)[w] = SHA_HASH[w];
        }
    }
    if (memcmp(got, want, sizeof want) != 0) {
        if (why != NULL && why_len > 0) {
            strcpy(why, "SHA engine digest does not match the software core");
        }
        return false;
    }

    (void)SHA_BLKCNT;
    hw_ok = true;
    return true;
}

bool sha3ds_hw_ready(void) {
    return hw_ok;
}

bool sha3ds_hw_busy(void) {
    return (SHA_CNT & SHA_CNT_BUSY) != 0;
}

void sha3ds_hw_hash(const uint32_t *words, unsigned bytes, uint8_t out[32]) {
    unsigned n = bytes / 4;
    unsigned i;

    SHA_CNT = SHA_CNT_SHA256 | SHA_CNT_OUT_BIG | SHA_CNT_BUSY;
    (void)wait_flag(SHA_CNT_BUSY, false, 1000000u);
    for (i = 0; i < n; i++) {
        SHA_FIFO[i] = fifo_word(words[i]);
    }
    SHA_CNT = (SHA_CNT & SHA_CNT_MODE) | SHA_CNT_OUT_BIG | SHA_CNT_FINAL;
    (void)wait_flag(SHA_CNT_FINAL, false, 1000000u);
    (void)wait_flag(SHA_CNT_BUSY, false, 1000000u);
    {
        unsigned w;

        for (w = 0; w < 8; w++) {
            ((uint32_t *)out)[w] = SHA_HASH[w];
        }
    }
}

#endif /* ARM9/ARM11 hardware vs host model */

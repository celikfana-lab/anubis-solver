/* hw.c - LCD/PDC, MCU power, pad and a cycle counter for the bare-metal 3DS.
 *
 * The PDC timing table is the one 3dbrew publishes for nngxInitialize, with
 * the frame buffer addresses and stride the LCDs want for a 2D 400x240 top
 * screen. The power-on sequence is the MCU/LCD I2C sequence Luma3DS uses
 * before launching a FIRM; this port does it itself, so it does not depend on
 * Luma or on any 3DS OS being alive.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include "hw.h"

#include <stdbool.h>
#include <string.h>

#include "font8x8.h"

/* ------------------------------------------------------------------ */
/* I2C                                                                 */
/* ------------------------------------------------------------------ */

static int g_model = -1; /* MCU raw state byte 9, -1 when unreadable */

typedef struct {
    volatile uint8_t data;
    volatile uint8_t cnt;
    volatile uint16_t cntex;
    volatile uint16_t scl;
} i2c_regs_t;

#define I2C_STOP   (1u << 0)
#define I2C_START  (1u << 1)
#define I2C_ERROR  (1u << 2)
#define I2C_ACK    (1u << 4)
#define I2C_WRITE  (0u)
#define I2C_READ   (1u << 5)
#define I2C_IRQEN  (1u << 6)
#define I2C_ENABLE (1u << 7)

static i2c_regs_t *i2c_bus(int bus) {
    switch (bus) {
    case 0:
        return (i2c_regs_t *)0x10161000u;
    case 1:
        return (i2c_regs_t *)0x10144000u;
    default:
        return (i2c_regs_t *)0x10148000u;
    }
}

static void i2c_wait(i2c_regs_t *r) {
    uint32_t guard = 100000u;

    while ((r->cnt & I2C_ENABLE) && guard--) {
    }
}

static void i2c_init(void) {
    int b;

    for (b = 0; b < 3; b++) {
        i2c_regs_t *r = i2c_bus(b);

        i2c_wait(r);
        r->cntex = 2;
        r->scl = 1280;
    }
}

static bool i2c_read(uint8_t dev, uint8_t reg, uint8_t *out, uint32_t size) {
    i2c_regs_t *r = i2c_bus(1);
    int tries;

    for (tries = 0; tries < 8; tries++) {
        bool ok = true;

        i2c_wait(r);
        r->data = dev;
        r->cnt = I2C_ENABLE | I2C_IRQEN | I2C_START;
        i2c_wait(r);
        if (!(r->cnt & I2C_ACK)) ok = false;

        if (ok) {
            r->data = reg;
            r->cnt = I2C_ENABLE | I2C_IRQEN | I2C_WRITE;
            i2c_wait(r);
            if (!(r->cnt & I2C_ACK)) ok = false;
        }

        if (ok) {
            r->data = (uint8_t)(dev | 1u);
            r->cnt = I2C_ENABLE | I2C_IRQEN | I2C_START;
            i2c_wait(r);
            if (!(r->cnt & I2C_ACK)) ok = false;
        }

        if (ok) {
            while (--size) {
                r->cnt = I2C_ENABLE | I2C_IRQEN | I2C_READ | I2C_ACK;
                i2c_wait(r);
                *out++ = r->data;
            }
            r->cnt = I2C_ENABLE | I2C_IRQEN | I2C_READ | I2C_STOP;
            i2c_wait(r);
            *out = r->data;
            return true;
        }
        r->cnt = I2C_ENABLE | I2C_IRQEN | I2C_ERROR | I2C_STOP;
    }
    return false;
}

static bool i2c_write(uint8_t dev, uint8_t reg, uint8_t value) {
    /* MCU on bus 1 at 0x4A, top LCD at 0x2C, bottom LCD at 0x2E. */
    i2c_regs_t *r = i2c_bus(1);
    int tries;

    for (tries = 0; tries < 8; tries++) {
        bool ok = true;

        i2c_wait(r);
        r->data = dev;
        r->cnt = I2C_ENABLE | I2C_IRQEN | I2C_START;
        i2c_wait(r);
        if (!(r->cnt & I2C_ACK)) {
            ok = false;
        }

        if (ok) {
            r->data = reg;
            r->cnt = I2C_ENABLE | I2C_IRQEN | I2C_WRITE;
            i2c_wait(r);
            if (!(r->cnt & I2C_ACK)) {
                ok = false;
            }
        }

        if (ok) {
            r->data = value;
            r->cnt = I2C_ENABLE | I2C_IRQEN | I2C_WRITE | I2C_STOP;
            i2c_wait(r);
            if (!(r->cnt & I2C_ACK)) {
                ok = false;
            }
        }

        if (ok) {
            return true;
        }
        r->cnt = I2C_ENABLE | I2C_IRQEN | I2C_ERROR | I2C_STOP;
    }
    return false;
}

static bool i2c_write_buf(uint8_t dev, uint8_t reg, const uint8_t *buf,
                          uint32_t size) {
    i2c_regs_t *r = i2c_bus(1);
    int tries;

    for (tries = 0; tries < 8; tries++) {
        bool ok = true;
        uint32_t i;

        i2c_wait(r);
        r->data = dev;
        r->cnt = I2C_ENABLE | I2C_IRQEN | I2C_START;
        i2c_wait(r);
        if (!(r->cnt & I2C_ACK)) ok = false;

        if (ok) {
            r->data = reg;
            r->cnt = I2C_ENABLE | I2C_IRQEN | I2C_WRITE;
            i2c_wait(r);
            if (!(r->cnt & I2C_ACK)) ok = false;
        }

        for (i = 0; ok && i < size; i++) {
            r->data = buf[i];
            r->cnt = I2C_ENABLE | I2C_IRQEN | I2C_WRITE |
                     (i + 1u == size ? I2C_STOP : 0u);
            i2c_wait(r);
            if (!(r->cnt & I2C_ACK)) ok = false;
        }

        if (ok) return true;
        r->cnt = I2C_ENABLE | I2C_IRQEN | I2C_ERROR | I2C_STOP;
    }
    return false;
}

/* MCU notification-LED pattern: 1 byte delay, 1 byte smoothing, 1 byte loop
 * delay, 1 unused, then 32 bytes each for red, green and blue. This is the
 * 0x64-byte block MCURTC:SetInfoLEDPattern writes to MCU register 0x2D. */
typedef struct {
    uint8_t hdr[4];
    uint8_t red[32];
    uint8_t green[32];
    uint8_t blue[32];
} mcu_led_pattern;

_Static_assert(sizeof(mcu_led_pattern) == 0x64, "LED pattern is 100 bytes");

static void hsv_to_rgb(unsigned hue, uint8_t *r, uint8_t *g, uint8_t *b) {
    unsigned sector = (hue % 360u) / 60u;
    unsigned f = (hue % 60u) * 255u / 60u;
    unsigned p = 0;
    unsigned q = 255u - f;
    unsigned t = f;
    unsigned rr, gg, bb;

    switch (sector) {
    case 0: rr = 255; gg = t;   bb = p;   break;
    case 1: rr = q;   gg = 255; bb = p;   break;
    case 2: rr = p;   gg = 255; bb = t;   break;
    case 3: rr = p;   gg = q;   bb = 255; break;
    case 4: rr = t;   gg = p;   bb = 255; break;
    default: rr = 255; gg = p;  bb = q;   break;
    }
    *r = (uint8_t)rr;
    *g = (uint8_t)gg;
    *b = (uint8_t)bb;
}

void led_rainbow(void) {
    mcu_led_pattern p;
    unsigned i;

    p.hdr[0] = 6; /* 6/16 s per step: 12 s per revolution */
    p.hdr[1] = 3; /* smooth between steps */
    p.hdr[2] = 0;
    p.hdr[3] = 0;
    for (i = 0; i < 32; i++) {
        hsv_to_rgb(i * 360u / 32u, &p.red[i], &p.green[i], &p.blue[i]);
    }
    (void)i2c_write_buf(0x4A, 0x2D, (const uint8_t *)&p, sizeof p);
}

void led_off(void) {
    static const mcu_led_pattern p = { .hdr = { 1, 1, 0, 0 } };

    (void)i2c_write_buf(0x4A, 0x2D, (const uint8_t *)&p, sizeof p);
}

/* ------------------------------------------------------------------ */
/* Time                                                                */
/* ------------------------------------------------------------------ */

#define CPU_HZ 268111856u

static uint32_t pmu_ok;

void time_init(void) {
    uint32_t ctrl = 1u | 4u; /* enable counter, enable cycle counter */
    uint32_t zero = 0;

    __asm__ volatile("mcr p15, 0, %0, c15, c12, 0" : : "r"(ctrl));
    __asm__ volatile("mcr p15, 0, %0, c15, c12, 1" : : "r"(zero));
    pmu_ok = 1;
}

uint64_t time_cycles(void) {
    uint32_t lo;

    __asm__ volatile("mrc p15, 0, %0, c15, c12, 1" : "=r"(lo));
    return (uint64_t)lo;
}

uint32_t time_hz(void) {
    return CPU_HZ;
}

uint32_t time_ms(void) {
    if (!pmu_ok) {
        return 0;
    }
    return (uint32_t)(time_cycles() / (CPU_HZ / 1000u));
}

void delay_ms(uint32_t ms) {
    /* The MCU/LCD power-up sequence only needs "at least this long", so a
     * calibrated busy loop is safer here than a counter a secure monitor
     * might have left disabled. ~67k loop iterations per ms at 268 MHz. */
    volatile uint32_t n = ms * 150000u;

    while (n--) {
        __asm__ volatile("nop");
    }
}

/* ------------------------------------------------------------------ */
/* Pad                                                                 */
/* ------------------------------------------------------------------ */

int hw_model(void) {
    return g_model;
}

void pad_init(void) {
    /* Nothing to configure: the HID key register is live by the time the FIRM
     * runs. Reading it once clears the old value. */
    (void)REG_HID_KEYCNT;
}

uint16_t pad_buttons(void) {
    return (uint16_t)((~REG_HID_KEYCNT) & BUTTON_ANY);
}

/* ------------------------------------------------------------------ */
/* Screen                                                              */
/* ------------------------------------------------------------------ */

static uint8_t *fb_top;
static uint8_t *fb_bot;

static void pdc_write(uint32_t base, int lcd) {
    /* Top (lcd 0) and bottom (lcd 1) timing values from 3dbrew's
     * "Init Values from nngxInitialize" table. */
    static const uint32_t top[20] = {
        0x1C2, 0xD1, 0x1C1, 0x1C1, 0x000, 0x0CF, 0x0D1, 0x1C501C1,
        0x10000, 0x19D, 0x002, 0x192, 0x192, 0x192, 0x001, 0x002,
        0x1960192, 0x000, 0x000, 0x000,
    };
    static const uint32_t bot[20] = {
        0x1C2, 0xD1, 0x1C1, 0x1C1, 0x0CD, 0x0CF, 0x0D1, 0x1C501C1,
        0x10000, 0x19D, 0x052, 0x192, 0x192, 0x04F, 0x050, 0x052,
        0x1980194, 0x000, 0x011, 0x000,
    };
    const uint32_t *t = lcd == 0 ? top : bot;
    int i;

    (void)base;
    /* 0x00..0x4C */
    for (i = 0; i < 20; i++) {
        REG32(base + 4u * (uint32_t)i) = t[i];
    }
    /* 0x5C, 0x60, 0x64, 0x9C */
    REG32(base + 0x5C) = lcd == 0 ? 0x19000F0u : 0x14000F0u;
    REG32(base + 0x60) = 0x1C100D1u;
    REG32(base + 0x64) = lcd == 0 ? 0x1920002u : 0x1920052u;
    REG32(base + 0x9C) = 0;

    REG32(base + 0x68) = lcd == 0 ? FB_TOP_ADDR : FB_BOT_ADDR;
    REG32(base + 0x6C) = lcd == 0 ? FB_TOP_ADDR : FB_BOT_ADDR;
    REG32(base + 0x70) = lcd == 0 ? 0x80341u : 0x80301u;
    REG32(base + 0x74) = 0x10501u;
    REG32(base + 0x78) = 0;
    REG32(base + 0x90) = 0x2D0u;
    REG32(base + 0x94) = lcd == 0 ? FB_TOP_ADDR : FB_BOT_ADDR;
    REG32(base + 0x98) = lcd == 0 ? FB_TOP_ADDR : FB_BOT_ADDR;

    /* 1:1 color LUT */
    REG32(base + 0x80) = 0;
    for (i = 0; i < 256; i++) {
        REG32(base + 0x84) = 0x10101u * (uint32_t)i;
    }
}

void screen_init(void) {
    /* Give the GPU the memory and take it out of reset. */
    REG16(0x10140140) = 0;      /* CFG11_GPUPROT: no protection */
    REG32(0x10141200) = 0x1007Fu; /* PDN_GPU_CNT: clock on, all blocks out of reset */
    REG32(0x10400004) = 0x70100u; /* GX_GPU_CLK */
    REG32(0x10400030) = 0;      /* all VRAM banks enabled */
    REG32(0x10400010) = 0;
    REG32(0x10400014) = 0;
    REG32(0x10400018) = 0;
    REG32(0x1040001C) = 0;
    REG32(0x10400020) = 0;
    REG32(0x10400024) = 0;
    REG32(0x10400028) = 0;
    REG32(0x1040002C) = 0;
    REG32(0x10400C18) = 0;      /* PPF stop */
    REG32(0x10400050) = 0x22221200u;
    REG32(0x10400054) = 0xFF2u;

    pdc_write(0x10400400u, 0);
    pdc_write(0x10400500u, 1);

    /* LCD controller reset and clock. */
    REG32(0x10202204) = 0x01000000u; /* force black while the PDC settles */
    REG32(0x10202A04) = 0x01000000u;
    REG32(0x10202014) = 1;
    REG32(0x1020200C) &= 0xFFFEFFFEu;
    REG32(0x10202004) = 0x0A390A39u; /* parallax PWM off */
    REG32(0x10202000) = 0;
    REG32(0x10202240) = 0x5Fu;
    REG32(0x10202A40) = 0x5Fu;
    REG32(0x10202244) = 0x1023Eu;
    REG32(0x10202A44) = 0x1023Eu;

    /* Power the LCD panels and backlights through the MCU. */
    i2c_init();
    {
        uint8_t state[19];

        if (i2c_read(0x4Au, 0x7Fu, state, sizeof state)) {
            g_model = state[9];
        }
    }
    (void)i2c_write(0x2Cu, 0xFE, 0xAA); /* top LCD: leave reset */
    (void)i2c_write(0x2Eu, 0xFE, 0xAA); /* bottom LCD */
    delay_ms(5);
    (void)i2c_write(0x2Cu, 0x01, 0x10);
    (void)i2c_write(0x2Eu, 0x01, 0x10);
    delay_ms(5);
    (void)i2c_write(0x2Cu, 0x60, 0x00);
    (void)i2c_write(0x2Eu, 0x60, 0x00);
    (void)i2c_write(0x4Au, 0x22, 0x02); /* panel voltage */
    delay_ms(50);
    (void)i2c_write(0x4Au, 0x22, 0x28); /* backlight voltage */
    delay_ms(5);

    REG32(0x10202204) = 0;
    REG32(0x10202A04) = 0;

    fb_top = (uint8_t *)(uintptr_t)FB_TOP_ADDR;
    fb_bot = (uint8_t *)(uintptr_t)FB_BOT_ADDR;

    screen_top_clear(RGB(255, 255, 255));
    screen_clear(RGB(8, 10, 16));
}

static inline uint8_t *pixel_ptr(int x, int y) {
    /* Both PDCs scan 240-pixel lines; the bottom panel is 320 of them. The
     * panel is rotated 90 degrees from the way the text is read. */
    return fb_bot + ((uint32_t)x * SCREEN_BOT_H + (uint32_t)(SCREEN_BOT_H - 1 - y)) * 3u;
}

void screen_pixel(int x, int y, uint32_t bgr) {
    uint8_t *p;

    if (x < 0 || x >= SCREEN_BOT_W || y < 0 || y >= SCREEN_BOT_H) {
        return;
    }
    p = pixel_ptr(x, y);
    p[0] = (uint8_t)(bgr >> 16);
    p[1] = (uint8_t)(bgr >> 8);
    p[2] = (uint8_t)bgr;
}

void screen_fill(int x, int y, int w, int h, uint32_t bgr) {
    int yy, xx;

    for (yy = y; yy < y + h; yy++) {
        for (xx = x; xx < x + w; xx++) {
            screen_pixel(xx, yy, bgr);
        }
    }
}

void screen_clear(uint32_t bgr) {
    uint32_t i;

    if (fb_bot == NULL) {
        fb_bot = (uint8_t *)(uintptr_t)FB_BOT_ADDR;
    }
    /* 320 * 240 pixels, BGR8. */
    for (i = 0; i < (uint32_t)SCREEN_BOT_W * SCREEN_BOT_H; i++) {
        fb_bot[i * 3 + 0] = (uint8_t)(bgr >> 16);
        fb_bot[i * 3 + 1] = (uint8_t)(bgr >> 8);
        fb_bot[i * 3 + 2] = (uint8_t)bgr;
    }
}

void screen_top_clear(uint32_t bgr) {
    uint32_t i;

    if (fb_top == NULL) {
        fb_top = (uint8_t *)(uintptr_t)FB_TOP_ADDR;
    }
    for (i = 0; i < (uint32_t)SCREEN_TOP_W * SCREEN_TOP_H; i++) {
        fb_top[i * 3 + 0] = (uint8_t)(bgr >> 16);
        fb_top[i * 3 + 1] = (uint8_t)(bgr >> 8);
        fb_top[i * 3 + 2] = (uint8_t)bgr;
    }
}

void screen_top_image(const uint8_t *bgr) {
    uint32_t i;

    if (fb_top == NULL) {
        fb_top = (uint8_t *)(uintptr_t)FB_TOP_ADDR;
    }
    for (i = 0; i < (uint32_t)SCREEN_TOP_W * SCREEN_TOP_H * 3u; i++) {
        fb_top[i] = bgr[i];
    }
}

void screen_char(int col, int row, char c, uint32_t fg, uint32_t bg) {
    const unsigned char *glyph;
    int x = col * 8, y = row * 8, gx, gy;

    if (c < FONT_FIRST || c > FONT_LAST) {
        c = '?';
    }
    glyph = font8x8[(int)c - FONT_FIRST];
    for (gy = 0; gy < 8; gy++) {
        for (gx = 0; gx < 8; gx++) {
            screen_pixel(x + gx, y + gy,
                         (glyph[gy] & (0x80u >> gx)) ? fg : bg);
        }
    }
}

void screen_text(int col, int row, const char *s, uint32_t fg, uint32_t bg) {
    while (*s != '\0') {
        screen_char(col++, row, *s++, fg, bg);
    }
}

void screen_hex(int col, int row, const uint8_t *data, int len, uint32_t fg, uint32_t bg) {
    static const char hex[] = "0123456789abcdef";
    int i;

    for (i = 0; i < len; i++) {
        screen_char(col + i * 2, row, hex[data[i] >> 4], fg, bg);
        screen_char(col + i * 2 + 1, row, hex[data[i] & 15], fg, bg);
    }
}

void screen_num(int col, int row, uint32_t value, int digits, uint32_t fg, uint32_t bg) {
    while (digits-- > 0) {
        screen_char(col + digits, row, (char)('0' + (value % 10u)), fg, bg);
        value /= 10u;
    }
}

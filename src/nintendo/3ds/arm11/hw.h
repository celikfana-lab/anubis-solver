/* hw.h - the small slice of 3DS hardware this port owns.
 *
 * ARM11 side only. No libctru, no kernel, no services: these are the physical
 * registers the FIRM is allowed to touch after boot9strap hands over. The
 * screen path follows the register sequence Luma3DS uses to bring a FIRM's
 * LCDs up (PDC0/PDC1 + MCU power), and the SHA path lives in sha256_hw.c.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#include <stdint.h>

#define REG32(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define REG16(a) (*(volatile uint16_t *)(uintptr_t)(a))

/* PAD / HID. 3dbrew: 0x10146000, one bit per button, active low. */
#define REG_HID_KEYCNT REG16(0x10146000)

#define BUTTON_A      (1u << 0)
#define BUTTON_B      (1u << 1)
#define BUTTON_SELECT (1u << 2)
#define BUTTON_START  (1u << 3)
#define BUTTON_RIGHT  (1u << 4)
#define BUTTON_LEFT   (1u << 5)
#define BUTTON_UP     (1u << 6)
#define BUTTON_DOWN   (1u << 7)
#define BUTTON_R      (1u << 8)
#define BUTTON_L      (1u << 9)
#define BUTTON_X      (1u << 10)
#define BUTTON_Y      (1u << 11)
#define BUTTON_ANY    0x0FFFu

/* LCDs are 400x240 (top) and 320x240 (bottom), scanned from a byte-per-
 * channel framebuffer that the PDC reads rotated 90 degrees: each PDC
 * scanline is 240 pixels (the short side) and there are 400 of them. */
#define SCREEN_TOP_W 400
#define SCREEN_TOP_H 240
#define SCREEN_BOT_W 320
#define SCREEN_BOT_H 240

#define FB_TOP_ADDR   0x18300000u
#define FB_BOT_ADDR   0x18346500u

/* 0x00RRGGBB. The framebuffer is BGR8 in memory, so a little-endian
 * 32-bit store writes B, G, R. */
#define RGB(r, g, b) ((uint32_t)((((r) & 0xFF) << 16) | (((g) & 0xFF) << 8) | ((b) & 0xFF)))

void delay_ms(uint32_t ms);
void time_init(void);
uint32_t time_ms(void);
uint64_t time_cycles(void);
uint32_t time_hz(void);

int hw_model(void);

void pad_init(void);
uint16_t pad_buttons(void);

void screen_init(void);
void screen_clear(uint32_t bgr);
void screen_top_clear(uint32_t bgr);
void screen_top_image(const uint8_t *bgr);

/* Notification LED (MCU register 0x2D). */
void led_rainbow(void);
void led_off(void);
void screen_pixel(int x, int y, uint32_t bgr);
void screen_fill(int x, int y, int w, int h, uint32_t bgr);
void screen_char(int col, int row, char c, uint32_t fg, uint32_t bg);
void screen_text(int col, int row, const char *s, uint32_t fg, uint32_t bg);
void screen_hex(int col, int row, const uint8_t *data, int len, uint32_t fg, uint32_t bg);
void screen_num(int col, int row, uint32_t value, int digits, uint32_t fg, uint32_t bg);

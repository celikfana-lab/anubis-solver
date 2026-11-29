/* fmt.h - tiny integer formatters for the PS1 UI.
 *
 * The SDK's printf has no reliable 64-bit support and every call drags in the
 * varargs machinery, so the screens build their lines with these instead.
 * Each function appends to `p` and returns the new end (stpcpy style).
 *
 * Part of anubis-solver; MIT + attribution, see LICENSE.
 */
#pragma once

#include <stdint.h>

char *fmt_str(char *p, const char *s);
char *fmt_u32(char *p, uint32_t v);
char *fmt_u64(char *p, uint64_t v);
char *fmt_commas32(char *p, uint32_t v);
char *fmt_commas64(char *p, uint64_t v);
char *fmt_hex8(char *p, uint32_t v);      /* 8 lowercase digits, no 0x */
char *fmt_secs(char *p, uint32_t seconds); /* 42s, 12m 03s, 3h 02m, 2d 04h */
char *fmt_rate(char *p, uint32_t hz);      /* 153 H/s, 10.2 kH/s, 1.1 MH/s */

/* minilib.h - the tiny libc surface the freestanding DM500 build uses.
 *
 * The target is a static PowerPC 405 executable with no libc: the kernel is
 * Linux 2.6.9 and the image's glibc is far too old to link against. These
 * declarations are served by minilib.c in the target build and by libc in the
 * host tests and preview tool.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#include <stddef.h>

void *memcpy(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
size_t strlen(const char *s);
int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, size_t n);
int strcasecmp(const char *a, const char *b);

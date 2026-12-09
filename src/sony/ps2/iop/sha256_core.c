/* sha256_core.c - the PS1 port's one-block SHA-256, compiled for the IOP.
 *
 * The core in src/sony/ps1/ is plain C with no SDK dependencies (the header only
 * needs <stdint.h>, which the IOP toolchain provides), so the IOP module uses
 * the same code the PS1 and the host test use rather than a second copy that
 * could drift. Including it keeps the IOP Makefile's object layout simple.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
/* An IRX links with -nostdlib, and the IOP's C library lives behind import
 * tables this module does not pull in, so the handful of routines the core
 * references are provided here. They are only used by the core's self-test and
 * by struct copies; the hot loop has no calls. */
typedef unsigned int iop_size_t;

void *memcpy(void *dst, const void *src, iop_size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;

    while (n--) {
        *d++ = *s++;
    }
    return dst;
}

void *memset(void *dst, int c, iop_size_t n)
{
    unsigned char *d = (unsigned char *)dst;

    while (n--) {
        *d++ = (unsigned char)c;
    }
    return dst;
}

char *strncpy(char *dst, const char *src, iop_size_t n)
{
    iop_size_t i = 0;

    for (; i < n && src[i] != '\0'; i++) {
        dst[i] = src[i];
    }
    for (; i < n; i++) {
        dst[i] = '\0';
    }
    return dst;
}

int strcmp(const char *a, const char *b)
{
    while (*a != '\0' && *a == *b) {
        a++;
        b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

#include "../../ps1/sha256_ps1.c"

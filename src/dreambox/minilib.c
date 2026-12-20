/* minilib.c - freestanding string and 64-bit helpers for the DM500 build.
 *
 * The PowerPC 405 is a 32-bit target and has no libgcc in this build, so the
 * 64-bit divide helper the compiler calls for rate/ETA arithmetic lives here.
 * The routines are deliberately small; they are not performance critical.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include "minilib.h"

void *memcpy(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;

    while (n--) {
        *d++ = *s++;
    }
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    unsigned char *d = (unsigned char *)dst;

    while (n--) {
        *d++ = (unsigned char)c;
    }
    return dst;
}

size_t strlen(const char *s) {
    size_t n = 0;

    while (s[n] != '\0') {
        n++;
    }
    return n;
}

int strcmp(const char *a, const char *b) {
    while (*a != '\0' && *a == *b) {
        a++;
        b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int strncmp(const char *a, const char *b, size_t n) {
    while (n != 0 && *a != '\0' && *a == *b) {
        a++;
        b++;
        n--;
    }
    if (n == 0) {
        return 0;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static int lower(int c) {
    if (c >= 'A' && c <= 'Z') {
        return c - 'A' + 'a';
    }
    return c;
}

int strcasecmp(const char *a, const char *b) {
    for (;;) {
        int ca = lower((unsigned char)*a++);
        int cb = lower((unsigned char)*b++);

        if (ca != cb || ca == 0) {
            return ca - cb;
        }
    }
}

static unsigned long long divmod64(unsigned long long n,
                                   unsigned long long d,
                                   unsigned long long *rem) {
    unsigned long long q = 0, r = 0;
    int i;

    if (d == 0) {
        if (rem != 0) {
            *rem = 0;
        }
        return 0;
    }
    for (i = 63; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1ULL);
        if (r >= d) {
            r -= d;
            q |= 1ULL << i;
        }
    }
    if (rem != 0) {
        *rem = r;
    }
    return q;
}

unsigned long long __udivdi3(unsigned long long n, unsigned long long d) {
    return divmod64(n, d, 0);
}

unsigned long long __umoddi3(unsigned long long n, unsigned long long d) {
    unsigned long long r;

    (void)divmod64(n, d, &r);
    return r;
}

long long __divdi3(long long n, long long d) {
    int neg = 0;
    unsigned long long q;

    if (n < 0) {
        neg ^= 1;
        n = -n;
    }
    if (d < 0) {
        neg ^= 1;
        d = -d;
    }
    q = divmod64((unsigned long long)n, (unsigned long long)d, 0);
    return neg ? -(long long)q : (long long)q;
}

long long __moddi3(long long n, long long d) {
    int neg = n < 0;
    unsigned long long r;

    if (n < 0) {
        n = -n;
    }
    if (d < 0) {
        d = -d;
    }
    (void)divmod64((unsigned long long)n, (unsigned long long)d, &r);
    return neg ? -(long long)r : (long long)r;
}

/* fmt.c - tiny integer formatters for the PS1 UI.
 *
 * Part of anubis-solver; MIT + attribution, see LICENSE.
 */
#include "fmt.h"

#include <stddef.h>

char *fmt_str(char *p, const char *s) {
    while (*s) {
        *p++ = *s++;
    }
    return p;
}

char *fmt_u64(char *p, uint64_t v) {
    char tmp[21];
    int n = 0;

    if (v == 0) {
        *p++ = '0';
        return p;
    }
    while (v) {
        tmp[n++] = (char)('0' + (int)(v % 10u));
        v /= 10u;
    }
    while (n) {
        *p++ = tmp[--n];
    }
    return p;
}

char *fmt_commas64(char *p, uint64_t v) {
    char tmp[24];
    int n = 0, i;

    if (v == 0) {
        *p++ = '0';
        return p;
    }
    while (v) {
        tmp[n++] = (char)('0' + (int)(v % 10u));
        v /= 10u;
    }
    for (i = 0; i < n; i++) {
        *p++ = tmp[n - 1 - i];
        if ((n - 1 - i) % 3 == 0 && i != n - 1) {
            *p++ = ',';
        }
    }
    return p;
}

char *fmt_u32(char *p, uint32_t v) {
    return fmt_u64(p, v);
}

char *fmt_commas32(char *p, uint32_t v) {
    return fmt_commas64(p, v);
}

char *fmt_hex8(char *p, uint32_t v) {
    static const char h[] = "0123456789abcdef";
    int i;

    for (i = 7; i >= 0; i--) {
        *p++ = h[(v >> (i * 4)) & 15];
    }
    return p;
}

char *fmt_secs(char *p, uint32_t s) {
    if (s < 60) {
        p = fmt_u32(p, s);
        *p++ = 's';
        return p;
    }
    if (s < 3600) {
        p = fmt_u32(p, s / 60);
        *p++ = 'm';
        *p++ = ' ';
        if ((s % 60) < 10) {
            *p++ = '0';
        }
        p = fmt_u32(p, s % 60);
        *p++ = 's';
        return p;
    }
    if (s < 86400) {
        p = fmt_u32(p, s / 3600);
        *p++ = 'h';
        *p++ = ' ';
        if (((s / 60) % 60) < 10) {
            *p++ = '0';
        }
        p = fmt_u32(p, (s / 60) % 60);
        *p++ = 'm';
        return p;
    }
    p = fmt_u32(p, s / 86400);
    *p++ = 'd';
    *p++ = ' ';
    if (((s / 3600) % 24) < 10) {
        *p++ = '0';
    }
    p = fmt_u32(p, (s / 3600) % 24);
    *p++ = 'h';
    return p;
}

char *fmt_rate(char *p, uint32_t hz) {
    uint32_t unit = 1;
    const char *name = "H/s";

    if (hz >= 1000000000u) {
        unit = 1000000000u;
        name = "GH/s";
    } else if (hz >= 1000000u) {
        unit = 1000000u;
        name = "MH/s";
    } else if (hz >= 1000u) {
        unit = 1000u;
        name = "kH/s";
    }

    p = fmt_u32(p, hz / unit);
    if (unit > 1) {
        uint32_t frac = (hz % unit) / (unit / 10u);

        *p++ = '.';
        *p++ = (char)('0' + (int)frac);
        *p++ = ' ';
    } else {
        *p++ = ' ';
    }
    return fmt_str(p, name);
}

/*
 * fuzz_bits.c — libFuzzer target for the hashing and verification entry points.
 *
 * These are the functions a binding calls directly, so the caller can be wrong:
 * a midstate length that is not a multiple of 64, a challenge string that is not
 * hex, a difficulty at INT_MIN. None of that may be UB, and none of it may read
 * past the end of the buffer it was handed.
 *
 * The impersonation profile resolver is here too: it fills a caller buffer with a
 * profile name and its contract is "writes at most cap bytes", which is exactly
 * the sort of thing a fuzzer can check cheaply.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "anubis-solver.h"
#include "anubis_fetch.h"
#include "fetch_impersonate.h"

static int is_hex(const char *s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

/* Difficulties the parser accepts, plus the two edges of the range and the two
 * edges of int. A solver gets these from the network; a binding gets them from
 * whoever called it. */
static const int DIFFICULTIES[] = {0, 1, 4, 32, 255, 256, 65535, 1 << 20,
                                   -1, -2147483647 - 1, 2147483647};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *buf;
    char hex[65];
    uint32_t mid[8];
    anubis_raw_challenge ch;
    char err[256];

    buf = malloc(size + 1);
    if (buf == NULL) abort();
    if (size) memcpy(buf, data, size);
    buf[size] = '\0';

    /* 65 bytes: the helper writes 64 hex digits and a NUL. */
    memset(hex, 'Z', sizeof hex);
    if (anubis_sha256_hex(buf, size, hex) == 0) {
        if (strlen(hex) != 64) abort();
        if (!is_hex(hex, 64)) abort();
    }

    /* The documented precondition is a multiple of 64; violating it must not
     * read past the buffer. */
    memset(mid, 0, sizeof mid);
    (void)anubis_sha256_midstate(buf, size, mid);

    /* One arbitrary difficulty per input, cycling through the table so a single
     * fuzz run reaches all of them. */
    /* data[0]/data[1] are read only when the input has them: the empty seed is
     * a legal input to every function here. */
    uint8_t d0 = size > 0 ? data[0] : 0;
    uint8_t d1 = size > 1 ? data[1] : 0;
    int diff = DIFFICULTIES[d0 % (sizeof DIFFICULTIES / sizeof *DIFFICULTIES)];
    uint32_t nonce = (uint32_t)size * 2654435761u;

    /* The four cheap tiers get every input. */
    memset(hex, 0, sizeof hex);
    (void)anubis_verify_nibbles(buf, nonce, diff, hex);
    (void)anubis_verify_bits(buf, nonce, diff, hex);
    (void)anubis_verify_hashx(buf, nonce, diff, hex);
    (void)anubis_verify_meatrider(buf, nonce, diff, hex);

    /* Argon2id verify is one full memory-hard hash (tens of milliseconds under
     * ASan), and tensor verify is one clamped GEMM: 9 s at the top tier by
     * design, not a bug. Both still get real inputs, just not one per
     * iteration, or the fuzzer would spend its whole budget in two calls. */
    if ((d1 & 3) == 0) {
        memset(hex, 0, sizeof hex);
        (void)anubis_verify_argon2id(buf, nonce, diff, hex);
    }
    if ((d1 & 7) == 0) {
        memset(hex, 0, sizeof hex);
        (void)anubis_verify_tensor(buf, nonce, 2, hex);
    }

    /* One digest for a backend that is not there must be an error, not a crash. */
    memset(hex, 0, sizeof hex);
    (void)anubis_meatrider_backend_digest(buf, diff, 99, nonce, hex);

    /* The parser again from a binding's angle: a struct on the stack, an error
     * buffer of whatever the caller chose. */
    memset(&ch, 0, sizeof ch);
    (void)anubis_parse_challenge_input(buf, size, &ch, err, sizeof err);

    /* Impersonation profile resolution: err may be NULL, the output buffer may
     * be size 0, and a name that does not exist must fail without overrunning
     * cap. Skip the whole thing when no curl-impersonate library is present. */
    if (anubis_imp_load(NULL, 0) == 0) {
        char small[8];
        size_t cap = 1 + (d0 % sizeof small);
        int rc;
        memset(small, 'Q', sizeof small);
        rc = anubis_imp_resolve_target(buf, small, cap);
        if (rc == 0) {
            if (memchr(small, '\0', cap) == NULL) abort();
        }
    }

    free(buf);
    return 0;
}

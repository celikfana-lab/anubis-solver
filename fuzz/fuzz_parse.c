/*
 * fuzz_parse.c — libFuzzer target for anubis_parse_challenge_input().
 *
 * The parser takes a length and a pointer, and the input reaches it from the
 * network, so every byte pattern a server can serve is in scope: a page with
 * two <script> elements, a NUL in the middle of the JSON, a challenge whose
 * randomData is 2000 characters, an entity-escaped payload. The post-conditions
 * below are the contract the rest of the library relies on, checked after every
 * successful parse. Build and run with fuzz/build.sh.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "anubis_fetch.h"

/* The struct is memcpy'd around freely; a non-NUL-terminated field would read
 * past the end of every consumer's copy of it. */
static void check_challenge(const anubis_raw_challenge *c) {
    if (memchr(c->algorithm, '\0', sizeof c->algorithm) == NULL) abort();
    if (memchr(c->id, '\0', sizeof c->id) == NULL) abort();
    if (memchr(c->random_data, '\0', sizeof c->random_data) == NULL) abort();

    /* algorithm is lowercased for the caller's strcasecmp shortcut, and the
     * difficulty is what the solver will be asked to hit. */
    if (c->algorithm[0] == '\0') abort();
    if (c->difficulty < 0 || c->difficulty > (1 << 20)) abort();
    for (const char *p = c->algorithm; *p; p++) {
        if (*p >= 'A' && *p <= 'Z') abort();
    }
    if (c->random_data[0] == '\0') abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    anubis_raw_challenge c;
    char err[256];
    int rc;

    /* Poison the output first: a success path that forgets to initialise a
     * field then fails the checks above instead of passing on stack leftovers. */
    memset(&c, 0xA5, sizeof c);
    memset(err, 0, sizeof err);
    rc = anubis_parse_challenge_input((const char *)data, size, &c, err,
                                      sizeof err);
    if (rc == 0) {
        check_challenge(&c);
    } else {
        /* Every rejection names itself; an empty err has burned a caller that
         * only prints err. */
        if (rc != -1) abort();
        if (err[0] == '\0') abort();
    }

    /* The same call without an error buffer must be equally safe. */
    anubis_parse_challenge_input((const char *)data, size, &c, NULL, 0);

    /* A NULL output is an argument error, not a crash. */
    if (anubis_parse_challenge_input((const char *)data, size, NULL, err,
                                     sizeof err) != -1) {
        abort();
    }
    /* Same for a NULL input, whatever the length. */
    if (anubis_parse_challenge_input(NULL, size, &c, err, sizeof err) != -1) {
        abort();
    }
    return 0;
}

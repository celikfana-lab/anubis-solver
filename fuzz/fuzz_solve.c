/*
 * fuzz_solve.c — libFuzzer target for anubis_solve_challenge_input().
 *
 * This is the parser plus every solver, with no socket anywhere. The budget is
 * small on purpose: the point is that no input can make the call run forever,
 * and that a successful result is well formed enough to send. A challenge that
 * claims difficulty 1<<20 must come back inside the budget, not allocate its way
 * to the OOM killer first.
 */
#include <ctype.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "anubis_fetch.h"

static int is_hex(const char *s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (!isxdigit((unsigned char)s[i])) return 0;
    }
    return 1;
}

static void check_solution(const anubis_raw_solution *s) {
    const anubis_raw_challenge *c = &s->challenge;
    size_t raw_len = strnlen(s->raw, sizeof s->raw);

    if (raw_len >= sizeof s->raw) abort();       /* not NUL-terminated */
    if (s->raw[0] == '\0') abort();              /* nothing to send */
    if (s->elapsed_ms < 0.0) abort();
    if (memchr(s->challenge.algorithm, '\0', sizeof s->challenge.algorithm) == NULL) abort();
    if (memchr(s->challenge.id, '\0', sizeof s->challenge.id) == NULL) abort();
    if (memchr(s->challenge.random_data, '\0', sizeof s->challenge.random_data) == NULL) abort();

    /* preact echoes a hash and metarefresh computes nothing; every other
     * algorithm must have produced a 64-digit lowercase hex digest. */
    int search = strcasecmp(c->algorithm, "preact") != 0 &&
                 strcasecmp(c->algorithm, "metarefresh") != 0;
    if (search) {
        if (strlen(s->response) != 64) abort();
        if (!is_hex(s->response, 64)) abort();
        if (strstr(s->raw, "&nonce=") == NULL) abort();
    }
    if (strstr(s->raw, "&elapsedTime=") == NULL) abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    anubis_raw_solution out;
    char err[256];
    int rc;

    memset(&out, 0xA5, sizeof out);
    memset(err, 0, sizeof err);
    /* 1 thread and a 5 ms budget: a search that ignores either shows up as a
     * timeout rather than as a slow fuzz run. */
    rc = anubis_solve_challenge_input((const char *)data, size, 1, 5.0, &out,
                                      err, sizeof err);
    if (rc == 0) {
        check_solution(&out);
    } else {
        if (rc != -1) abort();
        if (err[0] == '\0') abort();
    }

    /* Arguments a caller can get wrong. The no-budget spelling is only reached
     * for a challenge that is cheap by construction: budget_ms < 0 means "no
     * limit" downstream, so on a difficulty-1M seed it would be a hang, not a
     * finding. The full no-limit path is covered by tests/test_fuzz_api.c. */
    anubis_solve_challenge_input((const char *)data, size, -1, 5.0, &out, err,
                                 sizeof err);
    {
        anubis_raw_challenge probe;
        if (anubis_parse_challenge_input((const char *)data, size, &probe, err,
                                         sizeof err) == 0 &&
            probe.difficulty <= 4) {
            anubis_solve_challenge_input((const char *)data, size, 1, -1.0,
                                         &out, err, sizeof err);
        }
    }
    if (anubis_solve_challenge_input((const char *)data, size, 1, 5.0, NULL,
                                     err, sizeof err) != -1) {
        abort();
    }
    return 0;
}

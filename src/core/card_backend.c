/*
 * card_backend.c — userspace client for the Anubis PCIe card driver.
 *
 * The kernel side is card/linux/anubis_pci.c: it owns the BAR, the character
 * device and the job ioctls.  This file is the part that lives inside
 * libanubis_solver.so so the universal solver can use that card when it is
 * present, without a second library.
 *
 * There is no card-specific kernel dependency here: open("/dev/anubis_pci")
 * failing is the normal "no card" case, and every caller falls back to its CPU
 * or GPU path.
 */
#include "anubis-solver.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/ioctl.h>

#include "../../card/linux/anubis_pci.h"

#ifdef __GNUC__
#define ANUBIS_EXPORT __attribute__((visibility("default")))
#else
#define ANUBIS_EXPORT
#endif

#define CARD_DEV "/dev/anubis_pci"

static int card_open(void)
{
    uint32_t id = 0;
    int fd = open(CARD_DEV, O_RDWR);
    if (fd < 0)
        return -1;
    if (ioctl(fd, ANUBIS_IOC_GET_ID, &id) < 0 || id != ANUBIS_ID) {
        close(fd);
        return -1;
    }
    return fd;
}

static double card_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1.0e6;
}

ANUBIS_EXPORT
int anubis_card_available(void)
{
    int fd = card_open();
    if (fd < 0)
        return 0;
    close(fd);
    return 1;
}

ANUBIS_EXPORT
int anubis_card_id(uint32_t *out_id)
{
    int fd;
    if (!out_id)
        return ANUBIS_ERR_ARG;
    fd = card_open();
    if (fd < 0)
        return ANUBIS_ERR_UNSUPPORTED;
    close(fd);
    *out_id = ANUBIS_ID;
    return ANUBIS_OK;
}

ANUBIS_EXPORT
int anubis_card_run(int algo, const void *challenge, uint32_t challenge_len,
                    uint64_t nonce, int difficulty, uint32_t max_tries,
                    uint64_t *out_hit_nonce, uint8_t out_tag[32],
                    uint32_t *out_hashes, int *out_hit)
{
    struct anubis_job job;
    struct anubis_result res;
    int fd, rc = ANUBIS_OK;

    if (algo < 0 || algo > 3 || !challenge ||
        challenge_len > ANUBIS_CH_BYTES ||
        (algo == ANUBIS_ALGO_CROWDSEC && challenge_len > 44) ||
        difficulty < 0 || difficulty > 64)
        return ANUBIS_ERR_ARG;

    memset(&job, 0, sizeof(job));
    job.algo = (uint32_t)algo;
    job.challenge_len = challenge_len;
    job.nonce = nonce;
    job.max_tries = max_tries;
    job.difficulty = (uint8_t)difficulty;
    memcpy(job.challenge, challenge, challenge_len);

    fd = card_open();
    if (fd < 0)
        return ANUBIS_ERR_UNSUPPORTED;

    if (ioctl(fd, ANUBIS_IOC_RUN, &job) < 0) {
        rc = (errno == ETIMEDOUT) ? ANUBIS_ERR_TIMEOUT : ANUBIS_ERR_INTERNAL;
        close(fd);
        return rc;
    }
    close(fd);

    /* The driver returns the result in the same buffer the job came from. */
    memcpy(&res, &job, sizeof(res));
    if (out_hit_nonce)
        *out_hit_nonce = res.hit_nonce;
    if (out_tag)
        memcpy(out_tag, res.tag, 32);
    if (out_hashes)
        *out_hashes = res.hashes;
    if (out_hit)
        *out_hit = !!(res.status & ANUBIS_STATUS_HIT);
    return ANUBIS_OK;
}

ANUBIS_EXPORT
int anubis_card_load_hashx(const uint32_t *words, uint32_t nwords,
                           const uint64_t keys[4], uint32_t ninstr,
                           uint32_t tries)
{
    struct anubis_program *prog;
    int fd, rc;

    if (!words || nwords != ANUBIS_PGM_DWORDS || !keys ||
        ninstr < 1 || ninstr > 512 || tries < 1)
        return ANUBIS_ERR_ARG;

    prog = calloc(1, sizeof(*prog));
    if (!prog)
        return ANUBIS_ERR_INTERNAL;
    prog->ninstr = ninstr;
    prog->tries = tries;
    memcpy(prog->keys, keys, sizeof(prog->keys));
    memcpy(prog->words, words, sizeof(prog->words));

    fd = card_open();
    if (fd < 0) {
        free(prog);
        return ANUBIS_ERR_UNSUPPORTED;
    }
    rc = ioctl(fd, ANUBIS_IOC_LOAD_PROGRAM, prog) < 0
             ? ANUBIS_ERR_INTERNAL : ANUBIS_OK;
    close(fd);
    free(prog);
    return rc;
}

ANUBIS_EXPORT
int anubis_card_crowdsec_pow(const char *salt, int difficulty,
                             uint32_t start, uint32_t max_tries,
                             uint32_t *out_nonce, uint8_t out_tag[32],
                             double *out_ms)
{
    struct anubis_job job;
    struct anubis_result res;
    size_t len;
    double t0;
    int fd, rc;

    if (!salt || !out_nonce || difficulty < 0 || difficulty > 64)
        return ANUBIS_ERR_ARG;
    len = strlen(salt);
    if (len == 0 || len > 44)
        return ANUBIS_ERR_ARG;

    memset(&job, 0, sizeof(job));
    job.algo = ANUBIS_ALGO_CROWDSEC;
    job.challenge_len = (uint32_t)len;
    job.nonce = start;
    job.max_tries = max_tries ? max_tries : 1;
    job.difficulty = (uint8_t)difficulty;
    memcpy(job.challenge, salt, len);

    fd = card_open();
    if (fd < 0)
        return ANUBIS_ERR_UNSUPPORTED;

    t0 = card_now_ms();
    if (ioctl(fd, ANUBIS_IOC_RUN, &job) < 0) {
        rc = (errno == ETIMEDOUT) ? ANUBIS_ERR_TIMEOUT : ANUBIS_ERR_INTERNAL;
        close(fd);
        return rc;
    }
    close(fd);

    memcpy(&res, &job, sizeof(res));
    if (out_ms)
        *out_ms = card_now_ms() - t0;
    if (out_tag)
        memcpy(out_tag, res.tag, 32);
    if (!(res.status & ANUBIS_STATUS_DONE))
        return ANUBIS_ERR_TIMEOUT;
    if (!(res.status & ANUBIS_STATUS_HIT))
        return ANUBIS_ERR_UNSOLVED;
    *out_nonce = (uint32_t)res.hit_nonce;
    return ANUBIS_OK;
}

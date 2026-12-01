// SPDX-License-Identifier: MIT
/*
 * anubis-chipctl — submit work to the Anubis card and load HashX code.
 *
 *   anubis-chipctl id
 *   anubis-chipctl selftest
 *   anubis-chipctl sha    <challenge> <nonce> [difficulty]
 *   anubis-chipctl argon2 <challenge> <nonce> [difficulty]
 *   anubis-chipctl hashx  <program-file> [nonce] [difficulty]
 *   anubis-chipctl crowdsec <salt> <difficulty> [start] [max_tries]
 *   anubis-chipctl reg    <offset> [value]
 *
 * A HashX program file is text: four key lines (u64 hex), then
 * "ninstr tries", then 2048 dword lines (hex).
 */
#include "anubis_chip.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void hex_tag(const struct anubis_result *r, char out[65])
{
    static const char d[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[2*i]   = d[r->tag[i] >> 4];
        out[2*i+1] = d[r->tag[i] & 15];
    }
    out[64] = 0;
}

static void print_result(const struct anubis_result *r)
{
    char hex[65];
    hex_tag(r, hex);
    printf("status   0x%08x\n", r->status);
    printf("done     %d\n", !!(r->status & ANUBIS_STATUS_DONE));
    printf("hit      %d\n", anubis_hit(r));
    printf("lz       %u\n", anubis_lz(r));
    printf("hashes   %u\n", r->hashes);
    printf("nonce    %016llx\n", (unsigned long long)r->hit_nonce);
    printf("tag      %s\n", hex);
}

static int make_job(struct anubis_job *job, int algo, const char *challenge,
                    unsigned long long nonce, unsigned difficulty)
{
    size_t len = strlen(challenge);
    if (len > ANUBIS_CH_BYTES) {
        fprintf(stderr, "challenge longer than %d bytes\n", ANUBIS_CH_BYTES);
        return -1;
    }
    memset(job, 0, sizeof(*job));
    job->algo = algo;
    job->challenge_len = (unsigned)len;
    job->nonce = nonce;
    job->difficulty = (unsigned char)difficulty;
    memcpy(job->challenge, challenge, len);
    return 0;
}

static int load_program_file(const char *path, struct anubis_program *prog)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        perror(path);
        return -1;
    }
    memset(prog, 0, sizeof(*prog));
    for (int i = 0; i < 4; i++) {
        unsigned long long k;
        if (fscanf(f, "%llx", &k) != 1) goto bad;
        prog->keys[i] = k;
    }
    if (fscanf(f, "%u %u", &prog->ninstr, &prog->tries) != 2) goto bad;
    for (int i = 0; i < ANUBIS_PGM_DWORDS; i++) {
        unsigned v;
        if (fscanf(f, "%x", &v) != 1) goto bad;
        prog->words[i] = v;
    }
    fclose(f);
    return 0;
bad:
    fprintf(stderr, "%s: bad program file\n", path);
    fclose(f);
    return -1;
}

static int cmd_selftest(struct anubis_chip *c)
{
    struct anubis_job job;
    struct anubis_result res;
    static const char expect[] =
        "2793cb961005ddab986fb8cc103078be7e6ef02acd26623c1a9b601fd0962c44";
    char hex[65];

    if (make_job(&job, ANUBIS_ALGO_SHA256, "hello anubis",
                 0x0123456789abcdefULL, 0) < 0)
        return 1;
    if (anubis_run(c, &job, &res) < 0) {
        perror("run");
        return 1;
    }
    hex_tag(&res, hex);
    print_result(&res);
    if (strcmp(hex, expect) != 0) {
        printf("RESULT: FAIL (expected %s)\n", expect);
        return 1;
    }
    printf("RESULT: PASS\n");
    return 0;
}

int main(int argc, char **argv)
{
    struct anubis_chip chip;
    const char *dev = getenv("ANUBIS_DEV");
    const char *cmd;
    uint32_t id;
    int rc = 0;

    if (argc < 2) {
        fprintf(stderr,
            "usage: %s id|selftest|sha|argon2|hashx|reg ...\n"
            "  sha    <challenge> <nonce> [diff]\n"
            "  argon2 <challenge> <nonce> [diff]\n"
            "  hashx  <program-file> [nonce] [diff]\n"
            "  crowdsec <salt> <difficulty> [start] [max_tries]\n"
            "  reg    <offset> [value]\n", argv[0]);
        return 2;
    }
    cmd = argv[1];

    if (anubis_open(&chip, dev) < 0) {
        perror(dev ? dev : "/dev/anubis_pci");
        return 1;
    }

    if (!strcmp(cmd, "id")) {
        if (anubis_id(&chip, &id) < 0) {
            perror("id");
            rc = 1;
        } else {
            printf("id       0x%08x\n", id);
            printf("expected 0x%08x\n", ANUBIS_ID);
            rc = id == ANUBIS_ID ? 0 : 1;
        }
    } else if (!strcmp(cmd, "selftest")) {
        rc = cmd_selftest(&chip);
    } else if (!strcmp(cmd, "reg")) {
        uint32_t off, val;
        if (argc < 3) { fprintf(stderr, "reg needs offset\n"); rc = 2; }
        else {
            off = (uint32_t)strtoul(argv[2], NULL, 0);
            if (argc >= 4) {
                val = (uint32_t)strtoul(argv[3], NULL, 0);
                rc = anubis_reg_write(&chip, off, val) < 0 ? 1 : 0;
            } else if (anubis_reg_read(&chip, off, &val) < 0) {
                perror("reg read");
                rc = 1;
            } else {
                printf("[0x%03x] = 0x%08x\n", off, val);
            }
        }
    } else if (!strcmp(cmd, "sha") || !strcmp(cmd, "argon2")) {
        struct anubis_job job;
        struct anubis_result res;
        unsigned long long nonce;
        unsigned diff;
        int algo = !strcmp(cmd, "sha") ? ANUBIS_ALGO_SHA256
                                       : ANUBIS_ALGO_ARGON2ID;

        if (argc < 4) { fprintf(stderr, "%s needs challenge and nonce\n", cmd); rc = 2; }
        else {
            nonce = strtoull(argv[3], NULL, 0);
            diff = argc > 4 ? (unsigned)strtoul(argv[4], NULL, 0) : 0;
            if (make_job(&job, algo, argv[2], nonce, diff) < 0) {
                rc = 2;
            } else if (anubis_run(&chip, &job, &res) < 0) {
                perror("run");
                rc = 1;
            } else {
                print_result(&res);
            }
        }
    } else if (!strcmp(cmd, "crowdsec")) {
        struct anubis_job job;
        struct anubis_result res;
        unsigned long long start = argc > 4 ? strtoull(argv[4], NULL, 0) : 0;
        unsigned long max_tries = argc > 5 ? strtoul(argv[5], NULL, 0) : 1000000;
        unsigned diff = argc > 3 ? (unsigned)strtoul(argv[3], NULL, 0) : 12;

        if (argc < 4) {
            fprintf(stderr, "crowdsec needs salt and difficulty\n");
            rc = 2;
        } else if (make_job(&job, ANUBIS_ALGO_CROWDSEC, argv[2], start, diff) < 0) {
            rc = 2;
        } else {
            job.max_tries = (uint32_t)max_tries;
            if (anubis_run(&chip, &job, &res) < 0) {
                perror("run");
                rc = 1;
            } else {
                print_result(&res);
            }
        }
    } else if (!strcmp(cmd, "hashx")) {
        struct anubis_program *prog = malloc(sizeof(*prog));
        struct anubis_job job;
        struct anubis_result res;
        unsigned long long nonce = argc > 3 ? strtoull(argv[3], NULL, 0) : 0;
        unsigned diff = argc > 4 ? (unsigned)strtoul(argv[4], NULL, 0) : 0;

        if (argc < 3) {
            fprintf(stderr, "hashx needs a program file\n");
            rc = 2;
        } else if (!prog) {
            fprintf(stderr, "out of memory\n");
            rc = 1;
        } else if (load_program_file(argv[2], prog) < 0) {
            rc = 2;
        } else if (anubis_load_program(&chip, prog) < 0) {
            perror("load program");
            rc = 1;
        } else if (make_job(&job, ANUBIS_ALGO_HASHX, "", nonce, diff) < 0) {
            rc = 2;
        } else if (anubis_run(&chip, &job, &res) < 0) {
            perror("run");
            rc = 1;
        } else {
            print_result(&res);
        }
        free(prog);
    } else {
        fprintf(stderr, "unknown command %s\n", cmd);
        rc = 2;
    }

    anubis_close(&chip);
    return rc;
}

/* sha256_iop.c - the IOP worker: a second SHA-256 engine next to the EE's MMI.
 *
 * The IOP is an R3000A at 33.8688 MHz with 2 MB of RAM - the PS1's CPU, one
 * generation later and clocked the same. It is slow (a few thousand hashes a
 * second against the EE's 315,000), so it is given a slice of the nonce range
 * sized by its own measured rate: it covers roughly the same wall-clock time
 * as the EE's slice, and the solve finishes about that much sooner.
 *
 * Protocol: one SIF command in (job), one out (result). The scan runs in a
 * thread, never inside the command handler, because handlers run in interrupt
 * context and the EE would block on the reply.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include <types.h>
#include <sifcmd.h>
#include <thbase.h>
#include <sysclib.h>
#include <loadcore.h>

#include "iop_sha256.h"
#include "../../ps1/sha256_ps1.h"

IRX_ID("anubis_sha256", 1, 1);

/* Import tables: an IRX links with -nostdlib, so each kernel library it calls
 * has to be named here for the loader to bind it. */
sifcmd_IMPORTS_start
I_sceSifInitCmd
I_sceSifAddCmdHandler
I_sceSifSendCmd
sifcmd_IMPORTS_end

thbase_IMPORTS_start
I_CreateThread
I_StartThread
I_DelayThread
thbase_IMPORTS_end

static volatile int   job_seq;
static iop_sha_job_t  job;
static iop_sha_res_t  res;

/* Command handler: interrupt context, so only copy the job and bump the
 * sequence number. The worker does the arithmetic. */
static void job_handler(void *data, void *harg)
{
    (void)harg;
    memcpy(&job, data, sizeof job);
    job_seq++;
}

static void worker(void *arg)
{
    int seen = 0;

    (void)arg;
    for (;;) {
        if (job_seq != seen) {
            ps1_sha_ctx ctx;
            uint32_t next = 0, tries = 0;
            uint8_t digest[32];
            int hit = 0;

            seen = job_seq;

            if (ps1_sha_setup(&ctx, job.raw, (int)job.len, (int)job.le) == 0) {
                hit = ps1_sha_scan(&ctx, (int)job.bits, job.start, job.count,
                                   &next, &tries, digest);
            }

            res.done = 1;
            res.hit = (unsigned int)hit;
            res.tries = tries;
            if (hit) {
                res.nonce = next - 1u;
                memcpy(res.digest, digest, sizeof res.digest);
            }
            sceSifSendCmd((int)IOP_SHA_CMD_RES, &res, (int)sizeof res,
                          NULL, NULL, 0);
        }
        DelayThread(2000);
    }
}

int _start(int argc, char *argv[])
{
    iop_thread_t th;
    int tid;

    (void)argc;
    (void)argv;

    memset(&res, 0, sizeof res);
    sceSifInitCmd();
    sceSifAddCmdHandler((int)IOP_SHA_CMD_JOB, job_handler, NULL);

    memset(&th, 0, sizeof th);
    th.attr = TH_C;
    th.thread = worker;
    th.stacksize = 0x1000;
    th.priority = 0x20;

    tid = CreateThread(&th);
    if (tid > 0) {
        StartThread(tid, NULL);
    }

    return 0;
}

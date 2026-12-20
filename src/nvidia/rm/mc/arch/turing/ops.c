/* SPDX-License-Identifier: MIT
 * arch/turing/ops.c — Turing behaviour hooks.
 *
 * TURING_USERMODE_A (0xC461) is RS_NONE, like Volta/Ampere: allocate with
 * NULL parameters.  The USERD control block (Nvc46fControl) has GPGet at
 * 0x88 and GPPut at 0x8c, identical to the Ampere/Volta layout.  Compute is
 * on GR0; copies use the selected non-GRCE LCE.
 */
#include <stdbool.h>
#include <stdint.h>

#include "nvos.h"
#include "class/cl2080_notification.h"
#include "class/clc46f.h"

#include "hal/arch.h"
#include "internal/log.h"
#include "internal/rm.h"
#include "internal/types.h"

static NvHandle turing_alloc_usermode(int ctl_fd, const mc_arch_desc_t *arch,
                                      NvHandle root, NvHandle subdevice,
                                      bool bar1)
{
    if (bar1)
    {
        ERROR_LOG("%s: BAR1 usermode requested, but TURING_USERMODE_A takes "
                  "no parameters and has no BAR1 mapping", arch->name);
        return 0;
    }
    return rm_alloc(ctl_fd, root, subdevice, arch->cls.usermode, NULL);
}

#define USERD(p) ((volatile Nvc46fControl *)(p))

static void turing_userd_set_gpput(void *userd, uint32_t value)
{
    USERD(userd)->GPPut = value;
}

static uint32_t turing_userd_get_gpput(const void *userd)
{
    return USERD(userd)->GPPut;
}

static bool turing_userd_try_get_gpget(const void *userd, uint32_t *out_gpget)
{
    if (userd == NULL || out_gpget == NULL)
        return false;
    *out_gpget = USERD(userd)->GPGet;
    return true;
}

static NvU32 turing_engine_for_role(const mc_arch_desc_t *arch,
                                    mc_arch_role_t role, NvU32 selected_lce)
{
    (void)arch;
    if ((mc_channel_role_t)role == MC_ROLE_COMPUTE)
        return NV2080_ENGINE_TYPE_GR0;
    return selected_lce;
}

const mc_arch_ops_t mc_arch_turing_ops = {
    .alloc_usermode      = turing_alloc_usermode,
    .userd_set_gpput     = turing_userd_set_gpput,
    .userd_get_gpput     = turing_userd_get_gpput,
    .userd_try_get_gpget = turing_userd_try_get_gpget,
    .engine_for_role     = turing_engine_for_role,
};

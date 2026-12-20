/* SPDX-License-Identifier: MIT
 * arch/turing/backend.c — Turing (TU10x/TU11x) architecture descriptor.
 *
 * Classes (from the NVIDIA 620.70.10 headers):
 *   TURING_USERMODE_A        0xC461  (RS_NONE, no BAR1 form)
 *   TURING_CHANNEL_GPFIFO_A  0xC46F
 *   TURING_DMA_COPY_A        0xC5B5
 *   TURING_COMPUTE_A         0xC5C0
 *   KEPLER_CHANNEL_GROUP_A   0xA06C
 *   FERMI_VASPACE_A          0x90F1
 *   NV50_MEMORY_VIRTUAL      0x50A0
 *
 * QMD is V02_03 (clc5c0qmd.h).  Turing USERD is addressed through the
 * RAMFC USERD/HI fields, so the sysmem carrier can carry GPFIFO+USERD;
 * gpfifo_has_ext_base is false because clc46f.h defines no extended-base
 * opcode.
 */
#include "class/cl50a0.h"
#include "class/cl90f1.h"
#include "class/cla06c.h"
#include "class/clc461.h"
#include "class/clc46f.h"
#include "class/clc5b5.h"
#include "class/clc5c0.h"
#include "ctrl/ctrl2080/ctrl2080mc.h"

#include "hal/arch.h"
#include "internal/types.h"

#include "store_dword_sass.h"

extern const mc_arch_ops_t mc_arch_turing_ops;
extern const mc_compute_ops_t mc_arch_turing_compute;

/* TU100/102/104/106/116/117 are all the Turing family.  The architecture id
 * is TU100; implementation values are namespaced under it. */
#define MC_TURING_IMPL_MASK                                             \
    ((1u << NV2080_CTRL_MC_ARCH_INFO_IMPLEMENTATION_TU100) |            \
     (1u << NV2080_CTRL_MC_ARCH_INFO_IMPLEMENTATION_TU102) |            \
     (1u << NV2080_CTRL_MC_ARCH_INFO_IMPLEMENTATION_TU104) |            \
     (1u << NV2080_CTRL_MC_ARCH_INFO_IMPLEMENTATION_TU106) |            \
     (1u << NV2080_CTRL_MC_ARCH_INFO_IMPLEMENTATION_TU116) |            \
     (1u << NV2080_CTRL_MC_ARCH_INFO_IMPLEMENTATION_TU117))

const mc_arch_desc_t mc_arch_turing = {
    .name   = "turing",
    .family = MC_ARCH_TURING,

    .rm_architecture = NV2080_CTRL_MC_ARCH_INFO_ARCHITECTURE_TU100,
    .rm_impl_mask    = MC_TURING_IMPL_MASK,

    .cls = {
        .usermode       = TURING_USERMODE_A,
        .channel_gpfifo = TURING_CHANNEL_GPFIFO_A,
        .dma_copy       = TURING_DMA_COPY_A,
        .compute        = TURING_COMPUTE_A,
        .channel_group  = KEPLER_CHANNEL_GROUP_A,
        .vaspace        = FERMI_VASPACE_A,
        .virtual_memory = NV50_MEMORY_VIRTUAL,
    },

    .lay = {
        .userd_slot_bytes      = 512,
        .userd_offset          = MC_USERD_OFFSET,
        .vf_doorbell_offset    = MC_VF_DOORBELL_OFFSET,
        .usermode_window_bytes = MC_USERMODE_SIZE,
        .big_page_bytes        = MC_VA_POOL_ALIGN_BYTES,
        .vidmem_align_bytes    = MC_VIDMEM_ALIGN_BYTES,
        .gpfifo_entries        = MC_GPFIFO_ENTRIES,
    },

    .cap = {
        .usermode_takes_params = false,
        .usermode_bar1_capable = false,
        .gpfifo_has_ext_base   = false,
        .userd_exposes_gpget   = true,
        .userd_requires_vidmem = false,
    },

    .ops     = &mc_arch_turing_ops,
    .compute = &mc_arch_turing_compute,

    .kernels = {
        .store_dword = { mc_store_dword_kernel_sass,
                         MC_STORE_DWORD_SASS_LEN,
                         MC_STORE_DWORD_REGS },
    },
};

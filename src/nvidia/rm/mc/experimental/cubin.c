/* SPDX-FileCopyrightText: Copyright (c) 2026 Cisco and/or its affiliates.
 * SPDX-License-Identifier: MIT
 *
 * experimental/cubin.c — load and launch precompiled cubins without libcuda
 * on a Turing (SM75) GPU.
 *
 * Parses .text.<kernel>, .nv.info.<kernel> (EIATTR_PARAM_CBANK and
 * EIATTR_KPARAM_INFO) and .nv.constant0.<kernel> out of a CUDA ELF64 cubin.
 * Code, QMD and CB0 live in UVM host mappings so the compute channel (which
 * runs inside the UVM VAS) can see every allocation made after init.
 */
#define _GNU_SOURCE
#include <elf.h>
#include <emmintrin.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include <mc/mc_experimental.h>
#include "nvtypes.h"
#include "internal/types.h"
#include "internal/log.h"
#include "internal/rm.h"
#include "internal/vaspace.h"
#include "internal/submit.h"
#include "hal/methods.h"
#include "internal/compute.h"
#include "arch/turing/qmd_v02_03.h"

#define MC_PARAM_MAX 64
#define MC_CONST0_MAX 0x1000
#define MC_QMD_CB0_BYTES 8192u
#define MC_CB0_OFFSET 4096u
#define MC_CB0_MAX 4096u

struct mc_kernel_param {
    uint16_t ordinal;
    uint16_t offset;
    uint16_t size;
};

struct mc_kernel {
    mc_ctx_t *ctx;
    char      name[128];
    void     *code_cpu;
    uint64_t  code_gpu_va;
    uint32_t  code_size;
    void     *qmd_cb_cpu;
    uint64_t  qmd_gpu_va;
    uint64_t  cb0_gpu_va;
    uint32_t  regs;
    uint32_t  params_offset;
    uint32_t  params_size;
    uint32_t  nparams;
    struct mc_kernel_param params[MC_PARAM_MAX];
    uint8_t   const0[MC_CONST0_MAX];
    uint32_t  const0_size;
};

static int range_ok(uint64_t off, uint64_t len, uint64_t total)
{
    return off <= total && len <= total - off;
}

static const char *sec_name(const uint8_t *img, uint64_t shstr_off,
                            uint64_t shstr_size, uint32_t name_off)
{
    if ((uint64_t)name_off >= shstr_size) return NULL;
    return (const char *)(img + shstr_off + name_off);
}

static void parse_nvinfo(const uint8_t *p, uint32_t len, struct mc_kernel *k)
{
    uint32_t off = 0;
    while (off + 4 <= len) {
        uint8_t format = p[off];
        uint8_t attr = p[off + 1];
        uint16_t size = (uint16_t)(p[off + 2] | (p[off + 3] << 8));
        uint32_t payload = off + 4;
        if (size > len - payload) break;
        if (format == 4) {
            if (attr == 10 && size >= 8) {
                /* nvinfo_param_cbank_t: u32 unknown; u16 offset; u16 size */
                k->params_offset = (uint32_t)(p[payload + 4] | (p[payload + 5] << 8));
                k->params_size = (uint32_t)(p[payload + 6] | (p[payload + 7] << 8));
            } else if (attr == 23 && size >= 12) {
                uint16_t ordinal = (uint16_t)(p[payload + 4] | (p[payload + 5] << 8));
                uint16_t poff = (uint16_t)(p[payload + 6] | (p[payload + 7] << 8));
                uint32_t packed = (uint32_t)p[payload + 8]
                                | ((uint32_t)p[payload + 9] << 8)
                                | ((uint32_t)p[payload + 10] << 16)
                                | ((uint32_t)p[payload + 11] << 24);
                uint16_t psize = (uint16_t)((packed >> 18) & 0x3fff);
                if (ordinal < MC_PARAM_MAX) {
                    k->params[ordinal].ordinal = ordinal;
                    k->params[ordinal].offset = poff;
                    k->params[ordinal].size = psize;
                    if ((uint32_t)ordinal + 1u > k->nparams)
                        k->nparams = (uint32_t)ordinal + 1u;
                }
            }
            off = payload + ((size + 3u) & ~3u);
        } else {
            off = payload;
        }
    }
}

mc_status_t mc_kernel_load(mc_ctx_t *ctx, const void *image, size_t len,
                           const char *name, mc_kernel_t **out)
{
    const uint8_t *img = (const uint8_t *)image;
    const Elf64_Ehdr *eh;
    const Elf64_Shdr *sh;
    uint64_t shstr_off = 0, shstr_size = 0;
    const Elf64_Shdr *text = NULL, *nvinfo = NULL, *const0 = NULL;
    char text_name[256];
    int i, nsec;
    const char *want = name;
    struct mc_kernel *k;
    uint64_t rounded, qmd_gpu;
    void *code = NULL, *qmd_cb = NULL;

    if (ctx == NULL || img == NULL || out == NULL || len < sizeof(Elf64_Ehdr))
        return MC_EINVAL;
    *out = NULL;
    if (memcmp(img, ELFMAG, SELFMAG) != 0 || img[EI_CLASS] != ELFCLASS64 ||
        img[EI_DATA] != ELFDATA2LSB)
        return MC_EINVAL;
    eh = (const Elf64_Ehdr *)img;
    if (eh->e_shoff == 0 || eh->e_shentsize != sizeof(Elf64_Shdr) ||
        eh->e_shnum == 0 ||
        !range_ok(eh->e_shoff, (uint64_t)eh->e_shnum * sizeof(Elf64_Shdr), len))
        return MC_EINVAL;
    nsec = eh->e_shnum;
    if (eh->e_shstrndx >= nsec) return MC_EINVAL;
    sh = (const Elf64_Shdr *)(img + eh->e_shoff);
    shstr_off = sh[eh->e_shstrndx].sh_offset;
    shstr_size = sh[eh->e_shstrndx].sh_size;
    if (!range_ok(shstr_off, shstr_size, len)) return MC_EINVAL;

    for (i = 0; i < nsec; i++) {
        const char *sname;
        if (!range_ok(sh[i].sh_offset, sh[i].sh_size, len)) continue;
        sname = sec_name(img, shstr_off, shstr_size, sh[i].sh_name);
        if (sname == NULL) continue;
        if (strncmp(sname, ".text.", 6) == 0 && text == NULL) {
            if (want == NULL || strcmp(sname + 6, want) == 0)
                text = &sh[i];
        }
    }
    if (text == NULL) return MC_EINVAL;
    {
        const char *sname = sec_name(img, shstr_off, shstr_size, text->sh_name);
        if (sname == NULL || strlen(sname + 6) >= sizeof(text_name))
            return MC_EINVAL;
        snprintf(text_name, sizeof(text_name), "%s", sname);
    }
    for (i = 0; i < nsec; i++) {
        const char *sname;
        if (!range_ok(sh[i].sh_offset, sh[i].sh_size, len)) continue;
        sname = sec_name(img, shstr_off, shstr_size, sh[i].sh_name);
        if (sname == NULL) continue;
        if (strcmp(sname, text_name) == 0) text = &sh[i];
        else if (strncmp(sname, ".nv.info.", 9) == 0 &&
                 strcmp(sname + 9, text_name + 6) == 0)
            nvinfo = &sh[i];
        else if (strncmp(sname, ".nv.constant0.", 14) == 0 &&
                 strcmp(sname + 14, text_name + 6) == 0)
            const0 = &sh[i];
    }

    k = calloc(1, sizeof(*k));
    if (k == NULL) return MC_EALLOC;
    k->ctx = ctx;
    snprintf(k->name, sizeof(k->name), "%s", text_name + 6);
    k->regs = (text->sh_info >> 24) & 0xffu;
    k->params_offset = 0x160u;
    if (nvinfo != NULL)
        parse_nvinfo(img + nvinfo->sh_offset, (uint32_t)nvinfo->sh_size, k);
    if (const0 != NULL) {
        k->const0_size = (uint32_t)const0->sh_size;
        if (k->const0_size > MC_CONST0_MAX) k->const0_size = MC_CONST0_MAX;
        memcpy(k->const0, img + const0->sh_offset, k->const0_size);
    }
    if (k->regs == 0) k->regs = 8;

    rounded = (text->sh_size + 0xfffu) & ~0xfffu;
    if (rounded == 0) { free(k); return MC_EINVAL; }
    code = mc_malloc_host_wc(ctx, (size_t)rounded, MC_VAS_UVM);
    qmd_cb = mc_malloc_host_wc(ctx, MC_QMD_CB0_BYTES, MC_VAS_UVM);
    if (code == NULL || qmd_cb == NULL) {
        if (code) mc_free(ctx, code);
        if (qmd_cb) mc_free(ctx, qmd_cb);
        free(k);
        return MC_EINTERNAL;
    }
    qmd_gpu = mc_gpu_va(ctx, qmd_cb);
    k->code_cpu = code;
    k->code_gpu_va = mc_gpu_va(ctx, code);
    k->code_size = (uint32_t)rounded;
    k->qmd_cb_cpu = qmd_cb;
    k->qmd_gpu_va = qmd_gpu;
    k->cb0_gpu_va = qmd_gpu + MC_CB0_OFFSET;
    if (text->sh_size > 0)
        memcpy(k->code_cpu, img + text->sh_offset, (size_t)text->sh_size);
    _mm_sfence();
    *out = k;
    return MC_OK;
}

mc_status_t mc_kernel_launch(mc_ctx_t *ctx, mc_kernel_t *k,
                             uint32_t grid_x, uint32_t grid_y, uint32_t grid_z,
                             uint32_t block_x, uint32_t block_y, uint32_t block_z,
                             uint32_t shared_bytes, void **args)
{
    mc_channel_t *ch;
    uint32_t cb0_bytes, total, i;
    uint8_t *cb0;
    uint32_t *pb, *pb_end;

    if (ctx == NULL || k == NULL || k->ctx != ctx) return MC_EINVAL;
    if (shared_bytes != 0) return MC_EUNSUPPORTED;
    if (grid_x == 0 || grid_y == 0 || grid_z == 0 ||
        block_x == 0 || block_y == 0 || block_z == 0 ||
        block_x > 1024 || block_y > 1024 || block_z > 64)
        return MC_EINVAL;

    ch = mc_vas_find_channel(&ctx->vas[MC_VAS_UVM], MC_ROLE_COMPUTE);
    if (ch == NULL || !ch->h_channel || ch->arch == NULL) return MC_EINTERNAL;
    if (ch->arch->family != MC_ARCH_TURING) return MC_EUNSUPPORTED;
    total = k->params_offset + k->params_size;
    if (k->const0_size > total) total = k->const0_size;
    if (total < 0x40u) total = 0x40u;
    if (total > MC_CB0_MAX) return MC_EINVAL;
    cb0_bytes = (total + 0x3fu) & ~0x3fu;
    cb0 = (uint8_t *)k->qmd_cb_cpu + MC_CB0_OFFSET;
    memset(cb0, 0, cb0_bytes);
    if (k->const0_size > 0) memcpy(cb0, k->const0, k->const0_size);
    /* CUDA's implicit CB0 header.  ptxas emits loads from these slots (for
     * example blockDim.x at 0x0 for the global thread index, and gridDim.x
     * at 0xc for grid-stride loops).  The driver fills them per launch; a
     * zeroed header makes every CTA compute the same block of nonces. */
    {
        uint32_t *hdr = (uint32_t *)cb0;
        hdr[0] = block_x; hdr[1] = block_y; hdr[2] = block_z;
        hdr[3] = grid_x;  hdr[4] = grid_y;  hdr[5] = grid_z;
    }
    if (args != NULL) {
        for (i = 0; i < k->nparams; i++) {
            uint32_t off = k->params_offset + k->params[i].offset;
            uint32_t sz = k->params[i].size;
            if (sz == 0 || off + sz > cb0_bytes || off + sz < off) continue;
            if (args[i] != NULL) memcpy(cb0 + off, args[i], sz);
        }
    }
    _mm_sfence();

    ch->sema_payload++;
    if (ch->sema_payload == 0) ch->sema_payload = 1;

    mc_qmd_v02_03_build_ex((uint8_t *)k->qmd_cb_cpu, k->code_gpu_va, k->regs,
                           grid_x, grid_y, grid_z,
                           block_x, block_y, block_z,
                           k->cb0_gpu_va, cb0_bytes);
    mc_qmd_v02_03_set_release((uint8_t *)k->qmd_cb_cpu, ch->sema_gpu_va,
                              ch->sema_payload);
    _mm_sfence();

    pb = ch->pb_cpu;
    if (!ch->x.compute.setup_done) {
        pb = mc_compute_write_setup(ch->arch, pb);
        ch->x.compute.setup_done = true;
    }
    pb_end = mc_compute_write_launch_only(ch->arch, pb, k->qmd_gpu_va, true);
    if (pb_end == NULL) return MC_EINTERNAL;
    mc_status_t rc = mc_channel_submit(ch, ctx->vf_doorbell,
                             (uint32_t)((pb_end - ch->pb_cpu) * sizeof(uint32_t)));
    return rc;
}

void mc_kernel_unload(mc_ctx_t *ctx, mc_kernel_t *k)
{
    if (k == NULL) return;
    if (ctx != NULL) {
        if (k->qmd_cb_cpu) mc_free(ctx, k->qmd_cb_cpu);
        if (k->code_cpu) mc_free(ctx, k->code_cpu);
    }
    free(k);
}

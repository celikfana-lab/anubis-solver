/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 Cisco and/or its affiliates.
 * SPDX-License-Identifier: MIT
 *
 * arch/turing/qmd_v02_03.c — Turing QMD V02_03 builder.
 *
 * Bit positions are from NVIDIA's clc5c0qmd.h (NVC5C0_QMDV02_03_*), the
 * header Mesa NVK publishes for Turing.  The fields used here are the ones
 * needed for a single-CTA, single-thread launch with CB0 bound:
 *
 *   QMD_MAJOR_VERSION=2, QMD_VERSION=3, SM_GLOBAL_CACHING_ENABLE=1
 *   CTA_RASTER_WIDTH/HEIGHT/DEPTH, CTA_THREAD_DIMENSION0/1/2
 *   PROGRAM_ADDRESS_LOWER/UPPER (unshifted)
 *   REGISTER_COUNT_V, BARRIER_COUNT
 *   SHARED_MEMORY_SIZE (and the SM config fields for 0 SMEM)
 *   CONSTANT_BUFFER_VALID(i), ADDR_LOWER/UPPER(i), SIZE_SHIFTED4(i)
 *
 * BOOT NOTE: Mesa's "Qmd2_2" claims Turing support through the Volta class
 * header.  Turing's own QMD version is 2.3, so this builder uses the actual
 * Turing field map instead of inheriting the Volta struct.
 */
#include <assert.h>
#include <stdint.h>
#include <string.h>

#include "hal/arch.h"
#include "qmd_v02_03.h"

static void qmd_set_bits(uint8_t *qmd, unsigned hi, unsigned lo, uint64_t value)
{
    unsigned width = hi - lo + 1;
    assert(width <= 32);
    uint64_t mask = (width == 64) ? ~0ULL : ((1ULL << width) - 1ULL);
    value &= mask;
    uint32_t *qw = (uint32_t *)qmd;
    unsigned dw_lo = lo / 32;
    unsigned bit_lo = lo % 32;
    unsigned bit_hi = hi - dw_lo * 32;
    if (bit_hi < 32) {
        uint32_t dw_mask = (uint32_t)(mask << bit_lo);
        qw[dw_lo] = (qw[dw_lo] & ~dw_mask) | (uint32_t)((value & mask) << bit_lo);
    } else {
        unsigned lo_bits = 32 - bit_lo;
        uint32_t lo_mask = (uint32_t)(((1ULL << lo_bits) - 1ULL) << bit_lo);
        uint32_t hi_mask = (uint32_t)((1ULL << (width - lo_bits)) - 1ULL);
        qw[dw_lo] = (qw[dw_lo] & ~lo_mask)
                    | (uint32_t)((value & ((1ULL << lo_bits) - 1ULL)) << bit_lo);
        qw[dw_lo + 1] = (qw[dw_lo + 1] & ~hi_mask)
                        | (uint32_t)((value >> lo_bits) & hi_mask);
    }
}

#define SM_GLOBAL_CACHING_BIT      134u
#define API_VISIBLE_CALL_LIMIT_BIT 378u
#define API_VISIBLE_CALL_LIMIT_NO_CHECK 1u
#define SAMPLER_INDEX_BIT          382u
#define SAMPLER_INDEX_INDEPENDENTLY 0u
#define GRID_W_HI                  415u
#define GRID_W_LO                  384u
#define GRID_H_HI                  431u
#define GRID_H_LO                  416u
#define GRID_D_HI                  463u
#define GRID_D_LO                  448u
#define SMEM_SIZE_HI               561u
#define SMEM_SIZE_LO               544u
#define QMD_MINOR_VERSION_HI       579u
#define QMD_MINOR_VERSION_LO       576u
#define QMD_MAJOR_VERSION_HI       583u
#define QMD_MAJOR_VERSION_LO       580u
#define CTA_DIM0_HI                607u
#define CTA_DIM0_LO                592u
#define CTA_DIM1_HI                623u
#define CTA_DIM1_LO                608u
#define CTA_DIM2_HI                639u
#define CTA_DIM2_LO                624u
#define CB_VALID_BIT(i)            (640u + (i) * 1u)
#define REGISTER_COUNT_HI          656u
#define REGISTER_COUNT_LO          648u
#define SLM_LOW_SIZE_HI            951u
#define SLM_LOW_SIZE_LO            928u
#define BARRIER_COUNT_HI           959u
#define BARRIER_COUNT_LO           955u
#define SLM_HIGH_SIZE_HI           983u
#define SLM_HIGH_SIZE_LO           960u
#define CB_ADDR_LO_HI(i)           (1055u + (i) * 64u)
#define CB_ADDR_LO_LO(i)           (1024u + (i) * 64u)
#define CB_ADDR_HI_HI(i)           (1072u + (i) * 64u)
#define CB_ADDR_HI_LO(i)           (1056u + (i) * 64u)
#define CB_SIZE_HI(i)              (1087u + (i) * 64u)
#define CB_SIZE_LO(i)              (1075u + (i) * 64u)
#define PROG_ADDR_LO_HI            1567u
#define PROG_ADDR_LO_LO            1536u
#define PROG_ADDR_HI_HI            1584u
#define PROG_ADDR_HI_LO            1568u
#define QMD_RELEASE_ENABLE0_BIT    138u
#define QMD_RELEASE0_ADDR_LO_HI    767u
#define QMD_RELEASE0_ADDR_LO_LO    736u
#define QMD_RELEASE0_ADDR_HI_HI    775u
#define QMD_RELEASE0_ADDR_HI_LO    768u
#define QMD_RELEASE0_STRUCT_SIZE_BIT 799u
#define QMD_RELEASE0_PAYLOAD_HI    831u
#define QMD_RELEASE0_PAYLOAD_LO    800u

/* Minimum SM config fields for zero shared memory: all three are zero. */
static void mc_qmd_init(uint8_t *qmd)
{
    memset(qmd, 0, MC_QMD_V02_03_BYTES);
    qmd_set_bits(qmd, QMD_MAJOR_VERSION_HI, QMD_MAJOR_VERSION_LO, 2);
    qmd_set_bits(qmd, QMD_MINOR_VERSION_HI, QMD_MINOR_VERSION_LO, 3);
    qmd_set_bits(qmd, API_VISIBLE_CALL_LIMIT_BIT, API_VISIBLE_CALL_LIMIT_BIT,
                 API_VISIBLE_CALL_LIMIT_NO_CHECK);
    qmd_set_bits(qmd, SAMPLER_INDEX_BIT, SAMPLER_INDEX_BIT,
                 SAMPLER_INDEX_INDEPENDENTLY);
    qmd_set_bits(qmd, SM_GLOBAL_CACHING_BIT, SM_GLOBAL_CACHING_BIT, 1);
}

static void mc_qmd_set_barrier_count(uint8_t *qmd, uint8_t n)
{
    qmd_set_bits(qmd, BARRIER_COUNT_HI, BARRIER_COUNT_LO, n);
}

static void mc_qmd_set_global_size(uint8_t *qmd, uint32_t w, uint32_t h, uint32_t d)
{
    qmd_set_bits(qmd, GRID_W_HI, GRID_W_LO, w);
    qmd_set_bits(qmd, GRID_H_HI, GRID_H_LO, h);
    qmd_set_bits(qmd, GRID_D_HI, GRID_D_LO, d);
}

static void mc_qmd_set_local_size(uint8_t *qmd, uint16_t w, uint16_t h, uint16_t d)
{
    qmd_set_bits(qmd, CTA_DIM0_HI, CTA_DIM0_LO, w);
    qmd_set_bits(qmd, CTA_DIM1_HI, CTA_DIM1_LO, h);
    qmd_set_bits(qmd, CTA_DIM2_HI, CTA_DIM2_LO, d);
}

static void mc_qmd_set_prog_addr(uint8_t *qmd, uint64_t prog_gpu_va)
{
    assert((prog_gpu_va >> 49) == 0);
    qmd_set_bits(qmd, PROG_ADDR_LO_HI, PROG_ADDR_LO_LO, (uint32_t)prog_gpu_va);
    qmd_set_bits(qmd, PROG_ADDR_HI_HI, PROG_ADDR_HI_LO, prog_gpu_va >> 32);
}

static void mc_qmd_set_register_count(uint8_t *qmd, uint8_t n)
{
    qmd_set_bits(qmd, REGISTER_COUNT_HI, REGISTER_COUNT_LO, n);
}

static void mc_qmd_set_slm_size(uint8_t *qmd, uint32_t bytes)
{
    uint32_t rounded = (bytes + 0xFu) & ~0xFu;
    qmd_set_bits(qmd, SLM_HIGH_SIZE_HI, SLM_HIGH_SIZE_LO, 0);
    qmd_set_bits(qmd, SLM_LOW_SIZE_HI, SLM_LOW_SIZE_LO, rounded);
}

static void mc_qmd_set_smem_size(uint8_t *qmd, uint32_t bytes)
{
    uint32_t rounded = (bytes + 0xFFu) & ~0xFFu;
    assert(rounded == 0 && "non-zero SMEM not implemented");
    qmd_set_bits(qmd, SMEM_SIZE_HI, SMEM_SIZE_LO, rounded);
}

static void mc_qmd_set_cbuf(uint8_t *qmd, uint8_t idx, uint64_t addr, uint32_t size)
{
    if (idx >= 8) return;
    assert((size & 0x0F) == 0);
    assert((addr >> 49) == 0);
    uint32_t size_s4 = size >> 4;
    qmd_set_bits(qmd, CB_ADDR_LO_HI(idx), CB_ADDR_LO_LO(idx), (uint32_t)addr);
    qmd_set_bits(qmd, CB_ADDR_HI_HI(idx), CB_ADDR_HI_LO(idx), addr >> 32);
    qmd_set_bits(qmd, CB_SIZE_HI(idx), CB_SIZE_LO(idx), size_s4);
    qmd_set_bits(qmd, CB_VALID_BIT(idx), CB_VALID_BIT(idx), 1);
}

static void turing_build_qmd(uint8_t *qmd,
                             uint64_t prog_gpu_va, uint32_t register_count,
                             uint64_t cb0_gpu_va, uint32_t cb0_bytes)
{
    mc_qmd_init(qmd);
    mc_qmd_set_global_size(qmd, 1, 1, 1);
    mc_qmd_set_local_size(qmd, 1, 1, 1);
    mc_qmd_set_prog_addr(qmd, prog_gpu_va);
    mc_qmd_set_register_count(qmd, (uint8_t)register_count);
    mc_qmd_set_barrier_count(qmd, 0);
    mc_qmd_set_slm_size(qmd, 0);
    mc_qmd_set_smem_size(qmd, 0);
    mc_qmd_set_cbuf(qmd, 0, cb0_gpu_va, cb0_bytes);
}

void mc_qmd_v02_03_set_release(uint8_t *qmd, uint64_t sema_gpu_va,
                               uint32_t payload)
{
    assert((sema_gpu_va >> 40) == 0);
    qmd_set_bits(qmd, QMD_RELEASE_ENABLE0_BIT, QMD_RELEASE_ENABLE0_BIT, 1);
    qmd_set_bits(qmd, QMD_RELEASE0_ADDR_LO_HI, QMD_RELEASE0_ADDR_LO_LO,
                 (uint32_t)sema_gpu_va);
    qmd_set_bits(qmd, QMD_RELEASE0_ADDR_HI_HI, QMD_RELEASE0_ADDR_HI_LO,
                 (sema_gpu_va >> 32) & 0xffu);
    qmd_set_bits(qmd, QMD_RELEASE0_STRUCT_SIZE_BIT,
                 QMD_RELEASE0_STRUCT_SIZE_BIT, 1); /* ONE_WORD */
    qmd_set_bits(qmd, QMD_RELEASE0_PAYLOAD_HI, QMD_RELEASE0_PAYLOAD_LO,
                 payload);
}

const mc_compute_ops_t mc_arch_turing_compute = {
    .qmd_bytes     = MC_QMD_V02_03_BYTES,
    .qmd_align     = 256,
    .cbuf_align    = 0x40,       /* NVK min_cbuf_alignment: 64 for Turing+ */
    .version_major = 2,
    .version_minor = 3,
    /* SM75 HASS store_dword uses c[0x0][0x160]/0x164 for dst, 0x168 for token. */
    .cb0_bytes      = 0x16Cu,
    .cb0_off_dst_lo = 0x160u,
    .cb0_off_dst_hi = 0x164u,
    .cb0_off_token  = 0x168u,
    .build_qmd      = turing_build_qmd,
};

/* General launch variant used by the cubin loader (grid/block dimensions
 * and arbitrary CB0 size).  Field map is the same as above. */
void mc_qmd_v02_03_build_ex(uint8_t *qmd,
                            uint64_t prog_gpu_va, uint32_t register_count,
                            uint32_t grid_x, uint32_t grid_y, uint32_t grid_z,
                            uint32_t block_x, uint32_t block_y, uint32_t block_z,
                            uint64_t cb0_gpu_va, uint32_t cb0_bytes)
{
    mc_qmd_init(qmd);
    mc_qmd_set_global_size(qmd, grid_x, grid_y, grid_z);
    mc_qmd_set_local_size(qmd, (uint16_t)block_x, (uint16_t)block_y,
                          (uint16_t)block_z);
    mc_qmd_set_prog_addr(qmd, prog_gpu_va);
    mc_qmd_set_register_count(qmd, (uint8_t)register_count);
    mc_qmd_set_barrier_count(qmd, 0);
    mc_qmd_set_slm_size(qmd, 0);
    mc_qmd_set_smem_size(qmd, 0);
    mc_qmd_set_cbuf(qmd, 0, cb0_gpu_va, cb0_bytes);
}

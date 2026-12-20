/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 Cisco and/or its affiliates.
 * SPDX-License-Identifier: MIT
 *
 * arch/turing/qmd_v02_03.h — Turing QMD V02_03 builder.
 *
 * Field positions come from NVIDIA's clc5c0qmd.h (NVC5C0_QMDV02_03_*),
 * as published in Mesa's nvidia_headers.  The QMD is 256 bytes (64 dwords),
 * the same size as Volta V02_02 and Ampere V03 but with Turing's own fields.
 */
#ifndef MC_ARCH_TURING_QMD_V02_03_H
#define MC_ARCH_TURING_QMD_V02_03_H

#include <stdint.h>

#define MC_QMD_V02_03_BYTES 256u

void mc_qmd_v02_03_build_ex(uint8_t *qmd,
                            uint64_t prog_gpu_va, uint32_t register_count,
                            uint32_t grid_x, uint32_t grid_y, uint32_t grid_z,
                            uint32_t block_x, uint32_t block_y, uint32_t block_z,
                            uint64_t cb0_gpu_va, uint32_t cb0_bytes);

/* Program QMD RELEASE0 to write `payload` to `sema_gpu_va` when the grid
 * completes.  This is the completion signal the compute engine itself
 * raises; a SET_REPORT_SEMAPHORE in the pushbuffer is a front-end method
 * and can retire before the CTAs finish. */
void mc_qmd_v02_03_set_release(uint8_t *qmd, uint64_t sema_gpu_va,
                               uint32_t payload);

#endif

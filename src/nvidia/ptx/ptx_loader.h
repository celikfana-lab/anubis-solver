#ifndef ANUBIS_PTX_LOADER_H
#define ANUBIS_PTX_LOADER_H

/*
 * ptx_loader.h -- the driver-API side of the NVIDIA PTX kernels.
 *
 * The loader resolves libcuda.so.1 at run time and JITs the checked-in PTX
 * (embedded in libanubis_solver.so, or read from ANUBIS_PTX_DIR). Every entry
 * point here is safe to call on a machine without a CUDA device: *_available()
 * returns 0 and the solve functions return -1.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int anubis_ptx_available(void);
const char *anubis_ptx_info(void);

/* 0 hit, 1 range/budget exhausted, -1 backend failure. */
int anubis_ptx_solve(const uint32_t mid[8], uint32_t prefix_len, int mode,
                     int use_le, int difficulty, int check_bits,
                     uint64_t max_nonce, double budget_ms, uint32_t *out_nonce,
                     char out_hex[65], double *out_ms);

/* Kernel-only time of the most recent anubis_ptx_solve(), from CUDA events. */
double anubis_ptx_last_kernel_ms(void);

/* Altcha SHA-256/384/512, one thread per counter. base is salt || nonce.
 * algorithm is 256, 384 or 512; each size has its own kernel module.
 * Same return convention as anubis_ptx_solve(); the caller re-derives the
 * reported key before accepting it. */
int anubis_ptx_altcha_available(void);
int anubis_ptx_altcha_solve(const uint8_t *base, uint32_t base_len,
                            int algorithm, uint32_t cost, uint32_t key_len,
                            const uint8_t *prefix, uint32_t prefix_len,
                            int prefix_nibble, uint64_t start,
                            uint64_t count, double budget_ms,
                            uint64_t *out_counter, char out_hex[129],
                            double *out_ms);

int anubis_ptx_hashx_set_program(const uint64_t keys[4], const uint32_t *prog,
                                 uint32_t instructions);
int anubis_ptx_hashx_load_ptx(const char *ptx);
int anubis_ptx_hashx_use_interpreter(void);
const char *anubis_ptx_hashx_jit_info(void);
int anubis_ptx_hashx_available(void);
const char *anubis_ptx_hashx_info(void);
int anubis_ptx_hashx_solve(int difficulty, uint64_t start,
                           uint64_t max_nonce, uint32_t *out_nonce,
                           char out_hex[65], double *out_ms);

#ifdef __cplusplus
}
#endif

#endif /* ANUBIS_PTX_LOADER_H */

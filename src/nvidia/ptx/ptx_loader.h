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

/* Sentinel for "no nonce reached this level" in an anubis_ptx_sweep() table.
 * 0xFFFFFFFF is a real nonce, so the sentinel is one past it. */
#define ANUBIS_PTX_NO_NONCE 0x100000000ull

/*
 * Scan nonces [0, max_nonce] once, in order, and record for every leading-zero
 * level in [min_bits, 32] the first nonce that reached it: levels[d] is that
 * nonce, or ANUBIS_PTX_NO_NONCE.  Returns 0 when the sweep ran, -1 on backend
 * failure.  *out_complete is 0 when more hits were produced than the kernel's
 * eight result slots could hold, which makes the table untrustworthy (rescan
 * with a smaller ANUBIS_PTX_CHUNK, or fall back to anubis_ptx_solve()).
 */
int anubis_ptx_sweep(const uint32_t mid[8], uint32_t prefix_len, int use_le,
                     int min_bits, int top_bits, uint64_t max_nonce,
                     uint64_t levels[33], int *out_complete, double *out_ms);

/* Fold one (nonce, digest) hit into a sweep table.  Exposed for tests: it is
 * the whole accumulation rule, and it needs no device. */
void anubis_ptx_levels_add(uint64_t levels[33], int min_bits,
                           uint32_t nonce, const uint32_t digest[8]);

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
int anubis_ptx_hashx_load_cubin(const void *cubin, size_t len);
int anubis_ptx_hashx_use_interpreter(void);
int anubis_ptx_hashx_sass_available(void);
const char *anubis_ptx_hashx_jit_info(void);

/* A loaded HashX kernel module detached from the active slot. The PTX backend
 * keeps a small LRU of these so revisiting a challenge program does not pay
 * the driver JIT/module-load again. Opaque here; owned by the loader. */
typedef struct ptx_hx_module ptx_hx_module;
ptx_hx_module *anubis_ptx_hashx_detach(void);
int anubis_ptx_hashx_attach(ptx_hx_module *mod);
void anubis_ptx_hashx_free_module(ptx_hx_module *mod);
int anubis_ptx_hashx_available(void);
const char *anubis_ptx_hashx_info(void);
int anubis_ptx_hashx_solve(int difficulty, uint64_t start,
                           uint64_t max_nonce, uint32_t *out_nonce,
                           char out_hex[65], double *out_ms);

#ifdef __cplusplus
}
#endif

#endif /* ANUBIS_PTX_LOADER_H */

#ifndef ANUBIS_PTX_BACKEND_H
#define ANUBIS_PTX_BACKEND_H

/*
 * ptx_backend.h -- the PTX tier's C entry points (see ptx_backend.c).
 *
 * anubis_ptx_hashx_solve_state() is the one the core calls: it exports a live
 * HashX state, builds/loads the program-specialized kernel, and solves. The
 * loader's plain anubis_ptx_hashx_solve() remains the interpreter entry.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int anubis_ptx_hashx_jit_available(void);
int anubis_ptx_hashx_jit_enabled(void);
/* The same question with the difficulty in hand: below the JIT's own
 * compile cost (~0.25 s, crossing over near difficulty 24 on a T4) the
 * interpreter is the faster end-to-end answer. */
int anubis_ptx_hashx_jit_enabled_for(int difficulty);
const char *anubis_ptx_hashx_backend_info(void);
double anubis_ptx_hashx_jit_last_gen_ms(void);
int anubis_ptx_hashx_jit_failed(void);

/* use_jit=1: program-specialized kernel; 0: the interpreter. */
int anubis_ptx_hashx_solve_state(const void *state, size_t state_size,
                                 int difficulty, uint64_t max_nonce,
                                 double budget_ms, int use_jit,
                                 uint32_t *out_nonce, char out_hex[65],
                                 double *out_ms);

#ifdef __cplusplus
}
#endif

#endif /* ANUBIS_PTX_BACKEND_H */

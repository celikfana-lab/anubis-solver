#ifndef ANUBIS_PTX_HASHX_JIT_H
#define ANUBIS_PTX_HASHX_JIT_H

/*
 * ptx_hashx_jit.h -- the program-specialized HashX kernel, emitted in C.
 *
 * This is the C port of gen_hashx_ptx_jit.py. The PTX is the same text (the
 * Python generator remains the reference for offline tests), so the driver
 * JITs either one to the same kernel. It exists so libanubis_solver.so can
 * build a HashX kernel at run time without Python and without ptxas.
 *
 *   uint64_t keys[4];      SipHash keys from hashx_export()
 *   uint32_t prog[4*n];    opcode, dst, src, imm32 per instruction
 *   uint32_t n;            instruction count (1..512)
 *
 * Returns 0 on success and a malloc'd NUL-terminated PTX string in *out and
 * its length in *out_len. Free *out with anubis_ptx_hashx_jit_free().
 * Returns -1 on a bad argument or allocation failure.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int anubis_ptx_hashx_jit_generate(const uint64_t keys[4],
                                  const uint32_t *prog, uint32_t instructions,
                                  const char *target, const char *version,
                                  const char *name, char **out,
                                  size_t *out_len);

void anubis_ptx_hashx_jit_free(char *ptx);

#ifdef __cplusplus
}
#endif

#endif /* ANUBIS_PTX_HASHX_JIT_H */

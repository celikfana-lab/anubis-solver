#ifndef ANUBIS_SASS_JIT_H
#define ANUBIS_SASS_JIT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Emit a complete SM75 cubin for the program-specialized HashX kernel
 * described by prog[].  This is the direct SASS path: no PTX is produced
 * and the CUDA driver does not run ptxas.  The returned buffer is a
 * malloc'd cubin image and must be freed with anubis_hashx_sass_free().
 *
 * The synthesized entry point is "hashx_kernel" with the same ABI as the
 * PTX JIT kernel:
 *
 *   hashx_kernel(u64 k0, u64 k1, u64 k2, u64 k3,
 *                u64 prog_ptr, u32 code_size, u32 difficulty,
 *                u32 base, u32 count, u64 results_ptr)
 *
 * The program is baked into the SASS; prog_ptr and code_size are accepted
 * but ignored.  keys[] is accepted for API symmetry; the keys are kernel
 * parameters, not baked into the cubin.
 *
 * prog is 4*n Anubis HashX instructions: opcode, dst, src, imm32.
 */
char *anubis_hashx_sass_generate(const uint64_t keys[4],
                                 const uint32_t *prog, uint32_t instructions,
                                 size_t *out_len);
void anubis_hashx_sass_free(char *cubin);

/*
 * Emit the SM75 optimized SHA-256 (mode 1, u32 nonce) kernel as a direct
 * SASS cubin.  The entry point is "sha256_opt_kernel" and uses the same
 * parameter layout as the PTX optimized kernel.  No ptxas is involved.
 * Free the result with anubis_sha256_sass_free().
 */
char *anubis_sha256_sass_generate(size_t *out_len);
void anubis_sha256_sass_free(char *cubin);

#ifdef __cplusplus
}
#endif

#endif /* ANUBIS_SASS_JIT_H */

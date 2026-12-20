/*
 * anubis_blob.h -- access to the embedded GPU payloads.
 *
 * Every byte blob that is compiled into libanubis_solver.so (SPIR-V, PTX,
 * CUBIN, the raw i915 kernels, OpenCL C source and the meatrider cubin) is
 * looked up by name here.  In a normal build the accessor returns the static
 * array directly.  With -DANUBIS_BLOBS_LZ4 (`make LZ4=1`) the arrays are
 * stored LZ4-compressed in the .so and are decompressed on first use.
 */
#ifndef ANUBIS_BLOB_H
#define ANUBIS_BLOB_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns the raw or decompressed bytes for `name`, or NULL.  When `len` is
 * non-NULL it receives the uncompressed size in bytes.  The returned pointer
 * stays valid for the lifetime of the process. */
const void *anubis_blob_get(const char *name, size_t *len);

/* Uncompressed size of a blob, or 0 when it does not exist. */
size_t anubis_blob_len(const char *name);

/* Same as anubis_blob_get(), for NUL-terminated text blobs. */
const char *anubis_blob_str(const char *name);

/* Name-mapped helpers used by the PTX loader, with the same semantics the
 * old static functions in ptx_embedded.h had. */
const void *anubis_cubin_embedded(const char *name, size_t *len);
const char *anubis_ptx_embedded(const char *name);
int anubis_ptx_embedded_has(const char *name);

#ifdef __cplusplus
}
#endif

#endif /* ANUBIS_BLOB_H */

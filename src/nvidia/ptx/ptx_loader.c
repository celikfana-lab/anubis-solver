/*
 * ptx_loader.c -- runtime loader for the hand-written PTX kernels.
 *
 * The kernels in this directory take flat scalar parameters (see
 * sha256_pow.ptx):
 *
 *   mid0..mid7, prefix_len, mode, use_le, difficulty, check_bits,
 *   base, count, results_ptr
 *
 * and report hits through results_ptr, a 304-byte struct:
 *
 *   u32 count; u32 pad[3]; u32 nonces[8]; u32 hashes[8][8];
 *
 * The cubins are built by build_ptx.sh. Every digest is re-verified by
 * src/core/anubis_solver.c before it is accepted.
 *
 * Build (driver API only, no CUDA runtime):
 *   gcc -O2 -shared -fPIC -o libanubis_ptx_loader.so ptx_loader.c -lcuda
 *
 * The HashX interpreter (hashx_interp.ptx) has its own entry points:
 *
 *   anubis_ptx_hashx_available(), anubis_ptx_hashx_info()
 *   anubis_ptx_hashx_set_program(keys, prog, instructions)
 *   anubis_ptx_hashx_solve(difficulty, start, max_nonce,
 *                          out_nonce, out_hex, out_ms)
 *
 * Environment:
 *   ANUBIS_PTX_DIR    directory holding the cubins (default ".")
 *   ANUBIS_PTX_ILP    1, 2 or 4; selects sha256_opt_ilp<N>.cubin (default 2)
 *   ANUBIS_PTX_CHUNK  nonces per launch per device (default 1<<22)
 *   ANUBIS_PTX_BLOCK  threads per block (default 256, clamp 32..1024)
 *   ANUBIS_PTX_IMAD   1 = use sha256_opt_imad_ilp<N>.cubin, the variant that
 *                     issues every add on the FMA pipe; 2 = the older variant
 *                     that moves only the register adds (K constants stay on
 *                     IADD3), for A/B; 0 = the plain kernel (default)
 *   ANUBIS_PTX_LOOP   nonce groups per thread, using sha256_opt_loop_ilp<N>
 *                     (default 1 = one group per thread; fall back to the
 *                     non-loop cubin if it is missing)
 *   ANUBIS_SASS_SHA256 0 = disable the direct-SASS SHA-256 kernel on SM75
 *                     (default: use it when it loads; falls back to the PTX
 *                     cubin on failure)
 */

#define _POSIX_C_SOURCE 199309L

#include "ptx_loader.h"
#include "nvidia/sass/sass_jit.h"

#ifdef ANUBIS_MIN_CUDA_H
#include "cuda_min.h"   /* no driver headers on this machine */
#else
#include <cuda.h>
#endif
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(ANUBIS_PTX_EMBEDDED)
/* The embedded PTX/cubin payloads live in the blob registry (src/core/
 * anubis_blob.c); with ANUBIS_BLOBS_LZ4 they are decompressed on first use. */
#include "core/anubis_blob.h"
#endif

#if defined(ANUBIS_NV_DIRECT)
/*
 * Direct NVIDIA runtime: the CUDA driver entry points are implemented by the
 * vendored RM/UVM client in src/nvidia/rm.  libcuda.so is neither linked nor
 * dlopen()ed.  The same cu* spellings are used below so the rest of the
 * loader stays unchanged.
 */
#include "nvidia/rm/anubis_nv.h"

#define cuInit anubis_nv_cuInit
#define cuDeviceGetCount anubis_nv_cuDeviceGetCount
#define cuDeviceGet anubis_nv_cuDeviceGet
#define cuDeviceGetAttribute anubis_nv_cuDeviceGetAttribute
#define cuDevicePrimaryCtxRetain anubis_nv_cuDevicePrimaryCtxRetain
#define cuCtxSetCurrent anubis_nv_cuCtxSetCurrent
#define cuCtxSynchronize anubis_nv_cuCtxSynchronize
#define cuMemAlloc_v2 anubis_nv_cuMemAlloc_v2
#define cuMemFree_v2 anubis_nv_cuMemFree_v2
#define cuMemcpyDtoH_v2 anubis_nv_cuMemcpyDtoH_v2
#define cuMemcpyHtoD_v2 anubis_nv_cuMemcpyHtoD_v2
#define cuMemcpyHtoD cuMemcpyHtoD_v2
#define cuMemsetD8_v2 anubis_nv_cuMemsetD8_v2
#define cuModuleLoadData anubis_nv_cuModuleLoadData
#define cuModuleLoadDataEx anubis_nv_cuModuleLoadDataEx
#define cuModuleGetFunction anubis_nv_cuModuleGetFunction
#define cuModuleUnload anubis_nv_cuModuleUnload
#define cuLaunchKernel anubis_nv_cuLaunchKernel
#define cuEventCreate anubis_nv_cuEventCreate
#define cuEventRecord anubis_nv_cuEventRecord
#define cuEventSynchronize anubis_nv_cuEventSynchronize
#define cuEventElapsedTime anubis_nv_cuEventElapsedTime
#undef cuEventDestroy
#define cuEventDestroy anubis_nv_cuEventDestroy_v2

#elif defined(ANUBIS_DLOPEN_CUDA)
/*
 * Some images (Kaggle's, for one) ship the CUDA toolkit but no libcuda.so to
 * link against: the driver library only exists at run time. Resolve the entry
 * points with dlopen()/dlsym() instead of linking -lcuda.
 */
#include <dlfcn.h>

static CUresult (*p_cuInit)(unsigned int);
static CUresult (*p_cuDeviceGetCount)(int *);
static CUresult (*p_cuDeviceGet)(CUdevice *, int);
static CUresult (*p_cuDeviceGetAttribute)(int *, int, CUdevice);
static CUresult (*p_cuDevicePrimaryCtxRetain)(CUcontext *, CUdevice);
static CUresult (*p_cuCtxSetCurrent)(CUcontext);
static CUresult (*p_cuCtxSynchronize)(void);
static CUresult (*p_cuMemAlloc_v2)(CUdeviceptr *, size_t);
static CUresult (*p_cuMemcpyDtoH_v2)(void *, CUdeviceptr, size_t);
static CUresult (*p_cuMemcpyHtoD_v2)(CUdeviceptr, const void *, size_t);
static CUresult (*p_cuMemsetD8_v2)(CUdeviceptr, unsigned char, size_t);
static CUresult (*p_cuModuleLoadData)(CUmodule *, const void *);
/* Optional: missing on ancient drivers, so it is resolved separately. */
static CUresult (*p_cuModuleLoadDataEx)(CUmodule *, const void *,
                                        unsigned int, CUjit_option *,
                                        void **);
static CUresult (*p_cuModuleGetFunction)(CUfunction *, CUmodule, const char *);
static CUresult (*p_cuModuleUnload)(CUmodule);
static CUresult (*p_cuLaunchKernel)(CUfunction, unsigned int, unsigned int,
                                    unsigned int, unsigned int, unsigned int,
                                    unsigned int, unsigned int, void *,
                                    void **, void **);
static CUresult (*p_cuEventCreate)(CUevent *, unsigned int);
static CUresult (*p_cuEventRecord)(CUevent, CUstream);
static CUresult (*p_cuEventSynchronize)(CUevent);
static CUresult (*p_cuEventElapsedTime)(float *, CUevent, CUevent);
static CUresult (*p_cuEventDestroy_v2)(CUevent);

#define cuInit p_cuInit
#define cuDeviceGetCount p_cuDeviceGetCount
#define cuDeviceGet p_cuDeviceGet
#define cuDeviceGetAttribute p_cuDeviceGetAttribute
#define cuDevicePrimaryCtxRetain p_cuDevicePrimaryCtxRetain
#define cuCtxSetCurrent p_cuCtxSetCurrent
#define cuCtxSynchronize p_cuCtxSynchronize
#define cuMemAlloc_v2 p_cuMemAlloc_v2
#define cuMemcpyDtoH_v2 p_cuMemcpyDtoH_v2
#define cuMemcpyHtoD_v2 p_cuMemcpyHtoD_v2
#define cuMemcpyHtoD cuMemcpyHtoD_v2
#define cuMemsetD8_v2 p_cuMemsetD8_v2
#define cuModuleLoadData p_cuModuleLoadData
#define cuModuleLoadDataEx p_cuModuleLoadDataEx
#define cuModuleGetFunction p_cuModuleGetFunction
#define cuModuleUnload p_cuModuleUnload
#define cuLaunchKernel p_cuLaunchKernel
#define cuEventCreate p_cuEventCreate
#define cuEventRecord p_cuEventRecord
#define cuEventSynchronize p_cuEventSynchronize
#define cuEventElapsedTime p_cuEventElapsedTime
#define cuEventDestroy cuEventDestroy_v2

static int load_libcuda(void)
{
    static const char *const cands[] = {
        "libcuda.so.1",
        "libcuda.so",
        "/usr/lib/x86_64-linux-gnu/libcuda.so.1",
        "/usr/local/nvidia/lib64/libcuda.so.1",
        "/usr/lib64/libcuda.so.1"
    };
    static const struct {
        const char *name;
        void **slot;
    } syms[] = {
        {"cuInit", (void **)(void *)&p_cuInit},
        {"cuDeviceGetCount", (void **)(void *)&p_cuDeviceGetCount},
        {"cuDeviceGet", (void **)(void *)&p_cuDeviceGet},
        {"cuDeviceGetAttribute", (void **)(void *)&p_cuDeviceGetAttribute},
        {"cuDevicePrimaryCtxRetain", (void **)(void *)&p_cuDevicePrimaryCtxRetain},
        {"cuCtxSetCurrent", (void **)(void *)&p_cuCtxSetCurrent},
        {"cuCtxSynchronize", (void **)(void *)&p_cuCtxSynchronize},
        {"cuMemAlloc_v2", (void **)(void *)&p_cuMemAlloc_v2},
        {"cuMemcpyDtoH_v2", (void **)(void *)&p_cuMemcpyDtoH_v2},
        {"cuMemcpyHtoD_v2", (void **)(void *)&p_cuMemcpyHtoD_v2},
        {"cuMemsetD8_v2", (void **)(void *)&p_cuMemsetD8_v2},
        {"cuModuleLoadData", (void **)(void *)&p_cuModuleLoadData},
        {"cuModuleGetFunction", (void **)(void *)&p_cuModuleGetFunction},
        {"cuModuleUnload", (void **)(void *)&p_cuModuleUnload},
        {"cuLaunchKernel", (void **)(void *)&p_cuLaunchKernel},
        {"cuEventCreate", (void **)(void *)&p_cuEventCreate},
        {"cuEventRecord", (void **)(void *)&p_cuEventRecord},
        {"cuEventSynchronize", (void **)(void *)&p_cuEventSynchronize},
        {"cuEventElapsedTime", (void **)(void *)&p_cuEventElapsedTime},
        {"cuEventDestroy_v2", (void **)(void *)&p_cuEventDestroy_v2}
    };
    size_t i, j;

    if (p_cuInit != NULL) {
        return 0;
    }
    for (i = 0; i < sizeof cands / sizeof cands[0]; i++) {
        void *h = dlopen(cands[i], RTLD_NOW | RTLD_GLOBAL);
        int ok = 1;
        if (h == NULL) {
            continue;
        }
        for (j = 0; j < sizeof syms / sizeof syms[0]; j++) {
            *syms[j].slot = dlsym(h, syms[j].name);
            if (*syms[j].slot == NULL) {
                ok = 0;
            }
        }
        if (ok) {
            /* Not in syms[]: an old driver without it must still load. */
            p_cuModuleLoadDataEx =
                (CUresult (*)(CUmodule *, const void *, unsigned int,
                              CUjit_option *, void **))
                    dlsym(h, "cuModuleLoadDataEx");
            return 0;
        }
        dlclose(h);
        p_cuInit = NULL;
    }
    return -1;
}
#endif /* ANUBIS_DLOPEN_CUDA */

#define PTX_MAX_DEV 8
#define PTX_MAX_INSTR 512
#define PTX_PROG_BYTES (PTX_MAX_INSTR * 16)
#define PTX_RESULT_SLOTS 8
#define PTX_BLOCK 256

typedef struct {
    uint32_t count;
    uint32_t pad[3];
    uint32_t nonces[PTX_RESULT_SLOTS];
    uint32_t hashes[PTX_RESULT_SLOTS][8];
} ptx_results;

static struct {
    int inited;
    int available;
    int ndev;
    int have_opt;
    int have_loop;
    int imad;
    int ilp;
    int loop;
    int block;
    pthread_mutex_t mu;
    CUcontext ctx[PTX_MAX_DEV];
    CUmodule mod_pow[PTX_MAX_DEV];
    CUmodule mod_opt[PTX_MAX_DEV];
    CUfunction fn_pow[PTX_MAX_DEV];
    CUfunction fn_opt[PTX_MAX_DEV];
    CUevent ev0[PTX_MAX_DEV];
    CUevent ev1[PTX_MAX_DEV];
    int have_ev;
    double last_kernel_ms;
    int have_hx;
    int hx_jit;
    int hx_sass;
    int sha_sass;
    int sass_ok;
    CUmodule mod_hx[PTX_MAX_DEV];
    CUfunction fn_hx[PTX_MAX_DEV];
    CUdeviceptr d_prog[PTX_MAX_DEV];
    CUdeviceptr d_res[PTX_MAX_DEV];
    uint64_t hx_keys[4];
    uint32_t hx_code_size;
    ptx_results h_res;
    char dir[512];
    char info[192];
    char reason[192];
} g_ptx = { 0 };

static double ptx_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static uint32_t env_u32(const char *name, uint32_t def) {
    const char *s = getenv(name);
    if (s != NULL && *s != '\0') {
        return (uint32_t)strtoul(s, NULL, 0);
    }
    return def;
}

static int read_file(const char *path, void **out, size_t *size) {
    FILE *f = fopen(path, "rb");
    long n;
    void *data;
    if (f == NULL) {
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    n = ftell(f);
    if (n <= 0) { fclose(f); return -1; }
    rewind(f);
    data = malloc((size_t)n);
    if (data == NULL) { fclose(f); return -1; }
    if (fread(data, 1, (size_t)n, f) != (size_t)n) {
        free(data); fclose(f); return -1;
    }
    fclose(f);
    *out = data;
    *size = (size_t)n;
    return 0;
}

/* Is <dir>/<name> present? Used to pick the loop cubin before touching a
 * device, so a build without it behaves exactly like the old loader. */
static int file_exists(const char *name) {
    char path[1024];
    FILE *f;
    snprintf(path, sizeof(path), "%s/%s", g_ptx.dir, name);
    f = fopen(path, "rb");
    if (f == NULL) {
        return 0;
    }
    fclose(f);
    return 1;
}

/* A kernel is present when it is in ANUBIS_PTX_DIR or compiled into the
 * library. The embedded copy is the default in libanubis_solver.so. */
static int kernel_exists(const char *name) {
    if (file_exists(name)) {
        return 1;
    }
#if defined(ANUBIS_PTX_EMBEDDED)
    return anubis_ptx_embedded_has(name);
#else
    return 0;
#endif
}

/* Load one kernel and resolve its entry point. Returns 0 on success. */
static int load_one(const char *name, CUmodule *mod, const char *entry,
                    CUfunction *fn) {
    char path[1024];
    void *data = NULL;
    size_t size = 0;
    CUresult err;

    snprintf(path, sizeof(path), "%s/%s", g_ptx.dir, name);
    if (read_file(path, &data, &size) != 0) {
#if defined(ANUBIS_PTX_EMBEDDED)
        size_t clen = 0;
        const void *cubin = anubis_cubin_embedded(name, &clen);

        /*
         * The embedded cubin is SASS for sm_75. cuModuleLoadData() takes it
         * as-is, so no JIT runs; that is the whole point of embedding it.
         * It only loads on the arch it was built for and on a driver new
         * enough for the toolkit that produced it, so a rejection is not
         * fatal: fall through to the embedded PTX and let the driver JIT.
         */
        if (cubin != NULL && clen > 0) {
            err = cuModuleLoadData(mod, cubin);
            if (err == CUDA_SUCCESS) {
                if (cuModuleGetFunction(fn, *mod, entry) == CUDA_SUCCESS) {
                    return 0;
                }
                cuModuleUnload(*mod);
                *mod = NULL;
            }
            if (getenv("ANUBIS_PTX_VERBOSE") != NULL) {
                fprintf(stderr, "ptx_loader: embedded cubin %s rejected (%d), "
                        "falling back to PTX\n", name, (int)err);
            }
        }
        {
            const char *embedded = anubis_ptx_embedded(name);

            if (embedded == NULL) {
                fprintf(stderr, "ptx_loader: cannot read %s\n", path);
                return -1;
            }
            /* PTX text, not a cubin: the driver compiles it here. */
            err = cuModuleLoadData(mod, embedded);
            if (err != CUDA_SUCCESS) {
                fprintf(stderr, "ptx_loader: cuModuleLoadData(embedded %s) failed: %d\n",
                        name, (int)err);
                return -1;
            }
            if (cuModuleGetFunction(fn, *mod, entry) != CUDA_SUCCESS) {
                fprintf(stderr, "ptx_loader: %s has no %s\n", name, entry);
                cuModuleUnload(*mod);
                *mod = NULL;
                return -1;
            }
            return 0;
        }
#else
        fprintf(stderr, "ptx_loader: cannot read %s\n", path);
        return -1;
#endif
    }
    err = cuModuleLoadData(mod, data);
    free(data);
    if (err != CUDA_SUCCESS) {
        fprintf(stderr, "ptx_loader: cuModuleLoadData(%s) failed: %d\n", path, (int)err);
        return -1;
    }
    err = cuModuleGetFunction(fn, *mod, entry);
    if (err != CUDA_SUCCESS) {
        fprintf(stderr, "ptx_loader: %s has no %s: %d\n", path, entry, (int)err);
        cuModuleUnload(*mod);
        *mod = NULL;
        return -1;
    }
    return 0;
}

static int ptx_init(void) {
    int count = 0;
    int all_opt = 1;
    int have_hx = 1;
    int all_sm75 = 1;
    const char *dir;
    char opt_name[64];

    if (g_ptx.inited) {
        return g_ptx.available;
    }
    g_ptx.inited = 1;
    pthread_mutex_init(&g_ptx.mu, NULL);

#if defined(ANUBIS_DLOPEN_CUDA) && !defined(ANUBIS_NV_DIRECT)
    if (load_libcuda() != 0) {
        snprintf(g_ptx.reason, sizeof(g_ptx.reason),
                 "dlopen(libcuda.so.1) failed: no CUDA driver library");
        return 0;
    }
#endif
    if (cuInit(0) != CUDA_SUCCESS) {
        snprintf(g_ptx.reason, sizeof(g_ptx.reason), "cuInit() failed");
        return 0;
    }
    if (cuDeviceGetCount(&count) != CUDA_SUCCESS || count <= 0) {
        snprintf(g_ptx.reason, sizeof(g_ptx.reason),
                 "no CUDA device (cuDeviceGetCount -> %d)", count);
        return 0;
    }
    if (count > PTX_MAX_DEV) {
        count = PTX_MAX_DEV;
    }

    dir = getenv("ANUBIS_PTX_DIR");
    if (dir == NULL || *dir == '\0') {
        dir = ".";
    }
    snprintf(g_ptx.dir, sizeof(g_ptx.dir), "%s", dir);

    g_ptx.ilp = (int)env_u32("ANUBIS_PTX_ILP", 2);
    if (g_ptx.ilp != 1 && g_ptx.ilp != 2 && g_ptx.ilp != 4) {
        g_ptx.ilp = 2;
    }
    g_ptx.block = (int)env_u32("ANUBIS_PTX_BLOCK", PTX_BLOCK);
    if (g_ptx.block < 32) {
        g_ptx.block = 32;
    }
    if (g_ptx.block > 1024) {
        g_ptx.block = 1024;
    }
    g_ptx.block &= ~31;
    if (g_ptx.block == 0) {
        g_ptx.block = PTX_BLOCK;
    }
    g_ptx.loop = (int)env_u32("ANUBIS_PTX_LOOP", 1);
    if (g_ptx.loop < 1) {
        g_ptx.loop = 1;
    }
    if (g_ptx.loop > 4096) {
        g_ptx.loop = 4096;
    }
    /* ANUBIS_PTX_IMAD: 0 = plain kernel, 1 = every add on the FMA pipe (the
     * round constants too), 2 = register adds only, K constants left on IADD3
     * (the behaviour before the round constants were folded in; kept so the
     * two can be A/B'd on one card).
     *
     * The default is on, but only where the integer pipe is still its own
     * 16-lane unit: Turing through Hopper. Blackwell (cc 10+) unifies FP32 and
     * INT32 into 128 lanes per SM, so an integer instruction retires in one
     * clock instead of two and this variant's extra instructions are pure loss
     * -- ptxas 12.9 emits 1652 per hash against 1392 for the plain kernel.
     * ANUBIS_PTX_IMAD=1 forces it on anywhere, =0 turns it off. */
    {
        int cc_major = 0;
        CUdevice dev0;
        if (count > 0 && cuDeviceGet(&dev0, 0) == CUDA_SUCCESS) {
            (void)cuDeviceGetAttribute(&cc_major,
                                       CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR,
                                       dev0);
        }
        g_ptx.imad = (int)env_u32("ANUBIS_PTX_IMAD", cc_major >= 10 ? 0u : 1u);
    }
    if (g_ptx.imad) {
        char iname[64];
        snprintf(iname, sizeof(iname), g_ptx.imad == 2
                 ? "sha256_opt_imadreg_ilp%d.cubin"
                 : "sha256_opt_imad_ilp%d.cubin", g_ptx.ilp);
        if (kernel_exists(iname)) {
            snprintf(opt_name, sizeof(opt_name), "%s", iname);
            if (g_ptx.imad != 2) {
                g_ptx.imad = 1;
            }
        } else {
#if defined(ANUBIS_PTX_EMBEDDED)
            /* the embedded build carries the ILP=2 variant under the no-ILP
             * name, the same way it carries sha256_opt.cubin */
            if (g_ptx.imad != 2 &&
                anubis_ptx_embedded_has("sha256_opt_imad.cubin")) {
                g_ptx.ilp = 2;
                snprintf(opt_name, sizeof(opt_name), "sha256_opt_imad.cubin");
                g_ptx.imad = 1;
            } else
#endif
            {
                /* the variant was never built: fall back to the plain kernel
                 * rather than failing the solve */
                g_ptx.imad = 0;
            }
        }
    }
    if (!g_ptx.imad) {
        snprintf(opt_name, sizeof(opt_name), "sha256_opt_ilp%d.cubin", g_ptx.ilp);
    }
    if (g_ptx.loop > 1) {
        char loop_name[64];
        snprintf(loop_name, sizeof(loop_name), "sha256_opt_loop_ilp%d.cubin",
                 g_ptx.ilp);
        if (kernel_exists(loop_name)) {
            snprintf(opt_name, sizeof(opt_name), "%s", loop_name);
            g_ptx.have_loop = 1;
        } else {
            /* no loop cubin built: keep the measurement honest and run one
             * group per thread rather than silently under-covering the range */
            g_ptx.loop = 1;
        }
    }
    /* The embedded build carries one optimized kernel (ILP=2). If ILP was
     * asked for another width and no cubin supplies it, use what is embedded
     * instead of silently losing the optimized path. */
    if (!kernel_exists(opt_name)) {
#if defined(ANUBIS_PTX_EMBEDDED)
        if (anubis_ptx_embedded_has("sha256_opt.cubin")) {
            g_ptx.ilp = 2;
            g_ptx.have_loop = 0;
            g_ptx.loop = 1;
            snprintf(opt_name, sizeof(opt_name), "sha256_opt.cubin");
        }
#endif
    }

    for (int i = 0; i < count; i++) {
        CUdevice dev;
        CUcontext ctx;
        if (cuDeviceGet(&dev, i) != CUDA_SUCCESS ||
            cuDevicePrimaryCtxRetain(&ctx, dev) != CUDA_SUCCESS) {
            snprintf(g_ptx.reason, sizeof(g_ptx.reason),
                     "device %d: cuDeviceGet/cuDevicePrimaryCtxRetain failed", i);
            return 0;
        }
        g_ptx.ctx[i] = ctx;
        if (cuCtxSetCurrent(ctx) != CUDA_SUCCESS) {
            snprintf(g_ptx.reason, sizeof(g_ptx.reason),
                     "device %d: cuCtxSetCurrent failed", i);
            return 0;
        }
        {
            int cc_major = 0, cc_minor = 0;
            (void)cuDeviceGetAttribute(&cc_major,
                                       CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR,
                                       dev);
            (void)cuDeviceGetAttribute(&cc_minor,
                                       CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR,
                                       dev);
            if (cc_major != 7 || cc_minor != 5) {
                all_sm75 = 0;
            }
        }
        if (load_one("sha256_pow.cubin", &g_ptx.mod_pow[i],
                     "sha256_pow_kernel", &g_ptx.fn_pow[i]) != 0) {
            snprintf(g_ptx.reason, sizeof(g_ptx.reason),
                     "device %d: could not load sha256_pow.cubin (missing or rejected)",
                     i);
            return 0;
        }
        if (load_one(opt_name, &g_ptx.mod_opt[i],
                     "sha256_opt_kernel", &g_ptx.fn_opt[i]) != 0) {
            g_ptx.fn_opt[i] = NULL;
            all_opt = 0;
        }
        if (cuMemAlloc(&g_ptx.d_res[i], sizeof(ptx_results)) != CUDA_SUCCESS) {
            snprintf(g_ptx.reason, sizeof(g_ptx.reason),
                     "device %d: cuMemAlloc failed", i);
            return 0;
        }
        /* Timing events are optional: without them out_ms still works, it just
         * includes the host round trip. */
        if (cuEventCreate(&g_ptx.ev0[i], CU_EVENT_DEFAULT) == CUDA_SUCCESS &&
            cuEventCreate(&g_ptx.ev1[i], CU_EVENT_DEFAULT) == CUDA_SUCCESS) {
            g_ptx.have_ev = 1;
        } else {
            g_ptx.ev0[i] = NULL;
            g_ptx.ev1[i] = NULL;
        }
        /* HashX is optional: a build without hashx_interp.cubin still gives
         * the SHA-256 kernels. */
        if (load_one("hashx_interp.cubin", &g_ptx.mod_hx[i], "hashx_kernel",
                     &g_ptx.fn_hx[i]) == 0 &&
            cuMemAlloc(&g_ptx.d_prog[i], PTX_PROG_BYTES) == CUDA_SUCCESS) {
            have_hx = 1;
        } else {
            g_ptx.fn_hx[i] = NULL;
            have_hx = 0;
        }
    }

    /* On SM75 prefer the direct-SASS SHA-256 kernel for mode 1 (the optimized
     * kernel; mode 0 still uses the PTX pow kernel).  It uses the same
     * 17-argument IMAD layout as the optimized PTX path (results_ptr at
     * 0x1a0) and no driver JIT, so it also keeps the loader's arg-count
     * selection simple: mark imad=1 whenever the override succeeds.
     * Load all devices first and only then swap, so a partial failure leaves
     * the precompiled PTX cubin in place everywhere. */
    if (all_sm75 && env_u32("ANUBIS_SASS_SHA256", 1u) != 0u) {
        size_t clen = 0;
        char *cubin = anubis_sha256_sass_generate(&clen);
        if (cubin != NULL) {
            CUmodule newmod[PTX_MAX_DEV];
            CUfunction newfn[PTX_MAX_DEV];
            int ok = 1;
            for (int i = 0; i < count; i++) {
                newmod[i] = NULL;
                newfn[i] = NULL;
                if (cuCtxSetCurrent(g_ptx.ctx[i]) != CUDA_SUCCESS ||
                    cuModuleLoadData(&newmod[i], cubin) != CUDA_SUCCESS ||
                    cuModuleGetFunction(&newfn[i], newmod[i],
                                        "sha256_opt_kernel") != CUDA_SUCCESS) {
                    ok = 0;
                    break;
                }
            }
            if (ok) {
                for (int i = 0; i < count; i++) {
                    if (g_ptx.mod_opt[i] != NULL) {
                        (void)cuModuleUnload(g_ptx.mod_opt[i]);
                    }
                    g_ptx.mod_opt[i] = newmod[i];
                    g_ptx.fn_opt[i] = newfn[i];
                }
                all_opt = 1;
                g_ptx.imad = 1;
                g_ptx.sha_sass = 1;
                /* The direct-SASS kernel is one nonce per thread and has no
                 * grid-stride loop.  Match the loader's grid sizing to that. */
                g_ptx.ilp = 1;
                g_ptx.loop = 1;
                g_ptx.have_loop = 0;
            } else {
                for (int i = 0; i < count; i++) {
                    if (newmod[i] != NULL) {
                        (void)cuModuleUnload(newmod[i]);
                    }
                }
            }
            anubis_sha256_sass_free(cubin);
        }
    }

    g_ptx.ndev = count;
    g_ptx.have_hx = have_hx;
    g_ptx.sass_ok = all_sm75;
    g_ptx.have_opt = all_opt;
    g_ptx.available = 1;
    snprintf(g_ptx.info, sizeof(g_ptx.info),
             "PTX cubins: %d device(s), %s, ILP=%d, block=%d, loop=%d%s%s%s%s",
             count, all_opt ? "pow+opt" : "pow only", g_ptx.ilp, g_ptx.block,
             g_ptx.have_loop ? g_ptx.loop : 1,
             g_ptx.imad == 2 ? ", imad-add-reg" : g_ptx.imad ? ", imad-add" : "",
             g_ptx.have_ev ? ", events" : "",
             have_hx ? ", hashx" : "",
             g_ptx.sha_sass ? ", sha-sass" : "");
    return 1;
}

static void hex_from_words(const uint32_t w[8], char out[65]) {
    static const char hexd[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 4; j++) {
            unsigned v = (w[i] >> (8 * (3 - j))) & 0xFFu;
            out[(4 * i + j) * 2 + 0] = hexd[v >> 4];
            out[(4 * i + j) * 2 + 1] = hexd[v & 0xFu];
        }
    }
    out[64] = '\0';
}

int anubis_ptx_available(void) {
    return ptx_init();
}

const char *anubis_ptx_info(void) {
    if (!ptx_init()) {
        return g_ptx.reason[0] ? g_ptx.reason : "PTX backend unavailable";
    }
    return g_ptx.info;
}

/*
 * Returns 0 on a hit (the caller re-verifies the digest), 1 if the range was
 * exhausted, -1 on backend failure.
 */
int anubis_ptx_solve(const uint32_t mid[8], uint32_t prefix_len, int mode,
                     int use_le, int difficulty, int check_bits,
                     uint64_t max_nonce, double budget_ms,
                     uint32_t *out_nonce, char out_hex[65], double *out_ms) {
    uint64_t maxn;
    uint64_t base = 0;
    uint32_t chunk;
    double t0;
    double kern_ms = 0.0;
    int rc = 1;
    int use_opt;

    if (mid == NULL || out_nonce == NULL || out_hex == NULL) {
        return -1;
    }
    if (!ptx_init()) {
        return -1;
    }
    pthread_mutex_lock(&g_ptx.mu);
    t0 = ptx_now();
    g_ptx.last_kernel_ms = 0.0;

    maxn = max_nonce > 0xFFFFFFFFull ? 0xFFFFFFFFull : max_nonce;
    chunk = env_u32("ANUBIS_PTX_CHUNK", 1u << 22);
    if (chunk < 4096u) {
        chunk = 4096u;
    }
    if (chunk > (1u << 24)) {
        chunk = 1u << 24;
    }
    use_opt = (mode == 1 && g_ptx.have_opt);

    while (base <= maxn) {
        int launched = 0;
        int found = 0;
        uint32_t best_nonce = 0;
        uint32_t best_hash[8] = { 0 };

        for (int d = 0; d < g_ptx.ndev; d++) {
            uint64_t dev_base = base + (uint64_t)d * (uint64_t)chunk;
            uint64_t remaining;
            uint32_t cnt;
            uint32_t dbase;
            uint32_t m[8];
            uint64_t resptr;
            unsigned blocks;
            void *args[18];
            uint32_t one = 1;

            if (dev_base > maxn) {
                break;
            }
            remaining = maxn - dev_base + 1;
            cnt = (uint32_t)(remaining < (uint64_t)chunk ? remaining : (uint64_t)chunk);
            if (cnt == 0) {
                break;
            }
            dbase = (uint32_t)dev_base;
            memcpy(m, mid, sizeof(m));
            resptr = (uint64_t)g_ptx.d_res[d];

            if (cuCtxSetCurrent(g_ptx.ctx[d]) != CUDA_SUCCESS ||
                cuMemsetD8(g_ptx.d_res[d], 0, sizeof(ptx_results)) != CUDA_SUCCESS) {
                rc = -1;
                goto done;
            }
            /* start the clock after the memset, before the launch: this is the
             * number that is comparable to hashcat's, the wall clock is not */
            if (g_ptx.have_ev && g_ptx.ev0[d] != NULL) {
                (void)cuEventRecord(g_ptx.ev0[d], NULL);
            }

            args[0] = &m[0];  args[1] = &m[1];  args[2] = &m[2];  args[3] = &m[3];
            args[4] = &m[4];  args[5] = &m[5];  args[6] = &m[6];  args[7] = &m[7];
            args[8] = &prefix_len;
            args[9] = &mode;
            args[10] = &use_le;
            args[11] = &difficulty;
            args[12] = &check_bits;
            args[13] = &dbase;
            args[14] = &cnt;
            if (g_ptx.imad) {
                /* the variant takes a `one` parameter so ptxas cannot fold the
                 * mad.lo.u32 adds back into IADD3 */
                args[15] = &one;
                args[16] = &resptr;
            } else {
                args[15] = &resptr;
            }

            {
                /* nonces per block: block * ILP lanes, times the loop depth when
                 * the grid-stride cubin is in use */
                uint32_t per = (uint32_t)g_ptx.block;
                if (use_opt) {
                    per *= (uint32_t)g_ptx.ilp;
                    if (g_ptx.have_loop) {
                        per *= (uint32_t)g_ptx.loop;
                    }
                }
                blocks = (cnt + per - 1u) / per;
            }
            if (blocks == 0) {
                blocks = 1;
            }
            if (cuLaunchKernel(use_opt ? g_ptx.fn_opt[d] : g_ptx.fn_pow[d],
                               blocks, 1, 1, (unsigned)g_ptx.block, 1, 1,
                               0, NULL, args, NULL) != CUDA_SUCCESS) {
                rc = -1;
                goto done;
            }
            launched++;
        }
        if (launched == 0) {
            break;
        }

        /* Devices run concurrently, so a wave costs the slowest device, not the
         * sum: adding both event deltas halves the reported throughput on a
         * two-GPU box even though the wall clock is correct. */
        {
            double wave_ms = 0.0;
            for (int d = 0; d < launched; d++) {
                if (cuCtxSetCurrent(g_ptx.ctx[d]) != CUDA_SUCCESS) {
                    rc = -1;
                    goto done;
                }
                if (g_ptx.have_ev && g_ptx.ev1[d] != NULL) {
                    (void)cuEventRecord(g_ptx.ev1[d], NULL);
                }
                if (cuCtxSynchronize() != CUDA_SUCCESS) {
                    rc = -1;
                    goto done;
                }
                if (g_ptx.have_ev && g_ptx.ev0[d] != NULL && g_ptx.ev1[d] != NULL) {
                    float ms = 0.0f;
                    if (cuEventElapsedTime(&ms, g_ptx.ev0[d], g_ptx.ev1[d]) ==
                        CUDA_SUCCESS && (double)ms > wave_ms) {
                        wave_ms = (double)ms;
                    }
                }
                if (cuMemcpyDtoH(&g_ptx.h_res, g_ptx.d_res[d],
                                 sizeof(ptx_results)) != CUDA_SUCCESS) {
                    rc = -1;
                    goto done;
                }
                /* Hits are stored by whichever thread claimed a slot first, not
                 * in nonce order, so pick the smallest of the eight. */
                {
                    uint32_t hits = g_ptx.h_res.count;
                    if (hits > PTX_RESULT_SLOTS) {
                        hits = PTX_RESULT_SLOTS;
                    }
                    for (uint32_t s = 0; s < hits; s++) {
                        uint32_t n = g_ptx.h_res.nonces[s];
                        if (!found || n < best_nonce) {
                            found = 1;
                            best_nonce = n;
                            memcpy(best_hash, g_ptx.h_res.hashes[s],
                                   sizeof(best_hash));
                        }
                    }
                }
            }
            kern_ms += wave_ms;
        }

        if (found) {
            hex_from_words(best_hash, out_hex);
            *out_nonce = best_nonce;
            rc = 0;
            goto done;
        }

        base += (uint64_t)launched * (uint64_t)chunk;
        if (budget_ms > 0.0 && (ptx_now() - t0) * 1000.0 > budget_ms) {
            rc = 1;
            goto done;
        }
    }

done:
    /* Report elapsed wall time on every return path, including exhaustion, so
     * callers can time a fixed amount of work (throughput). */
    if (out_ms != NULL) {
        *out_ms = (ptx_now() - t0) * 1000.0;
    }
    g_ptx.last_kernel_ms = kern_ms;
    for (int d = 0; d < g_ptx.ndev; d++) {
        (void)cuCtxSetCurrent(g_ptx.ctx[d]);
    }
    pthread_mutex_unlock(&g_ptx.mu);
    return rc;
}

/* Time spent inside the kernel(s) of the most recent anubis_ptx_solve(), from
 * the CUDA events that bracket each launch. Excludes the results memset, the
 * context synchronisation and the copy-back, so it is the number to compare
 * with a hashcat-style kernel-only benchmark. 0 when events are unavailable. */
double anubis_ptx_last_kernel_ms(void) {
    return g_ptx.last_kernel_ms;
}

/* ------------------------------------------------------------------ *
 * One ordered sweep instead of one search per difficulty.
 *
 * answer[d] is the first nonce whose SHA-256 has at least d leading zero
 * bits, so scanning the nonce range once, in order, and keeping the first
 * nonce seen at each level answers all 32 difficulties at the cost of the
 * single largest one.  A per-difficulty search costs sum(2**d) hashes and a
 * second pass each to prove minimality; the sweep costs answer[32], about
 * 2**32, once.
 *
 * The kernel cannot do this itself: sha256_opt_kernel reports up to eight
 * hits per launch and the host loop stops at the first launch that produced
 * any.  Here the loop keeps going and folds every hit into levels[].
 * ------------------------------------------------------------------ */

/* Leading zero bits of a digest held as eight big-endian words. */
static int lz_words(const uint32_t w[8]) {
    int n = 0;

    for (int i = 0; i < 8; i++) {
        uint32_t x = w[i];

        if (x == 0) {
            n += 32;
            continue;
        }
        while ((x & 0x80000000u) == 0) {
            x <<= 1;
            n++;
        }
        break;
    }
    return n;
}

/* Fold one hit into the per-level table.  levels[d] is the smallest nonce seen
 * so far whose digest reaches d leading zero bits, or ANUBIS_PTX_NO_NONCE.
 * Kept separate from the launch loop so a test can drive it with known digests
 * on a machine with no device. */
void anubis_ptx_levels_add(uint64_t levels[33], int min_bits,
                           uint32_t nonce, const uint32_t digest[8]) {
    int k;

    if (levels == NULL || digest == NULL) {
        return;
    }
    if (min_bits < 0) {
        min_bits = 0;
    }
    k = lz_words(digest);
    if (k > 32) {
        k = 32;            /* levels[] has 33 slots, 0..32 */
    }
    for (int d = min_bits; d <= k; d++) {
        if (levels[d] == ANUBIS_PTX_NO_NONCE || (uint64_t)nonce < levels[d]) {
            levels[d] = (uint64_t)nonce;
        }
    }
}

int anubis_ptx_sweep(const uint32_t mid[8], uint32_t prefix_len, int use_le,
                     int min_bits, int top_bits, uint64_t max_nonce,
                     uint64_t levels[33], int *out_complete, double *out_ms) {
    int mode = 1;
    int check_bits = 1;
    uint64_t maxn;
    uint64_t base = 0;
    uint32_t chunk;
    double t0;
    int rc = 0;
    int overflow = 0;
    int use_opt;

    if (mid == NULL || levels == NULL) {
        return -1;
    }
    if (out_complete != NULL) {
        *out_complete = 0;
    }
    if (min_bits < 1) {
        min_bits = 1;
    }
    if (top_bits < min_bits || top_bits > 32) {
        top_bits = 32;
    }
    if (!ptx_init()) {
        return -1;
    }
    pthread_mutex_lock(&g_ptx.mu);
    t0 = ptx_now();

    maxn = max_nonce > 0xFFFFFFFFull ? 0xFFFFFFFFull : max_nonce;
    chunk = env_u32("ANUBIS_PTX_CHUNK", 1u << 22);
    if (chunk < 4096u) {
        chunk = 4096u;
    }
    if (chunk > (1u << 24)) {
        chunk = 1u << 24;
    }
    use_opt = (mode == 1 && g_ptx.have_opt);

    while (base <= maxn) {
        int launched = 0;
        uint32_t per;

        for (int d = 0; d < g_ptx.ndev; d++) {
            uint64_t dev_base = base + (uint64_t)d * (uint64_t)chunk;
            uint64_t remaining;
            uint32_t cnt;
            uint32_t dbase;
            uint32_t m[8];
            uint64_t resptr;
            unsigned blocks;
            void *args[18];
            uint32_t one = 1;

            if (dev_base > maxn) {
                break;
            }
            remaining = maxn - dev_base + 1;
            cnt = (uint32_t)(remaining < (uint64_t)chunk ? remaining : (uint64_t)chunk);
            if (cnt == 0) {
                break;
            }
            dbase = (uint32_t)dev_base;
            memcpy(m, mid, sizeof(m));
            resptr = (uint64_t)g_ptx.d_res[d];

            if (cuCtxSetCurrent(g_ptx.ctx[d]) != CUDA_SUCCESS ||
                cuMemsetD8(g_ptx.d_res[d], 0, sizeof(ptx_results)) != CUDA_SUCCESS) {
                rc = -1;
                goto done;
            }
            if (g_ptx.have_ev && g_ptx.ev0[d] != NULL) {
                (void)cuEventRecord(g_ptx.ev0[d], NULL);
            }

            args[0] = &m[0];  args[1] = &m[1];  args[2] = &m[2];  args[3] = &m[3];
            args[4] = &m[4];  args[5] = &m[5];  args[6] = &m[6];  args[7] = &m[7];
            args[8] = &prefix_len;
            args[9] = &mode;
            args[10] = &use_le;
            args[11] = &min_bits;
            args[12] = &check_bits;
            args[13] = &dbase;
            args[14] = &cnt;
            if (g_ptx.imad) {
                args[15] = &one;
                args[16] = &resptr;
            } else {
                args[15] = &resptr;
            }

            if (use_opt) {
                per = (uint32_t)g_ptx.block * (uint32_t)g_ptx.ilp;
                if (g_ptx.have_loop) {
                    per *= (uint32_t)g_ptx.loop;
                }
            } else {
                per = (uint32_t)g_ptx.block;
            }
            blocks = (cnt + per - 1u) / per;
            if (blocks == 0) {
                blocks = 1;
            }
            if (cuLaunchKernel(use_opt ? g_ptx.fn_opt[d] : g_ptx.fn_pow[d],
                               blocks, 1, 1, (unsigned)g_ptx.block, 1, 1,
                               0, NULL, args, NULL) != CUDA_SUCCESS) {
                rc = -1;
                goto done;
            }
            launched++;
        }
        if (launched == 0) {
            break;
        }

        for (int d = 0; d < launched; d++) {
            uint32_t hits;

            if (cuCtxSetCurrent(g_ptx.ctx[d]) != CUDA_SUCCESS ||
                cuCtxSynchronize() != CUDA_SUCCESS ||
                cuMemcpyDtoH(&g_ptx.h_res, g_ptx.d_res[d],
                             sizeof(ptx_results)) != CUDA_SUCCESS) {
                rc = -1;
                goto done;
            }
            /* count is the number of threads that claimed a slot, including
             * the ones past the eighth: more than eight means hits were
             * dropped and this launch cannot be trusted to be minimal. */
            if (g_ptx.h_res.count > PTX_RESULT_SLOTS) {
                overflow = 1;
            }
            hits = g_ptx.h_res.count;
            if (hits > PTX_RESULT_SLOTS) {
                hits = PTX_RESULT_SLOTS;
            }
            for (uint32_t s = 0; s < hits; s++) {
                anubis_ptx_levels_add(levels, min_bits,
                                      g_ptx.h_res.nonces[s],
                                      g_ptx.h_res.hashes[s]);
            }
        }

        if (overflow) {
            break;
        }
        if (levels[top_bits] != ANUBIS_PTX_NO_NONCE) {
            break;              /* the top level is answered: everything below it
                                 * was recorded on the way here */
        }
        base += (uint64_t)launched * (uint64_t)chunk;
    }

done:
    if (out_ms != NULL) {
        *out_ms = (ptx_now() - t0) * 1000.0;
    }
    if (out_complete != NULL) {
        *out_complete = (rc == 0 && !overflow) ? 1 : 0;
    }
    for (int d = 0; d < g_ptx.ndev; d++) {
        (void)cuCtxSetCurrent(g_ptx.ctx[d]);
    }
    pthread_mutex_unlock(&g_ptx.mu);
    return rc;
}

/* ------------------------------------------------------------------ *
 * Altcha SHA-384 / SHA-512
 *
 * One thread per counter. The device buffer holds the results block at 0,
 * the base bytes (salt || nonce) at 0x1000 and the prefix bytes at 0x2000,
 * so one cuMemcpyHtoD + one launch answers a range of counters.
 * ------------------------------------------------------------------ */

#define ALTCHA_RESULT_BYTES 592u    /* 16 + 8 * (4 + 4 + 64) */
#define ALTCHA_BASE_OFF     0x1000u
#define ALTCHA_PREFIX_OFF   0x2000u
#define ALTCHA_BUF_BYTES    0x3000u

static struct {
    int inited;
    int ok;                     /* at least one algorithm loaded on some GPU */
    CUmodule mod512[PTX_MAX_DEV];
    CUfunction fn512[PTX_MAX_DEV];
    int have512[PTX_MAX_DEV];
    CUmodule mod256[PTX_MAX_DEV];
    CUfunction fn256[PTX_MAX_DEV];
    int have256[PTX_MAX_DEV];
    CUdeviceptr dbuf[PTX_MAX_DEV];
    uint8_t hbuf[ALTCHA_BUF_BYTES];
} g_alt = { 0 };

static int altcha_load(CUmodule *mod, CUfunction *fn, int *have,
                       const char *name) {
    if (load_one(name, mod, "altcha_kernel", fn) != 0) {
        return -1;
    }
    *have = 1;
    return 0;
}

static int altcha_init(void) {
    if (g_alt.inited) {
        return g_alt.ok;
    }
    g_alt.inited = 1;
    if (!ptx_init()) {
        return 0;
    }
    for (int d = 0; d < g_ptx.ndev; d++) {
        CUdeviceptr buf = 0;
        if (cuCtxSetCurrent(g_ptx.ctx[d]) != CUDA_SUCCESS) {
            continue;
        }
        /* Each algorithm has its own kernel; one failing to load only takes
         * that algorithm off the GPU. */
        (void)altcha_load(&g_alt.mod512[d], &g_alt.fn512[d],
                          &g_alt.have512[d], "altcha_sha512.ptx");
        (void)altcha_load(&g_alt.mod256[d], &g_alt.fn256[d],
                          &g_alt.have256[d], "altcha_sha256.ptx");
        if (!g_alt.have512[d] && !g_alt.have256[d]) {
            continue;
        }
        if (cuMemAlloc_v2(&buf, ALTCHA_BUF_BYTES) != CUDA_SUCCESS) {
            if (g_alt.have512[d]) { cuModuleUnload(g_alt.mod512[d]); }
            if (g_alt.have256[d]) { cuModuleUnload(g_alt.mod256[d]); }
            g_alt.have512[d] = g_alt.have256[d] = 0;
            continue;
        }
        g_alt.dbuf[d] = buf;
        g_alt.ok = 1;
    }
    return g_alt.ok;
}

int anubis_ptx_altcha_available(void) {
    return altcha_init() ? 1 : 0;
}

/*
 * Returns 0 on a hit (the core re-derives the key before accepting it), 1 if
 * the counter range or the budget ran out, -1 on backend failure.
 *
 * `start`/`count` are the counters to try. The v3 wire format counts in a
 * u32, so anything past 2^32-1 is clamped, like the CPU path.
 */
int anubis_ptx_altcha_solve(const uint8_t *base, uint32_t base_len,
                            int algorithm, uint32_t cost, uint32_t key_len,
                            const uint8_t *prefix, uint32_t prefix_len,
                            int prefix_nibble, uint64_t start,
                            uint64_t count, double budget_ms,
                            uint64_t *out_counter, char out_hex[129],
                            double *out_ms) {
    double t0;
    uint64_t done = 0;
    uint64_t chunk = 0;
    int rc = 1;

    if (base == NULL || out_counter == NULL || out_hex == NULL) {
        return -1;
    }
    /* The kernel's local message area is 640 bytes, which fits the largest
     * base the CPU path accepts (512 bytes of salt || nonce) padded to five
     * 128-byte blocks; anything past that would write past it. */
    if (base_len > 512u || prefix_len > 64u ||
        key_len > 64u || prefix_len > key_len) {
        return -1;
    }
    if (!altcha_init()) {
        return -1;
    }
    chunk = env_u32("ANUBIS_PTX_ALTCHA_CHUNK", 1u << 20);
    if (chunk < 1024u) {
        chunk = 1024u;
    }
    if (chunk > (1u << 24)) {
        chunk = 1u << 24;
    }

    t0 = ptx_now();
    pthread_mutex_lock(&g_ptx.mu);

    while (done < count) {
        uint64_t first = start + done;
        uint64_t remaining = count - done;
        uint32_t total;
        uint32_t per;
        int found = 0;
        int launched = 0;

        if (first > 0xffffffffull) {
            break;
        }
        if (remaining > 0x100000000ull - first) {
            remaining = 0x100000000ull - first;
        }
        total = (uint32_t)(remaining < chunk ? remaining : chunk);
        if (total == 0) {
            break;
        }
        per = (uint32_t)((total + (uint32_t)g_ptx.ndev - 1) /
                         (uint32_t)g_ptx.ndev);
        if (per == 0) {
            per = 1;
        }

        for (int d = 0; d < g_ptx.ndev; d++) {
            uint64_t dev_off = (uint64_t)d * (uint64_t)per;
            uint32_t dnum;
            uint32_t dbase;
            unsigned blocks;
            void *args[11];
            uint64_t resptr, baseptr, prefixptr;
            uint32_t fan, nib, blen = base_len, plen = prefix_len;
            CUfunction fn;

            if (algorithm == 256) {
                if (!g_alt.have256[d]) continue;
                fn = g_alt.fn256[d];
                fan = 0;
            } else {
                if (!g_alt.have512[d]) continue;
                fn = g_alt.fn512[d];
                fan = (uint32_t)(algorithm == 384 ? 1 : 0);
            }
            if (dev_off >= total) {
                break;
            }
            dnum = (uint32_t)((total - dev_off) < per ? (total - dev_off)
                                                      : per);
            dbase = (uint32_t)(first + dev_off);

            if (cuCtxSetCurrent(g_ptx.ctx[d]) != CUDA_SUCCESS ||
                cuMemsetD8_v2(g_alt.dbuf[d], 0, ALTCHA_RESULT_BYTES) !=
                    CUDA_SUCCESS) {
                rc = -1;
                goto done;
            }
            memset(g_alt.hbuf, 0, sizeof(g_alt.hbuf));
            memcpy(g_alt.hbuf + ALTCHA_BASE_OFF, base, base_len);
            if (prefix_len > 0) {
                memcpy(g_alt.hbuf + ALTCHA_PREFIX_OFF, prefix, prefix_len);
            }
            if (cuMemcpyHtoD_v2(g_alt.dbuf[d], g_alt.hbuf,
                                ALTCHA_BUF_BYTES) != CUDA_SUCCESS) {
                rc = -1;
                goto done;
            }

            resptr = (uint64_t)g_alt.dbuf[d];
            baseptr = (uint64_t)g_alt.dbuf[d] + ALTCHA_BASE_OFF;
            prefixptr = (uint64_t)g_alt.dbuf[d] + ALTCHA_PREFIX_OFF;
            nib = prefix_nibble >= 0 ? (uint32_t)prefix_nibble : 16u;

            args[0] = &baseptr;
            args[1] = &blen;
            args[2] = &fan;
            args[3] = &cost;
            args[4] = &key_len;
            args[5] = &prefixptr;
            args[6] = &plen;
            args[7] = &nib;
            args[8] = &dbase;
            args[9] = &dnum;
            args[10] = &resptr;

            blocks = (dnum + (uint32_t)g_ptx.block - 1u) /
                     (uint32_t)g_ptx.block;
            if (blocks == 0) {
                blocks = 1;
            }
            if (cuLaunchKernel(fn, blocks, 1, 1,
                               (unsigned)g_ptx.block, 1, 1, 0, NULL, args,
                               NULL) != CUDA_SUCCESS) {
                rc = -1;
                goto done;
            }
            launched++;
        }
        if (launched == 0) {
            break;
        }

        for (int d = 0; d < launched; d++) {
            uint32_t hits;
            if (cuCtxSetCurrent(g_ptx.ctx[d]) != CUDA_SUCCESS ||
                cuCtxSynchronize() != CUDA_SUCCESS ||
                cuMemcpyDtoH_v2(g_alt.hbuf, g_alt.dbuf[d],
                                ALTCHA_RESULT_BYTES) != CUDA_SUCCESS) {
                rc = -1;
                goto done;
            }
            hits = (uint32_t)g_alt.hbuf[0] | ((uint32_t)g_alt.hbuf[1] << 8) |
                   ((uint32_t)g_alt.hbuf[2] << 16) |
                   ((uint32_t)g_alt.hbuf[3] << 24);
            if (hits > 8u) {
                hits = 8u;
            }
            for (uint32_t h = 0; h < hits; h++) {
                static const char hexd[] = "0123456789abcdef";
                const uint8_t *hit = g_alt.hbuf + 16u + (size_t)h * 72u;
                uint32_t counter = (uint32_t)hit[0] |
                                   ((uint32_t)hit[1] << 8) |
                                   ((uint32_t)hit[2] << 16) |
                                   ((uint32_t)hit[3] << 24);
                for (uint32_t k = 0; k < key_len; k++) {
                    out_hex[2 * k] = hexd[hit[8 + k] >> 4];
                    out_hex[2 * k + 1] = hexd[hit[8 + k] & 0x0f];
                }
                out_hex[2 * key_len] = '\0';
                *out_counter = counter;
                found = 1;
                break;
            }
            if (found) {
                break;
            }
        }

        if (found) {
            rc = 0;
            goto done;
        }

        done += (uint64_t)total;
        if (budget_ms > 0.0 &&
            (ptx_now() - t0) * 1000.0 > budget_ms) {
            rc = 1;
            goto done;
        }
    }

done:
    if (out_ms != NULL) {
        *out_ms = (ptx_now() - t0) * 1000.0;
    }
    for (int d = 0; d < g_ptx.ndev; d++) {
        (void)cuCtxSetCurrent(g_ptx.ctx[d]);
    }
    pthread_mutex_unlock(&g_ptx.mu);
    return rc;
}

/* ------------------------------------------------------------------ *
 * HashX
 * ------------------------------------------------------------------ */

/* Upload the program for every device. Returns 0 on success. */
int anubis_ptx_hashx_set_program(const uint64_t keys[4], const uint32_t *prog,
                                 uint32_t instructions) {
    if (keys == NULL || prog == NULL || instructions == 0 ||
        instructions > PTX_MAX_INSTR) {
        return -1;
    }
    /* The JIT kernel bakes the program in and ignores the uploaded copy, so
     * this must work whether or not hashx_interp.cubin was loadable. */
    if (!ptx_init()) {
        return -1;
    }
    pthread_mutex_lock(&g_ptx.mu);
    for (int d = 0; d < g_ptx.ndev; d++) {
        if (cuCtxSetCurrent(g_ptx.ctx[d]) != CUDA_SUCCESS) {
            pthread_mutex_unlock(&g_ptx.mu);
            return -1;
        }
        if (g_ptx.d_prog[d] != 0 &&
            cuMemcpyHtoD(g_ptx.d_prog[d], prog,
                         (size_t)instructions * 16u) != CUDA_SUCCESS) {
            pthread_mutex_unlock(&g_ptx.mu);
            return -1;
        }
    }
    memcpy(g_ptx.hx_keys, keys, sizeof(g_ptx.hx_keys));
    g_ptx.hx_code_size = instructions;
    pthread_mutex_unlock(&g_ptx.mu);
    return 0;
}

/*
 * Load generated PTX. The per-challenge HashX kernel is the only module this
 * library compiles at run time, and on a Tesla T4 the driver JIT of a 36 KB
 * module is ~0.26 s -- several times the scan it feeds at low difficulty.
 *
 * ANUBIS_PTX_JIT_FAST=1 asks the driver to trade code quality for compile
 * time (CU_JIT_FAST_COMPILE, CU_JIT_OPTIMIZATION_LEVEL). It is off by
 * default: the throughput it gives up has not been measured on a T4 yet, and
 * a faster JIT that produces a slower kernel is not a win. Set it, then
 * compare bench_ptx rows with and without it.
 */
static CUresult module_load_jit(CUmodule *mod, const char *ptx) {
#if defined(ANUBIS_DLOPEN_CUDA) && !defined(ANUBIS_NV_DIRECT)
    const char *fast = getenv("ANUBIS_PTX_JIT_FAST");

    if (fast != NULL && *fast != '\0' && *fast != '0' &&
        p_cuModuleLoadDataEx != NULL) {
        const char *lvl = getenv("ANUBIS_PTX_JIT_OPT");
        CUjit_option opts[2];
        void *vals[2];
        unsigned int n = 0;

        opts[n] = CU_JIT_FAST_COMPILE;
        vals[n] = (void *)(uintptr_t)1u;
        n++;
        if (lvl != NULL && *lvl != '\0') {
            opts[n] = CU_JIT_OPTIMIZATION_LEVEL;
            vals[n] = (void *)(uintptr_t)strtoul(lvl, NULL, 10);
            n++;
        }
        return cuModuleLoadDataEx(mod, ptx, n, opts, vals);
    }
#endif
    return cuModuleLoadData(mod, ptx);
}

/*
 * Replace the HashX interpreter with a program-specialized kernel. `ptx` is
 * the text produced by gen_hashx_ptx_jit.py; the driver JITs it on load, so
 * no ptxas is needed at run time. The entry point and ABI are the same as
 * hashx_interp.cubin, so anubis_ptx_hashx_solve() drives either unchanged.
 *
 * Call anubis_ptx_hashx_set_program() first (for the keys and code size).
 * Returns 0 on success. On failure the previous kernel stays in place.
 */
int anubis_ptx_hashx_load_ptx(const char *ptx) {
    if (ptx == NULL || ptx[0] == '\0') {
        return -1;
    }
    if (!ptx_init()) {
        return -1;
    }
    pthread_mutex_lock(&g_ptx.mu);
    for (int d = 0; d < g_ptx.ndev; d++) {
        CUmodule mod = NULL;
        CUfunction fn = NULL;
        if (cuCtxSetCurrent(g_ptx.ctx[d]) != CUDA_SUCCESS ||
            module_load_jit(&mod, ptx) != CUDA_SUCCESS ||
            cuModuleGetFunction(&fn, mod, "hashx_kernel") != CUDA_SUCCESS) {
            snprintf(g_ptx.reason, sizeof(g_ptx.reason),
                     "device %d: driver rejected the HashX JIT PTX", d);
            if (mod != NULL) {
                cuModuleUnload(mod);
            }
            pthread_mutex_unlock(&g_ptx.mu);
            return -1;
        }
        if (g_ptx.mod_hx[d] != NULL) {
            cuModuleUnload(g_ptx.mod_hx[d]);
        }
        g_ptx.mod_hx[d] = mod;
        g_ptx.fn_hx[d] = fn;
        g_ptx.have_hx = 1;
        g_ptx.hx_jit = 1;
        g_ptx.hx_sass = 0;
    }
    pthread_mutex_unlock(&g_ptx.mu);
    return 0;
}

/*
 * Replace the HashX kernel with a cubin emitted directly in SASS (SM75).
 * The cubin uses the same hashx_kernel ABI as the PTX interpreter and JIT,
 * so anubis_ptx_hashx_solve() drives all three unchanged.  This path never
 * invokes ptxas or the driver PTX compiler.
 *
 * Returns 0 on success.  On failure the previous kernel stays in place.
 */
int anubis_ptx_hashx_load_cubin(const void *cubin, size_t len) {
    if (cubin == NULL || len == 0u) {
        return -1;
    }
    if (!ptx_init()) {
        return -1;
    }
    pthread_mutex_lock(&g_ptx.mu);
    for (int d = 0; d < g_ptx.ndev; d++) {
        CUmodule mod = NULL;
        CUfunction fn = NULL;

        if (cuCtxSetCurrent(g_ptx.ctx[d]) != CUDA_SUCCESS ||
            cuModuleLoadData(&mod, cubin) != CUDA_SUCCESS ||
            cuModuleGetFunction(&fn, mod, "hashx_kernel") != CUDA_SUCCESS) {
            snprintf(g_ptx.reason, sizeof(g_ptx.reason),
                     "device %d: driver rejected the SASS HashX cubin", d);
            if (mod != NULL) {
                cuModuleUnload(mod);
            }
            pthread_mutex_unlock(&g_ptx.mu);
            return -1;
        }
        if (g_ptx.mod_hx[d] != NULL) {
            cuModuleUnload(g_ptx.mod_hx[d]);
        }
        g_ptx.mod_hx[d] = mod;
        g_ptx.fn_hx[d] = fn;
        g_ptx.have_hx = 1;
        g_ptx.hx_jit = 1;
        g_ptx.hx_sass = 1;
    }
    pthread_mutex_unlock(&g_ptx.mu);
    return 0;
}

const char *anubis_ptx_hashx_jit_info(void) {
    if (!ptx_init()) {
        return "PTX HashX JIT unavailable (no CUDA device)";
    }
    if (g_ptx.hx_sass) {
        return "HashX SASS JIT (program-specialized, direct SM75 cubin)";
    }
    return g_ptx.hx_jit
        ? "HashX PTX JIT (program-specialized, driver-JITed)"
        : "HashX PTX interpreter (hashx_interp.cubin)";
}

/* Undo anubis_ptx_hashx_load_ptx(): put the interpreter back. Used by the
 * benchmark harness to measure both kernels one after the other, and as a
 * clean fallback when a generated kernel is rejected. */
int anubis_ptx_hashx_use_interpreter(void) {
    if (!ptx_init()) {
        return -1;
    }
    pthread_mutex_lock(&g_ptx.mu);
    for (int d = 0; d < g_ptx.ndev; d++) {
        CUmodule mod = NULL;
        CUfunction fn = NULL;

        if (cuCtxSetCurrent(g_ptx.ctx[d]) != CUDA_SUCCESS ||
            load_one("hashx_interp.cubin", &mod, "hashx_kernel", &fn) != 0) {
            pthread_mutex_unlock(&g_ptx.mu);
            return -1;
        }
        if (g_ptx.mod_hx[d] != NULL) {
            cuModuleUnload(g_ptx.mod_hx[d]);
        }
        g_ptx.mod_hx[d] = mod;
        g_ptx.fn_hx[d] = fn;
        g_ptx.have_hx = 1;
        g_ptx.hx_jit = 0;
        g_ptx.hx_sass = 0;
    }
    pthread_mutex_unlock(&g_ptx.mu);
    return 0;
}

/* --------------------------------------------------- detachable modules */

struct ptx_hx_module {
    int ndev;
    int sass;
    CUmodule mod[PTX_MAX_DEV];
    CUfunction fn[PTX_MAX_DEV];
};

ptx_hx_module *anubis_ptx_hashx_detach(void) {
    ptx_hx_module *h;

    if (!ptx_init()) {
        return NULL;
    }
    pthread_mutex_lock(&g_ptx.mu);
    if (!g_ptx.hx_jit) {
        pthread_mutex_unlock(&g_ptx.mu);
        return NULL;
    }
    h = (ptx_hx_module *)calloc(1, sizeof *h);
    if (h == NULL) {
        pthread_mutex_unlock(&g_ptx.mu);
        return NULL;
    }
    h->ndev = g_ptx.ndev;
    h->sass = g_ptx.hx_sass;
    for (int d = 0; d < g_ptx.ndev; d++) {
        h->mod[d] = g_ptx.mod_hx[d];
        h->fn[d] = g_ptx.fn_hx[d];
        g_ptx.mod_hx[d] = NULL;
        g_ptx.fn_hx[d] = NULL;
    }
    g_ptx.hx_jit = 0;
    g_ptx.hx_sass = 0;
    pthread_mutex_unlock(&g_ptx.mu);
    return h;
}

int anubis_ptx_hashx_attach(ptx_hx_module *h) {
    if (h == NULL || h->ndev <= 0 || h->ndev > PTX_MAX_DEV || !ptx_init()) {
        anubis_ptx_hashx_free_module(h);
        return -1;
    }
    pthread_mutex_lock(&g_ptx.mu);
    if (h->ndev != g_ptx.ndev) {
        pthread_mutex_unlock(&g_ptx.mu);
        anubis_ptx_hashx_free_module(h);
        return -1;
    }
    for (int d = 0; d < g_ptx.ndev; d++) {
        if (g_ptx.mod_hx[d] != NULL) {
            cuModuleUnload(g_ptx.mod_hx[d]);
        }
        g_ptx.mod_hx[d] = h->mod[d];
        g_ptx.fn_hx[d] = h->fn[d];
        h->mod[d] = NULL;
    }
    g_ptx.have_hx = 1;
    g_ptx.hx_jit = 1;
    g_ptx.hx_sass = h->sass;
    pthread_mutex_unlock(&g_ptx.mu);
    free(h);
    return 0;
}

void anubis_ptx_hashx_free_module(ptx_hx_module *h) {
    if (h == NULL) {
        return;
    }
    if (ptx_init()) {
        pthread_mutex_lock(&g_ptx.mu);
        for (int d = 0; d < h->ndev && d < PTX_MAX_DEV; d++) {
            if (h->mod[d] != NULL) {
                cuModuleUnload(h->mod[d]);
            }
        }
        pthread_mutex_unlock(&g_ptx.mu);
    }
    free(h);
}

int anubis_ptx_hashx_available(void) {
    return ptx_init() && g_ptx.have_hx;
}

int anubis_ptx_hashx_sass_available(void) {
    return ptx_init() && g_ptx.sass_ok;
}

const char *anubis_ptx_hashx_info(void) {
    if (!anubis_ptx_hashx_available()) {
        return "PTX HashX unavailable (hashx_interp.cubin missing or no device)";
    }
    return g_ptx.info;
}

/*
 * Returns 0 on a hit (the caller re-verifies the digest), 1 if the range was
 * exhausted, -1 on backend failure.
 *
 * The kernel scans [start, max_nonce]. `difficulty` is in leading zero bits.
 */
int anubis_ptx_hashx_solve(int difficulty, uint64_t start,
                           uint64_t max_nonce,
                           uint32_t *out_nonce, char out_hex[65],
                           double *out_ms) {
    uint64_t base;
    uint64_t maxn;
    uint32_t chunk;
    double t0;
    int rc = 1;

    if (out_nonce == NULL || out_hex == NULL) {
        return -1;
    }
    if (!ptx_init() || !g_ptx.have_hx || g_ptx.hx_code_size == 0) {
        return -1;
    }
    pthread_mutex_lock(&g_ptx.mu);
    t0 = ptx_now();

    maxn = max_nonce > 0xFFFFFFFFull ? 0xFFFFFFFFull : max_nonce;
    base = start > maxn ? maxn : start;
    chunk = env_u32("ANUBIS_PTX_CHUNK", 1u << 22);
    if (chunk < 4096u) {
        chunk = 4096u;
    }
    if (chunk > (1u << 24)) {
        chunk = 1u << 24;
    }

    while (base <= maxn) {
        int launched = 0;
        int found = 0;
        uint32_t best_nonce = 0;
        uint32_t best_hash[8] = { 0 };

        for (int d = 0; d < g_ptx.ndev; d++) {
            uint64_t dev_base = base + (uint64_t)d * (uint64_t)chunk;
            uint64_t remaining;
            uint32_t cnt, dbase;
            uint64_t a_k0, a_k1, a_k2, a_k3, a_prog, a_res;
            uint32_t a_code, a_diff, a_base, a_cnt;
            unsigned blocks;
            void *args[10];

            if (dev_base > maxn) {
                break;
            }
            remaining = maxn - dev_base + 1;
            cnt = (uint32_t)(remaining < (uint64_t)chunk ? remaining
                                                         : (uint64_t)chunk);
            if (cnt == 0) {
                break;
            }
            dbase = (uint32_t)dev_base;
            a_k0 = g_ptx.hx_keys[0];
            a_k1 = g_ptx.hx_keys[1];
            a_k2 = g_ptx.hx_keys[2];
            a_k3 = g_ptx.hx_keys[3];
            a_prog = (uint64_t)g_ptx.d_prog[d];
            a_res = (uint64_t)g_ptx.d_res[d];
            a_code = g_ptx.hx_code_size;
            a_diff = (uint32_t)difficulty;
            a_base = dbase;
            a_cnt = cnt;

            if (cuCtxSetCurrent(g_ptx.ctx[d]) != CUDA_SUCCESS ||
                cuMemsetD8(g_ptx.d_res[d], 0, sizeof(ptx_results)) != CUDA_SUCCESS) {
                rc = -1;
                goto hx_done;
            }

            args[0] = &a_k0;
            args[1] = &a_k1;
            args[2] = &a_k2;
            args[3] = &a_k3;
            args[4] = &a_prog;
            args[5] = &a_code;
            args[6] = &a_diff;
            args[7] = &a_base;
            args[8] = &a_cnt;
            args[9] = &a_res;

            blocks = (cnt + (uint32_t)g_ptx.block - 1u) / (uint32_t)g_ptx.block;
            if (blocks == 0) {
                blocks = 1;
            }
            if (cuLaunchKernel(g_ptx.fn_hx[d], blocks, 1, 1, (unsigned)g_ptx.block, 1, 1,
                               0, NULL, args, NULL) != CUDA_SUCCESS) {
                rc = -1;
                goto hx_done;
            }
            launched++;
        }
        if (launched == 0) {
            break;
        }

        for (int d = 0; d < launched; d++) {
            if (cuCtxSetCurrent(g_ptx.ctx[d]) != CUDA_SUCCESS ||
                cuCtxSynchronize() != CUDA_SUCCESS ||
                cuMemcpyDtoH(&g_ptx.h_res, g_ptx.d_res[d],
                             sizeof(ptx_results)) != CUDA_SUCCESS) {
                rc = -1;
                goto hx_done;
            }
            /* Hits are stored by whichever thread claimed a slot first, not
             * in nonce order, so pick the smallest of the eight. */
            {
                uint32_t hits = g_ptx.h_res.count;
                if (hits > PTX_RESULT_SLOTS) {
                    hits = PTX_RESULT_SLOTS;
                }
                for (uint32_t s = 0; s < hits; s++) {
                    uint32_t n = g_ptx.h_res.nonces[s];
                    if (!found || n < best_nonce) {
                        found = 1;
                        best_nonce = n;
                        memcpy(best_hash, g_ptx.h_res.hashes[s],
                               sizeof(best_hash));
                    }
                }
            }
        }

        if (found) {
            hex_from_words(best_hash, out_hex);
            *out_nonce = best_nonce;
            rc = 0;
            goto hx_done;
        }

        base += (uint64_t)launched * (uint64_t)chunk;
    }
    rc = 1;

hx_done:
    if (out_ms != NULL) {
        *out_ms = (ptx_now() - t0) * 1000.0;
    }
    for (int d = 0; d < g_ptx.ndev; d++) {
        (void)cuCtxSetCurrent(g_ptx.ctx[d]);
    }
    pthread_mutex_unlock(&g_ptx.mu);
    return rc;
}

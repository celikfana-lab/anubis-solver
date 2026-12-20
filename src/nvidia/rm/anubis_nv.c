/* SPDX-License-Identifier: MIT
 * anubis_nv.c — CUDA driver-API subset implemented with libmc on Turing.
 *
 * No libcuda: memory, copies and kernels go straight through the RM/UVM
 * ioctls wrapped by src/nvidia/rm/mc.  Cubins are parsed and launched by
 * mc_kernel_load/mc_kernel_launch; PTX JIT is intentionally unsupported
 * (the project ships precompiled sm_75 cubins and a direct SASS emitter).
 */
#define _GNU_SOURCE
#include <elf.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "anubis_nv.h"
#include "mc/include/mc/mc.h"
#include "mc/include/mc/mc_experimental.h"

#define NV_ERR 1

typedef struct nv_func {
    char name[128];
    mc_kernel_t *k;
    struct nv_func *next;
} nv_func_t;

typedef struct nv_module {
    unsigned char *image;
    size_t len;
    nv_func_t *funcs;
    struct nv_module *next;
} nv_module_t;

typedef struct nv_event {
    struct timespec t;
} nv_event_t;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_state;              /* 0 untouched, 1 ready, -1 failed */
static mc_ctx_t *g_ctx;
static void *g_bounce;
static size_t g_bounce_size;
static int nv_init_locked(void)
{
    mc_init_params_t p;
    if (g_state == 1) return 0;
    if (g_state < 0) return NV_ERR;
    memset(&p, 0, sizeof(p));
    p.features = MC_FEATURES_ALL;
    p.device = 0;
    if (mc_init_ex(&g_ctx, &p) != MC_OK || g_ctx == NULL) {
        g_ctx = NULL;
        g_state = -1;
        return NV_ERR;
    }
    g_state = 1;
    return 0;
}

static int ensure_bounce_locked(size_t n)
{
    void *b;
    if (n == 0) n = 1;
    if (g_bounce != NULL && g_bounce_size >= n) return 0;
    if (g_bounce != NULL) {
        mc_free(g_ctx, g_bounce);
        g_bounce = NULL;
        g_bounce_size = 0;
    }
    b = mc_malloc_host(g_ctx, n, MC_VAS_UVM);
    if (b == NULL) return NV_ERR;
    g_bounce = b;
    g_bounce_size = n;
    return 0;
}

static void flush_range(void *p, size_t n)
{
    uint8_t *b = (uint8_t *)p;
    size_t i;
    for (i = 0; i < n; i += 64)
        __builtin_ia32_clflush(b + i);
    __builtin_ia32_mfence();
}

static size_t elf_image_size(const unsigned char *img)
{
    const Elf64_Ehdr *eh;
    uint64_t end = sizeof(Elf64_Ehdr);
    uint64_t i;
    if (img == NULL || memcmp(img, ELFMAG, SELFMAG) != 0 ||
        img[EI_CLASS] != ELFCLASS64 || img[EI_DATA] != ELFDATA2LSB)
        return 0;
    eh = (const Elf64_Ehdr *)img;
    if (eh->e_phoff && eh->e_phnum && eh->e_phentsize == sizeof(Elf64_Phdr)) {
        const Elf64_Phdr *ph = (const Elf64_Phdr *)(img + eh->e_phoff);
        for (i = 0; i < eh->e_phnum; i++) {
            uint64_t e = ph[i].p_offset + ph[i].p_filesz;
            if (e > end) end = e;
        }
    }
    if (eh->e_shoff && eh->e_shnum && eh->e_shentsize == sizeof(Elf64_Shdr)) {
        const Elf64_Shdr *sh = (const Elf64_Shdr *)(img + eh->e_shoff);
        uint64_t se = eh->e_shoff + (uint64_t)eh->e_shnum * sizeof(Elf64_Shdr);
        if (se > end) end = se;
        for (i = 0; i < eh->e_shnum; i++) {
            uint64_t e = sh[i].sh_offset + sh[i].sh_size;
            if (e > end) end = e;
        }
    }
    return (size_t)end;
}

static nv_func_t *find_func_locked(nv_module_t *m, const char *name)
{
    nv_func_t *f;
    for (f = m->funcs; f != NULL; f = f->next)
        if (strcmp(f->name, name) == 0) return f;
    return NULL;
}

CUresult anubis_nv_cuInit(unsigned int flags)
{
    CUresult r;
    (void)flags;
    pthread_mutex_lock(&g_lock);
    r = nv_init_locked() ? NV_ERR : CUDA_SUCCESS;
    pthread_mutex_unlock(&g_lock);
    return r;
}

int anubis_nv_ready(void) { return g_state == 1; }

CUresult anubis_nv_cuDeviceGetCount(int *count)
{
    if (count == NULL) return NV_ERR;
    *count = (g_state == 1) ? 1 : 0;
    return CUDA_SUCCESS;
}

CUresult anubis_nv_cuDeviceGet(CUdevice *device, int ordinal)
{
    if (device == NULL || ordinal != 0 || g_state != 1) return NV_ERR;
    *device = 0;
    return CUDA_SUCCESS;
}

CUresult anubis_nv_cuDeviceGetName(char *name, int len, CUdevice dev)
{
    (void)dev;
    if (name == NULL || len <= 0) return NV_ERR;
    snprintf(name, (size_t)len, "NVIDIA Turing (direct RM)");
    return CUDA_SUCCESS;
}

CUresult anubis_nv_cuDeviceGetAttribute(int *pi, int attrib, CUdevice dev)
{
    (void)dev;
    if (pi == NULL) return NV_ERR;
    switch (attrib) {
    case CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR: *pi = 7; break;
    case CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR: *pi = 5; break;
    default: *pi = 0; break;
    }
    return CUDA_SUCCESS;
}

CUresult anubis_nv_cuDevicePrimaryCtxRetain(CUcontext *pctx, CUdevice dev)
{
    (void)dev;
    if (pctx == NULL) return NV_ERR;
    pthread_mutex_lock(&g_lock);
    if (nv_init_locked()) { pthread_mutex_unlock(&g_lock); return NV_ERR; }
    *pctx = (CUcontext)(void *)&g_ctx;
    pthread_mutex_unlock(&g_lock);
    return CUDA_SUCCESS;
}

CUresult anubis_nv_cuCtxSetCurrent(CUcontext ctx)
{
    if (ctx == NULL || g_state != 1) return NV_ERR;
    return CUDA_SUCCESS;
}

CUresult anubis_nv_cuCtxSynchronize(void)
{
    return (g_state == 1) ? CUDA_SUCCESS : NV_ERR;
}

CUresult anubis_nv_cuMemAlloc_v2(CUdeviceptr *dptr, size_t bytesize)
{
    void *p;
    if (dptr == NULL || bytesize == 0) return NV_ERR;
    pthread_mutex_lock(&g_lock);
    if (nv_init_locked()) { pthread_mutex_unlock(&g_lock); return NV_ERR; }
    p = mc_malloc_device(g_ctx, bytesize, MC_VAS_UVM);
    pthread_mutex_unlock(&g_lock);
    if (p == NULL) return NV_ERR;
    *dptr = (CUdeviceptr)(uintptr_t)p;
    return CUDA_SUCCESS;
}

CUresult anubis_nv_cuMemFree_v2(CUdeviceptr dptr)
{
    if (dptr == 0) return CUDA_SUCCESS;
    pthread_mutex_lock(&g_lock);
    if (g_state == 1) mc_free(g_ctx, (void *)(uintptr_t)dptr);
    pthread_mutex_unlock(&g_lock);
    return CUDA_SUCCESS;
}

CUresult anubis_nv_cuMemcpyHtoD_v2(CUdeviceptr dstDevice, const void *srcHost,
                                   size_t ByteCount)
{
    mc_status_t rc;
    if (ByteCount == 0) return CUDA_SUCCESS;
    if (srcHost == NULL) return NV_ERR;
    pthread_mutex_lock(&g_lock);
    if (nv_init_locked() || ensure_bounce_locked(ByteCount)) {
        pthread_mutex_unlock(&g_lock);
        return NV_ERR;
    }
    memcpy(g_bounce, srcHost, ByteCount);
    flush_range(g_bounce, ByteCount);
    rc = mc_memcpy(g_ctx, (void *)(uintptr_t)dstDevice, g_bounce, ByteCount,
                   MC_XFER_HOST);
    pthread_mutex_unlock(&g_lock);
    return rc == MC_OK ? CUDA_SUCCESS : NV_ERR;
}

CUresult anubis_nv_cuMemcpyDtoH_v2(void *dstHost, CUdeviceptr srcDevice,
                                   size_t ByteCount)
{
    mc_status_t rc;
    if (ByteCount == 0) return CUDA_SUCCESS;
    if (dstHost == NULL) return NV_ERR;
    pthread_mutex_lock(&g_lock);
    if (nv_init_locked() || ensure_bounce_locked(ByteCount)) {
        pthread_mutex_unlock(&g_lock);
        return NV_ERR;
    }
    flush_range(g_bounce, ByteCount);
    rc = mc_memcpy(g_ctx, g_bounce, (void *)(uintptr_t)srcDevice, ByteCount,
                   MC_XFER_HOST);
    if (rc == MC_OK) {
        flush_range(g_bounce, ByteCount);
        memcpy(dstHost, g_bounce, ByteCount);
    }
    pthread_mutex_unlock(&g_lock);
    return rc == MC_OK ? CUDA_SUCCESS : NV_ERR;
}

CUresult anubis_nv_cuMemsetD8_v2(CUdeviceptr dstDevice, unsigned char uc,
                                 size_t N)
{
    mc_status_t rc;
    if (N == 0) return CUDA_SUCCESS;
    pthread_mutex_lock(&g_lock);
    if (nv_init_locked() || ensure_bounce_locked(N)) {
        pthread_mutex_unlock(&g_lock);
        return NV_ERR;
    }
    memset(g_bounce, uc, N);
    flush_range(g_bounce, N);
    rc = mc_memcpy(g_ctx, (void *)(uintptr_t)dstDevice, g_bounce, N,
                   MC_XFER_HOST);
    pthread_mutex_unlock(&g_lock);
    return rc == MC_OK ? CUDA_SUCCESS : NV_ERR;
}

CUresult anubis_nv_cuModuleLoadData(CUmodule *module, const void *image)
{
    nv_module_t *m;
    size_t len;
    const unsigned char *img = (const unsigned char *)image;
    if (module == NULL || img == NULL) return NV_ERR;
    len = elf_image_size(img);
    if (len == 0) return NV_ERR; /* PTX text is not accepted by the direct path */
    pthread_mutex_lock(&g_lock);
    if (nv_init_locked()) { pthread_mutex_unlock(&g_lock); return NV_ERR; }
    m = calloc(1, sizeof(*m));
    if (m == NULL) { pthread_mutex_unlock(&g_lock); return NV_ERR; }
    m->image = malloc(len);
    if (m->image == NULL) { free(m); pthread_mutex_unlock(&g_lock); return NV_ERR; }
    memcpy(m->image, img, len);
    m->len = len;
    pthread_mutex_unlock(&g_lock);
    *module = (CUmodule)m;
    return CUDA_SUCCESS;
}

CUresult anubis_nv_cuModuleLoadDataEx(CUmodule *module, const void *image,
                                      unsigned int numOptions,
                                      CUjit_option *options,
                                      void **optionValues)
{
    (void)numOptions; (void)options; (void)optionValues;
    return anubis_nv_cuModuleLoadData(module, image);
}

CUresult anubis_nv_cuModuleGetFunction(CUfunction *hfunc, CUmodule hmod,
                                       const char *name)
{
    nv_module_t *m = (nv_module_t *)hmod;
    nv_func_t *f;
    mc_kernel_t *k = NULL;
    if (hfunc == NULL || m == NULL || name == NULL) return NV_ERR;
    pthread_mutex_lock(&g_lock);
    if (nv_init_locked()) { pthread_mutex_unlock(&g_lock); return NV_ERR; }
    f = find_func_locked(m, name);
    if (f == NULL) {
        if (mc_kernel_load(g_ctx, m->image, m->len, name, &k) != MC_OK ||
            k == NULL) {
            pthread_mutex_unlock(&g_lock);
            return NV_ERR;
        }
        f = calloc(1, sizeof(*f));
        if (f == NULL) {
            mc_kernel_unload(g_ctx, k);
            pthread_mutex_unlock(&g_lock);
            return NV_ERR;
        }
        snprintf(f->name, sizeof(f->name), "%s", name);
        f->k = k;
        f->next = m->funcs;
        m->funcs = f;
    }
    pthread_mutex_unlock(&g_lock);
    *hfunc = (CUfunction)f;
    return CUDA_SUCCESS;
}

CUresult anubis_nv_cuModuleUnload(CUmodule hmod)
{
    nv_module_t *m = (nv_module_t *)hmod;
    nv_func_t *f, *next;
    if (m == NULL) return CUDA_SUCCESS;
    pthread_mutex_lock(&g_lock);
    for (f = m->funcs; f != NULL; f = next) {
        next = f->next;
        if (g_state == 1) mc_kernel_unload(g_ctx, f->k);
        free(f);
    }
    free(m->image);
    free(m);
    pthread_mutex_unlock(&g_lock);
    return CUDA_SUCCESS;
}

CUresult anubis_nv_cuLaunchKernel(CUfunction f,
                                  unsigned int gridDimX, unsigned int gridDimY,
                                  unsigned int gridDimZ, unsigned int blockDimX,
                                  unsigned int blockDimY, unsigned int blockDimZ,
                                  unsigned int sharedMemBytes, void *hStream,
                                  void **kernelParams, void **extra)
{
    nv_func_t *fn = (nv_func_t *)f;
    mc_status_t rc;
    (void)hStream; (void)extra;
    if (fn == NULL || fn->k == NULL) return NV_ERR;
    pthread_mutex_lock(&g_lock);
    if (nv_init_locked()) { pthread_mutex_unlock(&g_lock); return NV_ERR; }
    rc = mc_kernel_launch(g_ctx, fn->k, gridDimX, gridDimY, gridDimZ,
                          blockDimX, blockDimY, blockDimZ, sharedMemBytes,
                          kernelParams);
    pthread_mutex_unlock(&g_lock);
    return rc == MC_OK ? CUDA_SUCCESS : NV_ERR;
}

CUresult anubis_nv_cuEventCreate(CUevent *phEvent, unsigned int Flags)
{
    nv_event_t *e;
    (void)Flags;
    if (phEvent == NULL) return NV_ERR;
    e = calloc(1, sizeof(*e));
    if (e == NULL) return NV_ERR;
    *phEvent = (CUevent)e;
    return CUDA_SUCCESS;
}

CUresult anubis_nv_cuEventRecord(CUevent hEvent, CUstream hStream)
{
    nv_event_t *e = (nv_event_t *)hEvent;
    (void)hStream;
    if (e == NULL) return NV_ERR;
    clock_gettime(CLOCK_MONOTONIC, &e->t);
    return CUDA_SUCCESS;
}

CUresult anubis_nv_cuEventSynchronize(CUevent hEvent)
{
    (void)hEvent;
    return CUDA_SUCCESS;
}

CUresult anubis_nv_cuEventElapsedTime(float *pMilliseconds, CUevent hStart,
                                      CUevent hEnd)
{
    nv_event_t *a = (nv_event_t *)hStart, *b = (nv_event_t *)hEnd;
    if (pMilliseconds == NULL || a == NULL || b == NULL) return NV_ERR;
    {
        int64_t ns = (int64_t)(b->t.tv_sec - a->t.tv_sec) * 1000000000ll
                   + (int64_t)(b->t.tv_nsec - a->t.tv_nsec);
        *pMilliseconds = (float)ns / 1000000.0f;
    }
    return CUDA_SUCCESS;
}

CUresult anubis_nv_cuEventDestroy_v2(CUevent hEvent)
{
    free(hEvent);
    return CUDA_SUCCESS;
}

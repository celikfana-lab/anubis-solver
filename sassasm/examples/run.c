/*
 * run.c - minimal host example for HASS cubins, using the CUDA Driver API
 * through dlopen so no CUDA headers are required to compile it.
 *
 * Build:  cc -O2 -Wall examples/run.c -ldl -o run_example
 * Run:    ./run_example examples/hello.cubin hello_kernel
 *         ./run_example examples/one_plus_one.cubin one_plus_one
 */
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef int CUresult;
typedef int CUdevice;
typedef void *CUcontext;
typedef void *CUmodule;
typedef void *CUfunction;
typedef void *CUstream;
typedef unsigned long long CUdeviceptr;

static void *lib;
static void *need(const char *name) {
    void *p = dlsym(lib, name);
    if (!p) fprintf(stderr, "missing CUDA symbol: %s\n", name);
    return p;
}
static void *need2(const char *a, const char *b) {
    void *p = dlsym(lib, a);
    if (!p) p = dlsym(lib, b);
    if (!p) fprintf(stderr, "missing CUDA symbol: %s / %s\n", a, b);
    return p;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <kernel.cubin> <kernel-name>\n", argv[0]);
        return 2;
    }
    lib = dlopen("libcuda.so.1", RTLD_NOW);
    if (!lib) lib = dlopen("libcuda.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "cannot load libcuda: %s\n", dlerror()); return 1; }

    CUresult (*p_cuInit)(unsigned) = (CUresult (*)(unsigned))need("cuInit");
    CUresult (*p_cuDeviceGet)(CUdevice *, int) = (CUresult (*)(CUdevice *, int))need("cuDeviceGet");
    CUresult (*p_cuCtxCreate)(CUcontext *, unsigned, CUdevice) =
        (CUresult (*)(CUcontext *, unsigned, CUdevice))need2("cuCtxCreate_v2", "cuCtxCreate");
    CUresult (*p_cuModuleLoad)(CUmodule *, const char *) =
        (CUresult (*)(CUmodule *, const char *))need("cuModuleLoad");
    CUresult (*p_cuModuleGetFunction)(CUfunction *, CUmodule, const char *) =
        (CUresult (*)(CUfunction *, CUmodule, const char *))need("cuModuleGetFunction");
    CUresult (*p_cuMemAlloc)(CUdeviceptr *, size_t) =
        (CUresult (*)(CUdeviceptr *, size_t))need2("cuMemAlloc_v2", "cuMemAlloc");
    CUresult (*p_cuMemcpyHtoD)(CUdeviceptr, const void *, size_t) =
        (CUresult (*)(CUdeviceptr, const void *, size_t))need2("cuMemcpyHtoD_v2", "cuMemcpyHtoD");
    CUresult (*p_cuMemcpyDtoH)(void *, CUdeviceptr, size_t) =
        (CUresult (*)(void *, CUdeviceptr, size_t))need2("cuMemcpyDtoH_v2", "cuMemcpyDtoH");
    CUresult (*p_cuLaunchKernel)(CUfunction, unsigned, unsigned, unsigned,
                                 unsigned, unsigned, unsigned, unsigned,
                                 CUstream, void **, void **) =
        (CUresult (*)(CUfunction, unsigned, unsigned, unsigned,
                      unsigned, unsigned, unsigned, unsigned,
                      CUstream, void **, void **))need("cuLaunchKernel");
    CUresult (*p_cuCtxSynchronize)(void) = (CUresult (*)(void))need("cuCtxSynchronize");
    CUresult (*p_cuMemFree)(CUdeviceptr) =
        (CUresult (*)(CUdeviceptr))need2("cuMemFree_v2", "cuMemFree");
    CUresult (*p_cuCtxDestroy)(CUcontext) =
        (CUresult (*)(CUcontext))need2("cuCtxDestroy_v2", "cuCtxDestroy");

    if (!p_cuInit || !p_cuDeviceGet || !p_cuCtxCreate || !p_cuModuleLoad ||
        !p_cuModuleGetFunction || !p_cuMemAlloc || !p_cuMemcpyHtoD ||
        !p_cuMemcpyDtoH || !p_cuLaunchKernel || !p_cuCtxSynchronize ||
        !p_cuMemFree || !p_cuCtxDestroy)
        return 1;

    CUresult r;
    r = p_cuInit(0);
    if (r) { fprintf(stderr, "cuInit failed: %d\n", r); return 1; }
    CUdevice dev = 0;
    r = p_cuDeviceGet(&dev, 0);
    if (r) { fprintf(stderr, "cuDeviceGet failed: %d\n", r); return 1; }
    CUcontext ctx = NULL;
    r = p_cuCtxCreate(&ctx, 0, dev);
    if (r) { fprintf(stderr, "cuCtxCreate failed: %d\n", r); return 1; }
    CUmodule mod = NULL;
    r = p_cuModuleLoad(&mod, argv[1]);
    if (r) { fprintf(stderr, "cuModuleLoad failed: %d (cubin: %s)\n", r, argv[1]); return 1; }
    CUfunction fn = NULL;
    r = p_cuModuleGetFunction(&fn, mod, argv[2]);
    if (r) { fprintf(stderr, "cuModuleGetFunction failed: %d (kernel: %s)\n", r, argv[2]); return 1; }

    unsigned char out[16];
    memset(out, 0, sizeof(out));
    CUdeviceptr d_out = 0;
    r = p_cuMemAlloc(&d_out, sizeof(out));
    if (r) { fprintf(stderr, "cuMemAlloc failed: %d\n", r); return 1; }
    r = p_cuMemcpyHtoD(d_out, out, sizeof(out));
    if (r) { fprintf(stderr, "cuMemcpyHtoD failed: %d\n", r); return 1; }

    void *params[1] = { &d_out };
    r = p_cuLaunchKernel(fn, 1, 1, 1, 1, 1, 1, 0, NULL, params, NULL);
    if (r) { fprintf(stderr, "cuLaunchKernel failed: %d\n", r); return 1; }
    r = p_cuCtxSynchronize();
    if (r) { fprintf(stderr, "cuCtxSynchronize failed: %d\n", r); return 1; }
    r = p_cuMemcpyDtoH(out, d_out, sizeof(out));
    if (r) { fprintf(stderr, "cuMemcpyDtoH failed: %d\n", r); return 1; }

    printf("raw bytes:");
    for (int i = 0; i < 8; i++) printf(" %02x", out[i]);
    printf("\nfirst u32: %u\n", (unsigned)(out[0] | (out[1] << 8) |
                                          (out[2] << 16) | (out[3] << 24)));
    printf("as text: \"%.8s\"\n", (const char *)out);

    p_cuMemFree(d_out);
    p_cuCtxDestroy(ctx);
    dlclose(lib);
    return 0;
}

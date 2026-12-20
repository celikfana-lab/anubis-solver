/*
 * coin_flip_game.c - the classic heads/tails guessing game.
 *
 * The coin-flip and guess-check logic runs in the HASS kernel
 * examples/coin_flip.s.  This host program asks for the player's guess,
 * launches the cubin with one block of one thread, and reports the result.
 *
 * Build:
 *   cc -O2 -Wall -Wextra examples/coin_flip_game.c -ldl -o examples/coin_flip_game
 *
 * Run:
 *   ./examples/coin_flip_game examples/coin_flip.cubin
 *
 * No CUDA headers are required at build time; the CUDA Driver API is loaded
 * with dlopen().
 */
#include <ctype.h>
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
    const char *cubin = argc > 1 ? argv[1] : "examples/coin_flip.cubin";
    if (argc > 2) {
        fprintf(stderr, "usage: %s [coin_flip.cubin]\n", argv[0]);
        return 2;
    }

    lib = dlopen("libcuda.so.1", RTLD_NOW);
    if (!lib) lib = dlopen("libcuda.so", RTLD_NOW);
    if (!lib) {
        fprintf(stderr, "cannot load libcuda: %s\n", dlerror());
        return 1;
    }

    CUresult (*p_cuInit)(unsigned) = (CUresult (*)(unsigned))need("cuInit");
    CUresult (*p_cuDeviceGet)(CUdevice *, int) =
        (CUresult (*)(CUdevice *, int))need("cuDeviceGet");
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
    CUresult (*p_cuCtxSynchronize)(void) =
        (CUresult (*)(void))need("cuCtxSynchronize");
    CUresult (*p_cuMemFree)(CUdeviceptr) =
        (CUresult (*)(CUdeviceptr))need2("cuMemFree_v2", "cuMemFree");
    CUresult (*p_cuCtxDestroy)(CUcontext) =
        (CUresult (*)(CUcontext))need2("cuCtxDestroy_v2", "cuCtxDestroy");

    if (!p_cuInit || !p_cuDeviceGet || !p_cuCtxCreate || !p_cuModuleLoad ||
        !p_cuModuleGetFunction || !p_cuMemAlloc || !p_cuMemcpyHtoD ||
        !p_cuMemcpyDtoH || !p_cuLaunchKernel || !p_cuCtxSynchronize ||
        !p_cuMemFree || !p_cuCtxDestroy) {
        return 1;
    }

    CUresult r = p_cuInit(0);
    if (r) { fprintf(stderr, "cuInit failed: %d\n", r); return 1; }
    CUdevice dev = 0;
    r = p_cuDeviceGet(&dev, 0);
    if (r) { fprintf(stderr, "cuDeviceGet failed: %d\n", r); return 1; }
    CUcontext ctx = NULL;
    r = p_cuCtxCreate(&ctx, 0, dev);
    if (r) { fprintf(stderr, "cuCtxCreate failed: %d\n", r); return 1; }
    CUmodule mod = NULL;
    r = p_cuModuleLoad(&mod, cubin);
    if (r) {
        fprintf(stderr, "cuModuleLoad failed: %d (cubin: %s)\n", r, cubin);
        p_cuCtxDestroy(ctx);
        return 1;
    }
    CUfunction fn = NULL;
    r = p_cuModuleGetFunction(&fn, mod, "coin_flip");
    if (r) {
        fprintf(stderr, "cuModuleGetFunction failed: %d (kernel: coin_flip)\n", r);
        p_cuCtxDestroy(ctx);
        return 1;
    }

    /* Ask the classic question before touching the device buffer. */
    char line[128];
    int guess = -1;
    while (guess < 0) {
        printf("Guess heads or tails [h/t]: ");
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) {
            p_cuCtxDestroy(ctx);
            return 2;
        }
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        char c = (char)tolower((unsigned char)*p);
        if (c == 'h') guess = 1;
        else if (c == 't') guess = 0;
        else printf("Please enter h for heads or t for tails.\n");
    }

    CUdeviceptr d_out = 0;
    uint32_t out[2] = {0, 0};
    r = p_cuMemAlloc(&d_out, sizeof(out));
    if (r) { fprintf(stderr, "cuMemAlloc failed: %d\n", r); p_cuCtxDestroy(ctx); return 1; }
    r = p_cuMemcpyHtoD(d_out, out, sizeof(out));
    if (r) { fprintf(stderr, "cuMemcpyHtoD failed: %d\n", r); p_cuCtxDestroy(ctx); return 1; }

    uint32_t guess32 = (uint32_t)guess;
    void *params[2] = { &d_out, &guess32 };
    r = p_cuLaunchKernel(fn, 1, 1, 1, 1, 1, 1, 0, NULL, params, NULL);
    if (r) {
        fprintf(stderr, "cuLaunchKernel failed: %d\n", r);
        p_cuCtxDestroy(ctx);
        return 1;
    }
    r = p_cuCtxSynchronize();
    if (r) { fprintf(stderr, "cuCtxSynchronize failed: %d\n", r); p_cuCtxDestroy(ctx); return 1; }
    r = p_cuMemcpyDtoH(out, d_out, sizeof(out));
    if (r) { fprintf(stderr, "cuMemcpyDtoH failed: %d\n", r); p_cuCtxDestroy(ctx); return 1; }

    if (out[0] > 1) {
        fprintf(stderr, "coin_flip returned an unexpected value: %u\n", out[0]);
        p_cuMemFree(d_out);
        p_cuCtxDestroy(ctx);
        return 1;
    }

    printf("Coin flip: %s\n", out[0] ? "HEADS" : "TAILS");
    printf("%s\n", out[1] ? "You guessed right!" : "You guessed wrong!");

    p_cuMemFree(d_out);
    p_cuCtxDestroy(ctx);
    dlclose(lib);
    return 0;
}

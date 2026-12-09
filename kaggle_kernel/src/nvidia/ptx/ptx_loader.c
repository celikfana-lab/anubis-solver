/*
 * ptx_loader.c — Runtime loader for hand-written PTX cubins.
 *
 * Compiles PTX to cubin at build time, loads at runtime via cuModuleLoadData.
 * This is how you'd use hand-optimized PTX/SASS without nvcc at runtime.
 *
 * Build: gcc -O2 -shared -o libanubis_ptx_loader.so ptx_loader.c -lcuda -ldl
 *        (or compile into libanubis_solver.so with -DANUBIS_HAVE_PTX_LOADER)
 */

#include <cuda.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

#define PTX_MAX_DEVS 8
#define PTX_RESULT_SLOTS 8

typedef struct {
    uint32_t mid[8];
    uint32_t prefix_len;
    uint32_t mode;
    uint32_t use_le;
    uint32_t difficulty;
    uint32_t check_bits;
} ptx_params;

typedef struct {
    uint32_t count;
    uint32_t pad[3];
    uint32_t nonces[PTX_RESULT_SLOTS];
    uint32_t hashes[PTX_RESULT_SLOTS][8];
} ptx_results;

static struct {
    int inited;
    int ndev;
    CUmodule modules[PTX_MAX_DEVS];
    CUfunction kernel_orig[PTX_MAX_DEVS];
    CUfunction kernel_opt[PTX_MAX_DEVS];
    ptx_params *d_params[PTX_MAX_DEVS];
    ptx_results *d_results[PTX_MAX_DEVS];
    ptx_params h_params;
    ptx_results h_results;
    pthread_mutex_t mu;
    int use_opt;
} g_ptx = {0};

static const char *cubin_path_orig = "sha256_pow.cubin";
static const char *cubin_path_opt  = "sha256_opt_ilp2.cubin";

static int ptx_init(void) {
    if (g_ptx.inited) return g_ptx.ndev > 0;
    g_ptx.inited = 1;
    pthread_mutex_init(&g_ptx.mu, NULL);

    int count = 0;
    CUresult err = cuInit(0);
    if (err != CUDA_SUCCESS) return 0;
    err = cuDeviceGetCount(&count);
    if (err != CUDA_SUCCESS || count <= 0) return 0;
    if (count > PTX_MAX_DEVS) count = PTX_MAX_DEVS;

    for (int i = 0; i < count; i++) {
        CUdevice dev;
        CUcontext ctx;
        err = cuDeviceGet(&dev, i);
        if (err != CUDA_SUCCESS) return 0;
        err = cuCtxCreate(&ctx, 0, dev);
        if (err != CUDA_SUCCESS) return 0;

        // Load original kernel cubin
        size_t size;
        char *data = NULL;
        FILE *f = fopen(cubin_path_orig, "rb");
        if (!f) {
            fprintf(stderr, "PTX loader: cannot open %s\n", cubin_path_orig);
            return 0;
        }
        fseek(f, 0, SEEK_END);
        size = ftell(f);
        fseek(f, 0, SEEK_SET);
        data = malloc(size);
        fread(data, 1, size, f);
        fclose(f);

        err = cuModuleLoadData(&g_ptx.modules[i], data);
        free(data);
        if (err != CUDA_SUCCESS) {
            fprintf(stderr, "PTX loader: cuModuleLoadData failed for %s: %d\n", cubin_path_orig, err);
            return 0;
        }
        err = cuModuleGetFunction(&g_ptx.kernel_orig[i], g_ptx.modules[i], "sha256_pow_kernel");
        if (err != CUDA_SUCCESS) return 0;

        // Load optimized kernel cubin
        f = fopen(cubin_path_opt, "rb");
        if (!f) {
            fprintf(stderr, "PTX loader: cannot open %s\n", cubin_path_opt);
            return 0;
        }
        fseek(f, 0, SEEK_END);
        size = ftell(f);
        fseek(f, 0, SEEK_SET);
        data = malloc(size);
        fread(data, 1, size, f);
        fclose(f);

        err = cuModuleLoadData(&g_ptx.modules[i], data);
        free(data);
        if (err != CUDA_SUCCESS) {
            fprintf(stderr, "PTX loader: cuModuleLoadData failed for %s: %d\n", cubin_path_opt, err);
            return 0;
        }
        err = cuModuleGetFunction(&g_ptx.kernel_opt[i], g_ptx.modules[i], "sha256_opt_kernel");
        if (err != CUDA_SUCCESS) return 0;

        // Alloc device buffers
        cuMemAlloc((CUdeviceptr*)&g_ptx.d_params[i], sizeof(ptx_params));
        cuMemAlloc((CUdeviceptr*)&g_ptx.d_results[i], sizeof(ptx_results));
    }

    g_ptx.ndev = count;
    g_ptx.use_opt = 1;  // default to optimized for mode 1
    return 1;
}

extern "C" {
int anubis_ptx_available(void) {
    return ptx_init();
}

int anubis_ptx_solve(const uint32_t mid[8], uint32_t prefix_len, int mode,
                     int use_le, int difficulty, int check_bits,
                     uint64_t max_nonce, double budget_ms,
                     uint32_t *out_nonce, char out_hex[65], double *out_ms) {
    if (!ptx_init()) return -1;

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    double t0 = ts.tv_sec + ts.tv_nsec / 1e9;

    pthread_mutex_lock(&g_ptx.mu);

    memcpy(g_ptx.h_params.mid, mid, 8*4);
    g_ptx.h_params.prefix_len = prefix_len;
    g_ptx.h_params.mode = mode;
    g_ptx.h_params.use_le = use_le;
    g_ptx.h_params.difficulty = difficulty;
    g_ptx.h_params.check_bits = check_bits;

    uint64_t maxn = max_nonce > 0xFFFFFFFFull ? 0xFFFFFFFFull : max_nonce;
    uint64_t base = 0;
    int rc = 1;
    const uint32_t chunk = 1u << 22;

    int use_opt = (mode == 1 && g_ptx.use_opt);

    while (base <= maxn) {
        int launched = 0;
        for (int d = 0; d < g_ptx.ndev; d++) {
            uint64_t dev_base = base + (uint64_t)d * chunk;
            if (dev_base > maxn) break;
            uint64_t rem = maxn - dev_base + 1;
            uint32_t cnt = (rem < chunk) ? (uint32_t)rem : chunk;
            if (cnt == 0) break;

            cuCtxSetCurrent(NULL);  // context per device already set at init
            cuMemcpyHtoD((CUdeviceptr)g_ptx.d_params[d], &g_ptx.h_params, sizeof(ptx_params));
            cuMemsetD8((CUdeviceptr)g_ptx.d_results[d], 0, sizeof(ptx_results));

            void *args[] = {
                &g_ptx.d_params[d], &dev_base, &cnt, &g_ptx.d_results[d]
            };
            CUfunction kern = use_opt ? g_ptx.kernel_opt[d] : g_ptx.kernel_orig[d];
            unsigned blocks = use_opt ? (cnt + 255*2) / (256*2) : (cnt + 255) / 256;
            cuLaunchKernel(kern, blocks, 1, 1, 256, 1, 1, 0, 0, args, 0);
            launched++;
        }
        if (launched == 0) break;

        for (int d = 0; d < launched; d++) {
            cuCtxSynchronize();
            cuMemcpyDtoH(&g_ptx.h_results, (CUdeviceptr)g_ptx.d_results[d], sizeof(ptx_results));
            if (g_ptx.h_results.count > 0) {
                uint32_t n = g_ptx.h_results.nonces[0];
                // Convert hash to hex
                static const char hexd[] = "0123456789abcdef";
                for (int i = 0; i < 8; i++) {
                    uint32_t w = g_ptx.h_results.hashes[0][i];
                    for (int j = 0; j < 4; j++) {
                        unsigned v = (w >> (8*(3-j))) & 0xFF;
                        out_hex[(4*i+j)*2+0] = hexd[v>>4];
                        out_hex[(4*i+j)*2+1] = hexd[v&0xF];
                    }
                }
                out_hex[64] = '\0';
                *out_nonce = n;
                if (out_ms) {
                    clock_gettime(CLOCK_MONOTONIC, &ts);
                    *out_ms = (ts.tv_sec + ts.tv_nsec/1e9 - t0) * 1000.0;
                }
                rc = 0;
                goto done;
            }
        }
        base += (uint64_t)launched * chunk;
        if (budget_ms > 0) {
            clock_gettime(CLOCK_MONOTONIC, &ts);
            if ((ts.tv_sec + ts.tv_nsec/1e9 - t0) * 1000.0 > budget_ms) { rc = 1; break; }
        }
    }

done:
    pthread_mutex_unlock(&g_ptx.mu);
    return rc;
}
}
// probe.cpp — drop 0 for the anubis-solver ROCm/HIP port.
//
// Build: hipcc -O3 -Wall -Wextra -o probe probe.cpp
// Run:   ./probe
//
// This is deliberately not the solver. It checks the things the real kernel
// will depend on: a device is visible, gcnArchName is what ROCm thinks it is,
// a kernel launches, a sync works, a copy-back works, and the result matches
// the host. If this compiles and prints "fill: 0/1048576 bad", the loop can
// move to the SHA-256 kernel.

#include <hip/hip_runtime.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>

#define HIP_CHECK(call)                                                      \
    do {                                                                     \
        hipError_t err_ = (call);                                            \
        if (err_ != hipSuccess) {                                            \
            std::fprintf(stderr, "%s:%d %s -> %s\n", __FILE__, __LINE__,     \
                         #call, hipGetErrorString(err_));                    \
            return 1;                                                        \
        }                                                                    \
    } while (0)

__global__ void fill(uint32_t *out, uint32_t n) {
    const uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) {
        out[i] = i * 2654435761u;
    }
}

int main() {
    int devices = 0;
    HIP_CHECK(hipGetDeviceCount(&devices));
    std::printf("hipGetDeviceCount: %d\n", devices);
    std::printf("hipRuntimeGetVersion: %d\n", (int)hipRuntimeGetVersion());

    if (devices <= 0) {
        std::fprintf(stderr, "no HIP device\n");
        return 2;
    }

    for (int d = 0; d < devices; d++) {
        hipDeviceProp_t prop{};
        HIP_CHECK(hipGetDeviceProperties(&prop, d));
        std::printf("device %d: %s | gcnArchName=%s | warpSize=%d | "
                    "mem=%.1f GiB | wavesPerEU=%d\n",
                    d, prop.name, prop.gcnArchName, prop.warpSize,
                    (double)prop.totalGlobalMem / (1024.0 * 1024.0 * 1024.0),
                    prop.wavesPerEU);
    }

    HIP_CHECK(hipSetDevice(0));

    const uint32_t n = 1u << 20;  // 1 Mi nonces
    const size_t bytes = (size_t)n * sizeof(uint32_t);
    uint32_t *host = (uint32_t *)std::malloc(bytes);
    if (host == nullptr) {
        std::fprintf(stderr, "host malloc failed\n");
        return 1;
    }

    uint32_t *dev = nullptr;
    HIP_CHECK(hipMalloc(&dev, bytes));

    const unsigned threads = 256;
    const unsigned blocks = (n + threads - 1) / threads;
    fill<<<blocks, threads>>>(dev, n);
    HIP_CHECK(hipGetLastError());
    HIP_CHECK(hipDeviceSynchronize());
    HIP_CHECK(hipMemcpy(host, dev, bytes, hipMemcpyDeviceToHost));

    uint32_t bad = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (host[i] != i * 2654435761u) {
            bad++;
        }
    }
    std::printf("fill: %u/%u bad\n", bad, n);

    HIP_CHECK(hipFree(dev));
    std::free(host);
    return bad == 0 ? 0 : 3;
}

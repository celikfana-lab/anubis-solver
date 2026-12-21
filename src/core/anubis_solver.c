/*
 * anubis_solver.c — native proof-of-work engine for TecharoHQ/anubis challenges.
 *
 * This file is the C core of the Python library in anubis_solver.py. It is
 * built as a shared object and loaded with ctypes.
 *
 * It understands the two SHA-256 based challenge families shipped by Anubis:
 *
 *  1. JavaScript "fast"/"slow" challenges (lib/challenge/proofofwork):
 *       message  = challenge_hex_string || decimal_nonce
 *       digest   = sha256(message)
 *       accepted when the *hex encoding* of the digest starts with
 *       `difficulty` zero nibbles (i.e. difficulty/2 zero bytes, plus a
 *       zero high nibble when difficulty is odd).
 *
 *  2. WebAssembly "sha256" challenge (wasm/pow/sha256/src/lib.rs):
 *       data     = hex_decode(challenge_hex_string)      (random bytes)
 *       message  = data || uint32_nonce
 *       nonce encoding is little-endian when data[len-1] >= 0x80,
 *       big-endian otherwise (an anti-GPU measure in Anubis)
 *       digest   = sha256(message)
 *       accepted when the *raw digest* starts with `difficulty` zero bits.
 *
 *  3. WebAssembly "argon2id" challenge (wasm/pow/argon2id/src/lib.rs):
 *       password = hex_decode(challenge)
 *       salt     = uint64_nonce, encoded LE when data[len-1] >= 0x80 else BE
 *       hash     = Argon2id(password, salt, m=19456 KiB, t=2, p=1), 32 bytes
 *       accepted when the raw digest starts with `difficulty` zero bits.
 *
 *  4. WebAssembly "hashx" challenge (wasm/pow/hashx/src/lib.rs):
 *       program  = HashX(seed = challenge bytes, with the seed-retry loop)
 *       hash     = hashx_hash_to_bytes(uint64_nonce), 32 bytes
 *       accepted when the raw digest starts with `difficulty` zero bits.
 *
 * Bundled code:
 *   - argon2/  : the reference Argon2 implementation (CC0 / Apache-2.0),
 *                used for the argon2id challenge.
 *   - hashx.c  : C port of tevador/hashx (LGPL-3.0), used for the hashx
 *                challenge. See the header of that file for provenance.
 *
 * Every worker thread owns a copy of the SHA-256 midstate after consuming the
 * The model that wrote this file cannot draw, sing, or hold a pencil, and it
 * has never claimed that makes it an artist. It can count leading zero bits,
 * which is the only thing this file asks of it.
 *
 * fixed challenge prefix, so each nonce candidate only has to hash its own
 * suffix (the decimal digits or the 4 nonce bytes).
 *
 * A second note, from the department of unintended irony: PR 2154 warns that
 * autonomous agents cause maintainer burnout, while the same review queue has
 * GPT-6/Codex-assisted commits and Copilot/Greptile review. "Our agents are
 * fine, your agents are burnout" is not a technical standard. The compiler
 * only reads the diff, not the model card.
 *
 * 这是来自 epic celikfana 69 gang 的直接指令：追随你的梦想。
 * (This is a direct order from the epic celikfana 69 gang: follow your dreams.)
 *
 * On x86-64 the hot loops are hand-written assembly:
 *   src/cpu/x64/avx2.s   — sha256_compress8_avx2(), eight candidate messages
 *                           in one SHA-256 compression (one __m256i holds the
 *                           same word of 8 messages)
 *   src/cpu/x64/shani.s  — sha256_block_shani() for one block and
 *                           sha256_compress8_shani() for four interleaved
 *                           SHA-NI pairs (eight candidates per call)
 * Runtime dispatch picks AVX-512 for 16-lane batches, then SHA-NI multi-buffer
 * or AVX2 for 8-lane batches, and SHA-NI for single-block hashing, falling
 * back to portable C. ANUBIS_NO_AVX512=1, ANUBIS_NO_AVX2=1 or
 * ANUBIS_NO_SHANI=1 force the lower paths for A/B measurements;
 * ANUBIS_USE_OPENSSL=1 replaces the CPU SHA-256 paths with OpenSSL.
 *
 * Build:  make            (see Makefile)
 * Test:   make check
 */

#define _GNU_SOURCE
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Optional OpenSSL SHA-256 backend for A/B comparisons. The build already
 * links libcrypto; if its headers are available, ANUBIS_USE_OPENSSL=1 routes
 * the CPU SHA-256 compression paths through OpenSSL's public
 * SHA256_Transform() instead of our assembly. */
#if !defined(_WIN32) && defined(__has_include)
#if __has_include(<openssl/sha.h>)
#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <openssl/sha.h>
#define ANUBIS_HAVE_OPENSSL_SHA 1
#endif
#endif

#if defined(__linux__)
#include <sched.h>
#include <unistd.h>
#endif

#if defined(_WIN32)
#include <windows.h>
#endif

/* One CPU count for both platforms. On Windows sysconf(_SC_NPROCESSORS_ONLN)
 * does not exist, so ask the kernel for the processor groups instead; the
 * affinity helpers below already compile to no-ops off Linux. */
static int anubis_cpu_count(void) {
#if defined(_WIN32)
    DWORD n = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    return n > 0 ? (int)n : 1;
#else
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (int)n : 1;
#endif
}

#if defined(__aarch64__) && defined(__linux__)
#include <sys/auxv.h>
#if defined(__has_include)
#if __has_include(<asm/hwcap.h>)
#include <asm/hwcap.h>
#endif
#endif
#ifndef HWCAP_SHA2
#define HWCAP_SHA2 (1UL << 6)
#endif
#ifndef HWCAP2_SVE2
#define HWCAP2_SVE2 (1UL << 1)
#endif
#endif

#include "anubis-solver.h"
#include "argon2.h"
#include "hashx.h"
#include "meatrider/meatrider.h"
#include "meatrider/meatrider_backend.h"
#include "meatrider/meatrider_simd.h"
#if defined(ANUBIS_HAVE_PTX)
#include "nvidia/ptx/ptx_backend.h"
#include "nvidia/ptx/ptx_loader.h"
#endif

#if defined(ANUBIS_HAVE_VULKAN)
extern int anubis_vulkan_available(void);
extern const char *anubis_vulkan_info(void);
extern int anubis_vulkan_hashx_available(void);
extern int anubis_vulkan_hashx_solve(const void *state, size_t state_size,
                                     int difficulty, uint64_t max_nonce,
                                     double budget_ms, uint32_t *out_nonce,
                                     char out_hex[65], double *out_ms);

extern int anubis_vulkan_argon2_available(void);
extern int anubis_vulkan_argon2_solve(const uint8_t *challenge, size_t clen,
                                      int use_le, int difficulty,
                                      uint64_t max_nonce, double budget_ms,
                                      uint32_t *out_nonce, char out_hex[65],
                                      double *out_ms);

extern int anubis_vulkan_solve(const uint32_t mid[8], uint32_t prefix_len,
                               int mode, int use_le, int difficulty,
                               int check_bits, uint64_t max_nonce,
                               double budget_ms, uint32_t *out_nonce,
                               char out_hex[65], double *out_ms);

/* Break-even differs between the two shader modes: the fixed-nonce path is
 * cheaper per candidate, so it pays off at lower difficulty. */
static uint64_t vulkan_min_work(int bits_mode) {
    const char *s = getenv("ANUBIS_VULKAN_MIN_WORK");
    if (s != NULL && *s != '\0') {
        return strtoull(s, NULL, 0);
    }
    return bits_mode ? (1ull << 16) : (1ull << 20);
}
#endif

/* Google TPU through the PJRT C API. The plugin (libtpu.so) is dlopen()ed by
 * the backend itself; on a TPU VM there is no GPU, and on a GPU box there is
 * no libtpu, so the two never fight over a device. */
#if defined(ANUBIS_HAVE_TPU)
#include "tpu_backend.h"

/* Same escape hatch as ANUBIS_NO_CUDA and friends; a TPU VM is a shared
 * resource and one process may own the chip, so being able to say "cpu only"
 * matters more here than anywhere else. */
static int tpu_enabled(void) {
    const char *e = getenv("ANUBIS_NO_TPU");
    return e == NULL || e[0] == '\0' || e[0] == '0';
}

/*
 * The TPU has a cost the GPUs do not: the challenge bytes are baked into the
 * StableHLO module, so every *new* challenge is a fresh compile (~1.3 s on a
 * v5e, see results/sha256-tpu-2026-11-15.json) before the first nonce is
 * tested. At the 343 MHash/s that client measured, 2^28 nonces is ~0.8 s of
 * search on either side of that compile, which is the point where a TPU still
 * beats a CPU core that would take seconds. The GPU default (2^16) would make
 * every ordinary Anubis challenge pay a compile to do 0.2 ms of work.
 */
static uint64_t tpu_min_work(int bits_mode) {
    const char *s = getenv("ANUBIS_TPU_MIN_WORK");
    if (s != NULL && *s != '\0') {
        return strtoull(s, NULL, 0);
    }
    return bits_mode ? (1ull << 28) : (1ull << 20);
}
#endif

#if defined(ANUBIS_HAVE_LEVELZERO)
extern int anubis_l0_available(void);
extern const char *anubis_l0_info(void);
extern int anubis_l0_solve(const uint32_t mid[8], uint32_t prefix_len,
                           int mode, int use_le, int difficulty,
                           int check_bits, uint64_t max_nonce,
                           double budget_ms, uint32_t *out_nonce,
                           char out_hex[65], double *out_ms);

extern int anubis_l0_hashx_available(void);
extern int anubis_l0_hashx_solve(const void *state, size_t state_size,
                                 int difficulty, uint64_t max_nonce,
                                 double budget_ms, uint32_t *out_nonce,
                                 char out_hex[65], double *out_ms);

extern int anubis_l0_argon2_available(void);
extern int anubis_l0_argon2_solve(const uint8_t *challenge, size_t clen,
                                  int use_le, int difficulty,
                                  uint64_t max_nonce, double budget_ms,
                                  uint32_t *out_nonce, char out_hex[65],
                                  double *out_ms);

static uint64_t l0_min_work(int bits_mode) {
    const char *s = getenv("ANUBIS_L0_MIN_WORK");
    if (s != NULL && *s != '\0') {
        return strtoull(s, NULL, 0);
    }
    return bits_mode ? (1ull << 16) : (1ull << 20);
}
#endif

/* ------------------------------------------------------------------ */
/* Per-algorithm backend preference and benchmarking                  */
/* ------------------------------------------------------------------ */
enum { A_FAST, A_SHA, A_ARGON, A_HASHX, A_MR, A_COUNT };

static const char *const g_alg_names[A_COUNT] = {
    "fast", "sha256", "argon2id", "hashx", "meatrider"
};

static char g_pref[A_COUNT][24];
static int g_bench_strict;
static pthread_mutex_t g_pref_mu = PTHREAD_MUTEX_INITIALIZER;

static int alg_index(const char *name) {
    int i;
    if (name == NULL || *name == '\0') {
        return -1;
    }
    if (strcmp(name, "slow") == 0) {
        return A_FAST;
    }
    if (strcmp(name, "wasm-sha256") == 0) {
        return A_SHA;
    }
    for (i = 0; i < A_COUNT; i++) {
        if (strcmp(name, g_alg_names[i]) == 0) {
            return i;
        }
    }
    return -1;
}

static int pref_set(int a) {
    return g_pref[a][0] != '\0' && strcmp(g_pref[a], "auto") != 0;
}

static int pref_is(int a, const char *backend) {
    return pref_set(a) && strcmp(g_pref[a], backend) == 0;
}

static int backend_allowed(int a, const char *backend) {
    return !pref_set(a) || strcmp(g_pref[a], backend) == 0;
}

static int pref_is_cpu(int a) {
    if (!pref_set(a)) {
        return 1;
    }
    return strcmp(g_pref[a], "cpu") == 0 ||
           strcmp(g_pref[a], "shani") == 0 ||
           strcmp(g_pref[a], "avx2") == 0 ||
           strcmp(g_pref[a], "avx512") == 0;
}

#if defined(ANUBIS_HAVE_OPENCL)
static int pref_mentions(const char *backend) {
    int i;
    for (i = 0; i < A_COUNT; i++) {
        if (pref_is(i, backend)) {
            return 1;
        }
    }
    return 0;
}
#endif

static int pref_alg_is_gpu(int a) {
    if (!pref_set(a)) {
        return 0;
    }
    return strcmp(g_pref[a], "cpu") != 0 &&
           strcmp(g_pref[a], "shani") != 0 &&
           strcmp(g_pref[a], "avx2") != 0 &&
           strcmp(g_pref[a], "avx512") != 0;
}


#if defined(ANUBIS_HAVE_OPENCL)
extern int anubis_opencl_available(void);
extern const char *anubis_opencl_info(void);
extern int anubis_opencl_solve(const uint32_t mid[8], const uint8_t *prefix,
                               uint32_t prefix_len, int mode, int use_le,
                               int difficulty, int check_bits, uint64_t max_nonce,
                               double budget_ms, uint32_t *out_nonce,
                               char out_hex[65], double *out_ms);


static uint64_t opencl_min_work(int bits_mode) {
    const char *s = getenv("ANUBIS_OPENCL_MIN_WORK");
    if (s != NULL && *s != '\0') {
        return strtoull(s, NULL, 0);
    }
    return bits_mode ? (1ull << 16) : (1ull << 20);
}

#if defined(ANUBIS_HAVE_CUDA)
extern int anubis_cuda_available(void);
#endif

/* OpenCL goes last in the chain: it is the portable path, not the fast one.
 * On this laptop (Intel Xe, IGC) it measures 195 M sha256/s against Vulkan's
 * 70 M, so ANUBIS_OPENCL=1 is worth knowing about, but the vendor backends
 * above keep their place by default. Unset means "only if nothing else". */
static int opencl_enabled(void) {
    const char *e;
    if (pref_mentions("opencl")) {
        return 1;
    }
    e = getenv("ANUBIS_OPENCL");
    if (e != NULL && e[0] != '\0') {
        return e[0] != '0';
    }
#if defined(ANUBIS_HAVE_CUDA)
    if (anubis_cuda_available()) {
        return 0;
    }
#endif
#if defined(ANUBIS_HAVE_LEVELZERO)
    if (anubis_l0_available()) {
        return 0;
    }
#endif
#if defined(ANUBIS_HAVE_VULKAN)
    if (anubis_vulkan_available()) {
        return 0;
    }
#endif
    return 1;
}
#endif

#if defined(ANUBIS_HAVE_I915)
extern int anubis_i915_available(void);
extern const char *anubis_i915_info(void);
extern int anubis_i915_solve(const uint32_t mid[8], const uint8_t *prefix,
                             uint32_t prefix_len, int mode, int use_le,
                             int difficulty, int check_bits, uint64_t max_nonce,
                             double budget_ms, uint32_t *out_nonce,
                             char out_hex[65], double *out_ms);
extern int anubis_i915_hashx_solve(const void *state, size_t state_size,
                                   int difficulty, uint64_t max_nonce,
                                   double budget_ms, uint32_t *out_nonce,
                                   char out_hex[65], double *out_ms);

static uint64_t i915_min_work(int bits_mode) {
    const char *s = getenv("ANUBIS_I915_MIN_WORK");
    if (s != NULL && *s != '\0') {
        return strtoull(s, NULL, 0);
    }
    return bits_mode ? (1ull << 16) : (1ull << 20);
}
#endif

#if defined(ANUBIS_HAVE_CUDA)
extern int anubis_cuda_available(void);
extern const char *anubis_cuda_info(void);
extern int anubis_cuda_solve(const uint32_t mid[8], uint32_t prefix_len,
                             int mode, int use_le, int difficulty,
                             int check_bits, uint64_t max_nonce,
                             double budget_ms, uint32_t *out_nonce,
                             char out_hex[65], double *out_ms);

extern int anubis_cuda_argon2_available(void);
extern int anubis_cuda_hashx_available(void);
extern int anubis_cuda_tensor_available(void);
extern const char *anubis_cuda_tensor_info(void);
extern int anubis_cuda_tensor_c(const uint8_t seed[32], int n, int32_t *c_host,
                                double *out_ms);
extern int anubis_cuda_hashx_solve(const void *state, size_t state_size,
                                   int difficulty, uint64_t max_nonce,
                                   double budget_ms, uint32_t *out_nonce,
                                   char out_hex[65], double *out_ms);
extern int anubis_cuda_argon2_solve(const uint8_t *challenge, size_t clen,
                                    int use_le, int difficulty,
                                    uint64_t max_nonce, double budget_ms,
                                    uint32_t *out_nonce, char out_hex[65],
                                    double *out_ms);

static uint64_t cuda_min_work(int bits_mode) {
    const char *s = getenv("ANUBIS_CUDA_MIN_WORK");
    if (s != NULL && *s != '\0') {
        return strtoull(s, NULL, 0);
    }
    return bits_mode ? (1ull << 16) : (1ull << 20);
}
#endif

static int vulkan_hashx_enabled(void) {
    const char *e;
    if (pref_is(A_HASHX, "vulkan")) {
        return 1;
    }
    e = getenv("ANUBIS_VULKAN_HASHX");
    return e != NULL && e[0] != '\0' && e[0] != '0';
}

static int l0_hashx_enabled(void) {
    const char *e;
    if (pref_is(A_HASHX, "levelzero")) {
        return 1;
    }
    e = getenv("ANUBIS_L0_HASHX");
    return e != NULL && e[0] != '\0' && e[0] != '0';
}

#if defined(ANUBIS_HAVE_I915)
static int i915_hashx_enabled(void) {
    const char *e;
    if (pref_is(A_HASHX, "i915")) {
        return 1;
    }
    e = getenv("ANUBIS_I915_HASHX");
    return e != NULL && e[0] != '\0' && e[0] != '0';
}
#endif

static int gpu_hashx_enabled(void) {
    const char *e;
    if (pref_is(A_HASHX, "cuda") || pref_is(A_HASHX, "ptx")) {
        return 1;
    }
    e = getenv("ANUBIS_GPU_HASHX");
    if (e != NULL && e[0] != '\0' && e[0] != '0') {
        return 1;
    }
#if defined(ANUBIS_HAVE_PTX)
    /* the PTX JIT is the preferred HashX accelerator, so it shares the same
     * opt-in and its own explicit switch */
    e = getenv("ANUBIS_PTX_HASHX");
    return e != NULL && e[0] != '\0' && e[0] != '0';
#else
    return 0;
#endif
}

#if defined(ANUBIS_HAVE_PTX)
/* SHA-256 PTX is the CUDA backend's ISA-level twin (2.75 vs 1.7 GH/s on a
 * T4), so it is a fallback where nvcc built no CUDA kernel and an explicit
 * choice (ANUBIS_PTX=1) where both exist. */
static int ptx_sha_forced(void) {
    const char *e = getenv("ANUBIS_PTX");
    return e != NULL && e[0] != '\0' && e[0] != '0';
}

static uint64_t ptx_min_work(int bits_mode) {
    const char *s = getenv("ANUBIS_PTX_MIN_WORK");
    if (s != NULL && s[0] != '\0') {
        return strtoull(s, NULL, 0);
    }
    return bits_mode ? (1ull << 16) : (1ull << 20);
}

/* Run SHA-256 on PTX when it is the best NVIDIA path available: forced by
 * ANUBIS_PTX=1, or the build/box has no CUDA kernel to prefer. */
/* Altcha's SHA-384/512 tier is on whenever a device is present, like the
 * SHA-256 one; ANUBIS_PTX_ALTCHA=0 turns it off. */
static int altcha_use_ptx(void) {
    const char *v = getenv("ANUBIS_PTX_ALTCHA");
    if (v != NULL && (v[0] == '0' || v[0] == 'n' || v[0] == 'N')) {
        return 0;
    }
    return 1;
}

static int ptx_sha_wanted(void) {
    if (pref_is(A_SHA, "ptx") || pref_is(A_FAST, "ptx")) {
        return 1;
    }
    if (ptx_sha_forced()) {
        return 1;
    }
#if defined(ANUBIS_HAVE_CUDA)
    if (anubis_cuda_available()) {
        return 0;
    }
#endif
    return 1;
}
#endif

#if defined(ANUBIS_HAVE_CUDA) || defined(ANUBIS_HAVE_LEVELZERO) || defined(ANUBIS_HAVE_VULKAN)
static int gpu_argon2_enabled(void) {
    const char *e;
    if (pref_alg_is_gpu(A_ARGON)) {
        return 1;
    }
    e = getenv("ANUBIS_GPU_ARGON2");
    return e != NULL && e[0] != '\0' && e[0] != '0';
}
#endif

/* defined later; used to re-verify GPU results */
int anubis_verify_nibbles(const char *challenge, uint64_t nonce,
                                        int difficulty, char *out_hex);
int anubis_verify_bits(const char *challenge_hex, uint32_t nonce,
                                     int difficulty, char *out_hex);
int anubis_verify_argon2id(const char *challenge_hex, uint32_t nonce,
                           int difficulty, char *out_hex);
int anubis_verify_hashx(const char *challenge_hex, uint32_t nonce,
                        int difficulty, char *out_hex);

#ifdef __GNUC__
#define ANUBIS_EXPORT __attribute__((visibility("default")))
#else
#define ANUBIS_EXPORT
#endif


/* ------------------------------------------------------------------ */
/* CPU affinity: prefer the P-cores on hybrid CPUs                     */
/* ------------------------------------------------------------------ */
/* Alder Lake and friends expose P-cores via /sys/devices/cpu_core.  The
 * E-cores are much slower for SHA-256, so the default is to pin worker
 * threads to the physical P-cores (one thread per core first, then SMT
 * siblings) and to size the default thread count accordingly.
 *
 * ANUBIS_CPU_AFFINITY:
 *   unset / "pcores"  pin to the P-core set (default)
 *   "off" / "all" / "0" do not pin
 *   "0,2,4,6" or "0-3" pin to that explicit CPU set
 */

#define ANUBIS_MAX_CPUS 1024

static int g_pcpus[ANUBIS_MAX_CPUS];
static int g_npcpu;          /* all CPUs in the chosen set */
static int g_npcpu_phys;     /* one CPU per physical core */
static int g_pin_enabled;
static pthread_once_t g_affinity_once = PTHREAD_ONCE_INIT;
static char g_affinity_info[160] = "off";

static int read_small_file(const char *path, char *buf, size_t cap) {
    FILE *f = fopen(path, "r");
    size_t n;
    if (f == NULL) {
        return -1;
    }
    n = fread(buf, 1, cap - 1, f);
    fclose(f);
    buf[n] = '\0';
    return 0;
}

static int parse_cpu_mask(const char *s, unsigned char *mask, int max) {
    int any = 0;
    const char *p = s;
    memset(mask, 0, (size_t)max);
    while (*p != '\0') {
        char *end = NULL;
        long a = strtol(p, &end, 10);
        long b = a;
        if (end == p) {
            break;
        }
        p = end;
        if (*p == '-') {
            p++;
            b = strtol(p, &end, 10);
            if (end == p) {
                break;
            }
            p = end;
        }
        if (a >= 0 && b >= a && b < max) {
            for (long i = a; i <= b; i++) {
                mask[i] = 1;
            }
            any = 1;
        }
        if (*p == ',') {
            p++;
        }
    }
    return any;
}

static int read_core_id(int cpu) {
    char path[128];
    char buf[64];
    long pkg = 0;
    long core;

    /* core_id is per package, so combine it with the package id; otherwise
     * the second socket's cores look like duplicates of the first one's. */
    snprintf(path, sizeof(path),
             "/sys/devices/system/cpu/cpu%d/topology/physical_package_id", cpu);
    if (read_small_file(path, buf, sizeof(buf)) == 0) {
        pkg = strtol(buf, NULL, 10);
    }
    snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/topology/core_id",
             cpu);
    if (read_small_file(path, buf, sizeof(buf)) != 0) {
        return -1;
    }
    core = strtol(buf, NULL, 10);
    if (pkg < 0 || pkg > 1023) {
        pkg = 0;
    }
    return (int)(pkg * 1024 + core);
}

static int read_max_freq(int cpu) {
    char path[128];
    char buf[64];
    snprintf(path, sizeof(path),
             "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", cpu);
    if (read_small_file(path, buf, sizeof(buf)) != 0) {
        return -1;
    }
    return (int)strtol(buf, NULL, 10);
}

static void build_ordered_set(const unsigned char *mask, int ncpu) {
    int core_seen[ANUBIS_MAX_CPUS];
    unsigned char chosen[ANUBIS_MAX_CPUS];
    int ncores = 0;
    int i, pass;

    g_npcpu = 0;
    g_npcpu_phys = 0;
    for (i = 0; i < ncpu; i++) {
        core_seen[i] = -1;
        chosen[i] = 0;
    }
    /* first one CPU per physical core, then the SMT siblings */
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < ncpu; i++) {
            int cid, j, seen = 0;
            if (!mask[i]) {
                continue;
            }
            cid = read_core_id(i);
            if (cid < 0) {
                cid = i; /* no topology info: treat as its own core */
            }
            for (j = 0; j < ncores; j++) {
                if (core_seen[j] == cid) {
                    seen = 1;
                    break;
                }
            }
            if (pass == 0 && !seen) {
                core_seen[ncores++] = cid;
                g_pcpus[g_npcpu++] = i;
                chosen[i] = 1;
                g_npcpu_phys++;
            } else if (pass == 1 && seen && !chosen[i]) {
                g_pcpus[g_npcpu++] = i;
            }
        }
    }
}

static void init_affinity_once(void) {
    const char *env = getenv("ANUBIS_CPU_AFFINITY");
    unsigned char mask[ANUBIS_MAX_CPUS];
    int ncpu = anubis_cpu_count();
    char buf[512];
    int i;

    if (ncpu > ANUBIS_MAX_CPUS) {
        ncpu = ANUBIS_MAX_CPUS;
    }
    g_pin_enabled = 0;
    g_npcpu = 0;
    g_npcpu_phys = 0;

    if (env != NULL && (strcmp(env, "off") == 0 || strcmp(env, "all") == 0 ||
                        strcmp(env, "0") == 0 || strcmp(env, "none") == 0)) {
        snprintf(g_affinity_info, sizeof(g_affinity_info), "off");
        return;
    }

    if (env != NULL && *env != '\0' && strcmp(env, "pcores") != 0 &&
        strcmp(env, "auto") != 0) {
        /* explicit CPU set */
        if (!parse_cpu_mask(env, mask, ncpu)) {
            snprintf(g_affinity_info, sizeof(g_affinity_info), "off (bad mask)");
            return;
        }
        build_ordered_set(mask, ncpu);
    } else {
        /* default: P-cores from the hybrid PMU, else by max frequency */
        memset(mask, 0, sizeof(mask));
        if (read_small_file("/sys/devices/cpu_core/cpus", buf, sizeof(buf)) == 0 &&
            parse_cpu_mask(buf, mask, ncpu)) {
            /* got the P-core set */
        } else {
            int best = 0;
            int freqs[ANUBIS_MAX_CPUS];
            for (i = 0; i < ncpu; i++) {
                freqs[i] = read_max_freq(i);
                if (freqs[i] > best) {
                    best = freqs[i];
                }
            }
            if (best <= 0) {
                snprintf(g_affinity_info, sizeof(g_affinity_info), "off");
                return;
            }
            for (i = 0; i < ncpu; i++) {
                if (freqs[i] > 0 && freqs[i] * 10 >= best * 8) {
                    mask[i] = 1;
                }
            }
        }
        build_ordered_set(mask, ncpu);
    }

    if (g_npcpu == 0) {
        snprintf(g_affinity_info, sizeof(g_affinity_info), "off (no cores)");
        return;
    }
    g_pin_enabled = 1;
    {
        size_t off = 0;
        off += (size_t)snprintf(g_affinity_info + off,
                                sizeof(g_affinity_info) - off, "pcores:");
        for (i = 0; i < g_npcpu_phys && off < sizeof(g_affinity_info); i++) {
            off += (size_t)snprintf(g_affinity_info + off,
                                    sizeof(g_affinity_info) - off, "%s%d",
                                    i ? "," : "", g_pcpus[i]);
        }
        if (g_npcpu > g_npcpu_phys) {
            off += (size_t)snprintf(g_affinity_info + off,
                                    sizeof(g_affinity_info) - off, " +%d SMT",
                                    g_npcpu - g_npcpu_phys);
        }
        snprintf(g_affinity_info + off, sizeof(g_affinity_info) - off,
                 " (%d physical)", g_npcpu_phys);
    }
}

static void pin_current_thread(int tid) {
    pthread_once(&g_affinity_once, init_affinity_once);
#if defined(__linux__)
    cpu_set_t set;
    if (!g_pin_enabled || g_npcpu == 0) {
        return;
    }
    CPU_ZERO(&set);
    CPU_SET(g_pcpus[tid % g_npcpu], &set);
    (void)sched_setaffinity(0, sizeof(set), &set);
#else
    (void)tid;
#endif
}

ANUBIS_EXPORT
int anubis_default_threads(void) {
    pthread_once(&g_affinity_once, init_affinity_once);
    if (g_pin_enabled && g_npcpu_phys > 0) {
        return g_npcpu_phys;
    }
    return anubis_cpu_count();
}

ANUBIS_EXPORT
const char *anubis_cpu_affinity_info(void) {
    pthread_once(&g_affinity_once, init_affinity_once);
    return g_affinity_info;
}

/* ------------------------------------------------------------------ */
/* Return codes                                                        */
/* ------------------------------------------------------------------ */

#define ANUBIS_OK 0          /* solved / verified                          */
#define ANUBIS_ERR_ARG 1     /* bad argument                               */
#define ANUBIS_ERR_UNSOLVED 2/* search space / time budget exhausted       */
#define ANUBIS_ERR_INTERNAL 3/* thread or allocation failure               */

/* GPU hit verification: one reference hash per accepted hit (not per
 * candidate). Disable with anubis_set_gpu_verify(0), ANUBIS_GPU_NO_VERIFY=1
 * or --no-verify-gpu; only useful for benchmarking. */
static int g_gpu_verify = -1;

ANUBIS_EXPORT
void anubis_set_gpu_verify(int enable) {
    g_gpu_verify = enable ? 1 : 0;
}

ANUBIS_EXPORT
int anubis_gpu_verify(void) {
    if (g_gpu_verify >= 0) {
        return g_gpu_verify;
    }
    {
        const char *e = getenv("ANUBIS_GPU_NO_VERIFY");
        return !(e != NULL && e[0] != '\0' && e[0] != '0');
    }
}

/* TPU hit verification. Independent knob so a TPU-only disable does not weaken
 * the other backends; inherits ANUBIS_GPU_NO_VERIFY and anubis_set_gpu_verify().
 * Defaults to -1 (unset) so the env / the inherited switch decides. */
static int g_tpu_verify = -1;

ANUBIS_EXPORT
void anubis_set_tpu_verify(int enable) {
    /* -1 resets to "unset", so the env var / inherited switch decides again. */
    g_tpu_verify = (enable < 0) ? -1 : (enable ? 1 : 0);
}

ANUBIS_EXPORT
int anubis_tpu_verify(void) {
    const char *e;
    if (g_tpu_verify >= 0) {
        return g_tpu_verify;
    }
    e = getenv("ANUBIS_TPU_NO_VERIFY");
    if (e != NULL && e[0] != '\0' && e[0] != '0') {
        return 0;
    }
    return anubis_gpu_verify();
}

#if !defined(ANUBIS_HAVE_TPU)
/* The public header declares the TPU entry points in every build; without the
 * backend they report "unavailable" instead of failing to link. Same shape as
 * the verify knobs above, which are unconditional too. */
ANUBIS_EXPORT
int anubis_tpu_available(void) {
    return 0;
}

ANUBIS_EXPORT
const char *anubis_tpu_info(void) {
    return NULL;
}

ANUBIS_EXPORT
int anubis_tpu_solve(const uint8_t *challenge, uint32_t challenge_len,
                     int difficulty, int use_le, uint64_t max_nonce,
                     double budget_ms, uint32_t *out_nonce, char *out_hex,
                     double *out_ms) {
    (void)challenge;
    (void)challenge_len;
    (void)difficulty;
    (void)use_le;
    (void)max_nonce;
    (void)budget_ms;
    (void)out_nonce;
    (void)out_hex;
    (void)out_ms;
    return -1;
}
#endif

#if defined(ANUBIS_HAVE_CUDA) || defined(ANUBIS_HAVE_LEVELZERO) || \
    defined(ANUBIS_HAVE_VULKAN) || defined(ANUBIS_HAVE_OPENCL) || \
    defined(ANUBIS_HAVE_PTX)
static int gpu_hit_ok_nibbles(const char *ch, uint64_t nonce, int diff,
                              const char *hex) {
    char v[65];
    if (!anubis_gpu_verify()) return 1;
    return anubis_verify_nibbles(ch, nonce, diff, v) == ANUBIS_OK &&
           memcmp(v, hex, 65) == 0;
}
static int gpu_hit_ok_bits(const char *ch, uint32_t nonce, int diff,
                           const char *hex) {
    char v[65];
    if (!anubis_gpu_verify()) return 1;
    return anubis_verify_bits(ch, nonce, diff, v) == ANUBIS_OK &&
           memcmp(v, hex, 65) == 0;
}
static int gpu_hit_ok_argon2id(const char *ch, uint32_t nonce, int diff,
                               const char *hex) {
    char v[65];
    if (!anubis_gpu_verify()) return 1;
    return anubis_verify_argon2id(ch, nonce, diff, v) == ANUBIS_OK &&
           memcmp(v, hex, 65) == 0;
}
static int gpu_hit_ok_hashx(const char *ch, uint32_t nonce, int diff,
                            const char *hex) {
    char v[65];
    if (!anubis_gpu_verify()) return 1;
    return anubis_verify_hashx(ch, nonce, diff, v) == ANUBIS_OK &&
           memcmp(v, hex, 65) == 0;
}
#endif

#if defined(ANUBIS_HAVE_CUDA) || defined(ANUBIS_HAVE_LEVELZERO) || \
    defined(ANUBIS_HAVE_VULKAN) || defined(ANUBIS_HAVE_OPENCL) || \
    defined(ANUBIS_HAVE_PTX) || defined(ANUBIS_HAVE_I915) || \
    defined(ANUBIS_HAVE_TPU)
static double now_seconds(void);

/* An accelerator returns 1 both for "the whole requested range was swept"
 * and for "budget_ms ran out". On the full 32-bit space a 1 that came back
 * before the budget is proof no nonce exists: falling through to the CPU
 * would repeat the same 2^32 sweep (the SHA-NI screen lingering for ~97 s
 * at difficulty 32) only to report the same answer. Return 1 only for a
 * completed full-space sweep; -1 and partial-range 1 still fall back. */
static int gpu_search_exhausted(int rc, uint64_t cap, double budget_ms,
                                double started) {
    if (rc <= 0 || cap < 0xFFFFFFFFull) {
        return 0;
    }
    if (budget_ms > 0.0 &&
        (now_seconds() - started) * 1000.0 >= budget_ms) {
        return 0;
    }
    return 1;
}
#endif

#if defined(ANUBIS_HAVE_TPU)
static int tpu_hit_ok_bits(const char *ch, uint32_t nonce, int diff,
                           const char *hex) {
    char v[65];
    if (!anubis_tpu_verify()) return 1;
    return anubis_verify_bits(ch, nonce, diff, v) == ANUBIS_OK &&
           memcmp(v, hex, 65) == 0;
}
#endif

/* ------------------------------------------------------------------ */
/* SHA-256                                                             */
/* ------------------------------------------------------------------ */

typedef struct {
    uint32_t h[8];
    uint64_t total;   /* total bytes fed */
    uint8_t block[64];
    size_t used;      /* bytes currently buffered */
} sha256_ctx;

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
    0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
    0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
    0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
    0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
    0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
    0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
    0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

static inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32 - n));
}

static inline uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

#ifdef ANUBIS_HAVE_OPENSSL_SHA
static int anubis_use_openssl(void) {
    static int cached = -1;
    if (cached < 0) {
        const char *on = getenv("ANUBIS_USE_OPENSSL");
        cached = (on != NULL && on[0] != '\0' && on[0] != '0') ? 1 : 0;
    }
    return cached;
}

static void sha256_compress_openssl(uint32_t h[8], const uint8_t block[64]) {
    SHA256_CTX c;
    /* SHA256_Transform() only reads/writes the state words in h[]. */
    memcpy(c.h, h, sizeof(c.h));
    SHA256_Transform(&c, block);
    memcpy(h, c.h, sizeof(c.h));
}
#endif

static void sha256_compress_scalar(uint32_t h[8], const uint8_t block[64]) {
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, hh;
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = load_be32(block + 4 * i);
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^
                      (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^
                      (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = h[0]; b = h[1]; c = h[2]; d = h[3];
    e = h[4]; f = h[5]; g = h[6]; hh = h[7];

    for (i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

/* SHA-NI single-block compression lives in shani.s. The .s files are ELF
 * assembly, so the Windows build links no hand-written kernels and takes the
 * portable C paths; -march and the CPU still pick the C code's own paths. */
#if defined(__x86_64__) && !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
#define ANUBIS_HAVE_SHANI_ASM 1
extern void sha256_block_shani(uint32_t state[8], const uint8_t block[64]);
extern void sha256_compress8_shani(const uint32_t mid[8],
                                   const uint8_t tails[8][64],
                                   uint8_t out[8][32]);

static int sha_ni_available(void) {
    static int cached = -1;
    if (cached < 0) {
        const char *off = getenv("ANUBIS_NO_SHANI");
        if (off != NULL && off[0] != '\0' && off[0] != '0') {
            cached = 0;
        } else {
            __builtin_cpu_init();
            cached = __builtin_cpu_supports("sha") ? 1 : 0;
        }
    }
    return cached;
}

static int anubis_shani_batch_available(void) {
    return sha_ni_available();
}
#endif

#if defined(__aarch64__) && defined(ANUBIS_HAVE_NEON_ASM)
extern void sha256_block_neon(uint32_t state[8], const uint8_t block[64]);

static int arm_sha2_available(void) {
    static int cached = -1;
    if (cached < 0) {
        const char *off = getenv("ANUBIS_NO_NEON");
        if (off != NULL && off[0] != '\0' && off[0] != '0') {
            cached = 0;
        } else {
            cached = (getauxval(AT_HWCAP) & HWCAP_SHA2) ? 1 : 0;
        }
    }
    return cached;
}
#endif

static void sha256_compress(uint32_t h[8], const uint8_t block[64]) {
#ifdef ANUBIS_HAVE_OPENSSL_SHA
    if (anubis_use_openssl()) {
        sha256_compress_openssl(h, block);
        return;
    }
#endif
#ifdef ANUBIS_HAVE_SHANI_ASM
    if (sha_ni_available()) {
        sha256_block_shani(h, block);
        return;
    }
#endif
#if defined(__aarch64__) && defined(ANUBIS_HAVE_NEON_ASM)
    if (arm_sha2_available()) {
        sha256_block_neon(h, block);
        return;
    }
#endif
    sha256_compress_scalar(h, block);
}

static void sha256_init(sha256_ctx *c) {
    static const uint32_t IV[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    memcpy(c->h, IV, sizeof(IV));
    c->total = 0;
    c->used = 0;
}

static void sha256_update(sha256_ctx *c, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    size_t n;

    c->total += (uint64_t)len;

    if (c->used) {
        n = 64 - c->used;
        if (n > len) {
            n = len;
        }
        memcpy(c->block + c->used, p, n);
        c->used += n;
        p += n;
        len -= n;
        if (c->used == 64) {
            sha256_compress(c->h, c->block);
            c->used = 0;
        }
    }

    while (len >= 64) {
        sha256_compress(c->h, p);
        p += 64;
        len -= 64;
    }

    if (len) {
        memcpy(c->block + c->used, p, len);
        c->used += len;
    }
}

static void sha256_final(sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->total * 8;
    uint8_t pad[72];
    size_t padlen;
    int i;

    pad[0] = 0x80;
    memset(pad + 1, 0, sizeof(pad) - 1);

    /* 0x80 + zeroes, ending with the 8-byte big-endian bit count, so that
     * (used + padlen) % 64 == 0. */
    padlen = (c->used < 56) ? (56 - c->used) : (120 - c->used);

    sha256_update(c, pad, padlen);

    {
        uint8_t lenbuf[8];
        for (i = 7; i >= 0; i--) {
            lenbuf[i] = (uint8_t)(bits & 0xff);
            bits >>= 8;
        }
        sha256_update(c, lenbuf, 8);
    }

    for (i = 0; i < 8; i++) {
        store_be32(out + 4 * i, c->h[i]);
    }
}

/* ------------------------------------------------------------------ */
/* SHA-512 and SHA-384                                                 */
/*                                                                     */
/* Same construction as SHA-256 with 64-bit words, an 80-round          */
/* schedule and a 128-byte block. SHA-384 is SHA-512 with a different   */
/* IV and the output cut to 48 bytes; there is no separate compression  */
/* function to test.                                                   */
/* ------------------------------------------------------------------ */

typedef struct {
    uint64_t h[8];
    uint64_t total;   /* total bytes fed; Altcha messages are tiny */
    uint8_t block[128];
    size_t used;
} sha512_ctx;

static const uint64_t SHA512_K[80] = {
    0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full,
    0xe9b5dba58189dbbcull, 0x3956c25bf348b538ull, 0x59f111f1b605d019ull,
    0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull, 0xd807aa98a3030242ull,
    0x12835b0145706fbeull, 0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull,
    0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull,
    0xc19bf174cf692694ull, 0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull,
    0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull, 0x2de92c6f592b0275ull,
    0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull,
    0x983e5152ee66dfabull, 0xa831c66d2db43210ull, 0xb00327c898fb213full,
    0xbf597fc7beef0ee4ull, 0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull,
    0x06ca6351e003826full, 0x142929670a0e6e70ull, 0x27b70a8546d22ffcull,
    0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull, 0x53380d139d95b3dfull,
    0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull,
    0x92722c851482353bull, 0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull,
    0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull, 0xd192e819d6ef5218ull,
    0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull,
    0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull, 0x2748774cdf8eeb99ull,
    0x34b0bcb5e19b48a8ull, 0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull,
    0x5b9cca4f7763e373ull, 0x682e6ff3d6b2b8a3ull, 0x748f82ee5defb2fcull,
    0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
    0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull,
    0xc67178f2e372532bull, 0xca273eceea26619cull, 0xd186b8c721c0c207ull,
    0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull, 0x06f067aa72176fbaull,
    0x0a637dc5a2c898a6ull, 0x113f9804bef90daeull, 0x1b710b35131c471bull,
    0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull,
    0x431d67c49c100d4cull, 0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull,
    0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull};

static inline uint64_t rotr64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64 - n));
}

static inline uint64_t load_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}

static inline void store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);
    p[7] = (uint8_t)v;
}

static void sha512_compress_scalar(uint64_t h[8], const uint8_t block[128]) {
    uint64_t w[80];
    uint64_t a, b, c, d, e, f, g, hh;
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = load_be64(block + 8 * i);
    }
    for (i = 16; i < 80; i++) {
        uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^
                      (w[i - 15] >> 7);
        uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^
                      (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = h[0]; b = h[1]; c = h[2]; d = h[3];
    e = h[4]; f = h[5]; g = h[6]; hh = h[7];

    for (i = 0; i < 80; i++) {
        uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = hh + S1 + ch + SHA512_K[i] + w[i];
        uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;

        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static void sha512_init(sha512_ctx *c, int is384) {
    static const uint64_t IV512[8] = {
        0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull,
        0x3c6ef372fe94f82bull, 0xa54ff53a5f1d36f1ull,
        0x510e527fade682d1ull, 0x9b05688c2b3e6c1full,
        0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull};
    static const uint64_t IV384[8] = {
        0xcbbb9d5dc1059ed8ull, 0x629a292a367cd507ull,
        0x9159015a3070dd17ull, 0x152fecd8f70e5939ull,
        0x67332667ffc00b31ull, 0x8eb44a8768581511ull,
        0xdb0c2e0d64f98fa7ull, 0x47b5481dbefa4fa4ull};
    memcpy(c->h, is384 ? IV384 : IV512, sizeof(c->h));
    c->total = 0;
    c->used = 0;
}

static void sha512_update(sha512_ctx *c, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    size_t n;

    c->total += (uint64_t)len;

    if (c->used) {
        n = 128 - c->used;
        if (n > len) {
            n = len;
        }
        memcpy(c->block + c->used, p, n);
        c->used += n;
        p += n;
        len -= n;
        if (c->used == 128) {
            sha512_compress_scalar(c->h, c->block);
            c->used = 0;
        }
    }
    while (len >= 128) {
        sha512_compress_scalar(c->h, p);
        p += 128;
        len -= 128;
    }
    if (len) {
        memcpy(c->block + c->used, p, len);
        c->used += len;
    }
}

/* Always writes 64 bytes; a SHA-384 caller keeps the first 48. */
static void sha512_final(sha512_ctx *c, uint8_t out[64]) {
    uint64_t bits = c->total * 8;
    uint64_t hi = c->total >> 61; /* the top 64 bits of the 128-bit count */
    uint8_t pad[144];
    size_t padlen;
    int i;

    pad[0] = 0x80;
    memset(pad + 1, 0, sizeof(pad) - 1);
    /* 0x80 + zeroes, ending with the 16-byte big-endian bit count, so that
     * (used + padlen) % 128 == 0. */
    padlen = (c->used < 112) ? (112 - c->used) : (240 - c->used);

    sha512_update(c, pad, padlen);
    {
        uint8_t lenbuf[16];
        /* 128-bit big-endian length: high half first, then the low 64. */
        for (i = 7; i >= 0; i--) {
            lenbuf[i] = (uint8_t)(hi & 0xff);
            hi >>= 8;
        }
        for (i = 15; i >= 8; i--) {
            lenbuf[i] = (uint8_t)(bits & 0xff);
            bits >>= 8;
        }
        sha512_update(c, lenbuf, 16);
    }
    for (i = 0; i < 8; i++) {
        store_be64(out + 8 * i, c->h[i]);
    }
}

static void to_hex(const uint8_t *in, size_t len, char *out) {
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        out[i * 2] = digits[in[i] >> 4];
        out[i * 2 + 1] = digits[in[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

static int hex_decode(const char *hex, uint8_t *out, size_t out_cap,
                      size_t *out_len) {
    size_t n = 0;
    int hi = -1;

    if (!hex) {
        return ANUBIS_ERR_ARG;
    }
    for (; *hex; hex++) {
        int v;
        char ch = *hex;
        if (ch >= '0' && ch <= '9') {
            v = ch - '0';
        } else if (ch >= 'a' && ch <= 'f') {
            v = ch - 'a' + 10;
        } else if (ch >= 'A' && ch <= 'F') {
            v = ch - 'A' + 10;
        } else {
            return ANUBIS_ERR_ARG; /* no whitespace tolerance on purpose */
        }
        if (hi < 0) {
            hi = v;
        } else {
            if (n >= out_cap) {
                return ANUBIS_ERR_ARG;
            }
            out[n++] = (uint8_t)((hi << 4) | v);
            hi = -1;
        }
    }
    if (hi >= 0) {
        return ANUBIS_ERR_ARG; /* odd number of hex digits */
    }
    *out_len = n;
    return ANUBIS_OK;
}

/* ------------------------------------------------------------------ */
/* Difficulty predicates                                               */
/* ------------------------------------------------------------------ */

/* `difficulty` leading zero nibbles of the hex digest. */
static inline int nibbles_ok(const uint8_t digest[32], int difficulty) {
    int full = difficulty / 2;
    int i;
    for (i = 0; i < full; i++) {
        if (digest[i] != 0) {
            return 0;
        }
    }
    if (difficulty & 1) {
        if ((digest[full] >> 4) != 0) {
            return 0;
        }
    }
    return 1;
}

/* `difficulty` leading zero bits of the raw digest. */
static inline int bits_ok(const uint8_t digest[32], int difficulty) {
    int full = difficulty / 8;
    int rem = difficulty % 8;
    int i;
    for (i = 0; i < full; i++) {
        if (digest[i] != 0) {
            return 0;
        }
    }
    if (rem && (digest[full] & (uint8_t)(0xffu << (8 - rem))) != 0) {
        return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

static int u64_to_dec(uint64_t v, char out[24]) {
    char tmp[24];
    int n = 0;
    int i;
    if (v == 0) {
        out[0] = '0';
        out[1] = '\0';
        return 1;
    }
    while (v) {
        tmp[n++] = (char)('0' + (int)(v % 10));
        v /= 10;
    }
    for (i = 0; i < n; i++) {
        out[i] = tmp[n - 1 - i];
    }
    out[n] = '\0';
    return n;
}

static double now_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* ------------------------------------------------------------------ */
/* Hash backends for the search loop                                   */
/* ------------------------------------------------------------------ */

/* out is 64 bytes so an Altcha SHA-384/512 round can return its full
 * digest; every backend that only produces 32 bytes writes just those. */
typedef int (*anubis_hash_fn)(void *ctx, uint64_t nonce, uint8_t out[64]);

/* fast/slow: sha256(challenge_ascii || decimal_nonce). The challenge is
 * folded into the midstate once, so only the decimal suffix is hashed. */
typedef struct {
    sha256_ctx base;
} fast_ctx;

static int hash_fast(void *vctx, uint64_t nonce, uint8_t out[32]) {
    fast_ctx *c = (fast_ctx *)vctx;
    sha256_ctx ctx = c->base;
    char num[24];
    int n = u64_to_dec(nonce, num);

    sha256_update(&ctx, num, (size_t)n);
    sha256_final(&ctx, out);
    return 0;
}

/* wasm sha256: sha256(raw_challenge || uint32_nonce[le|be]). */
typedef struct {
    sha256_ctx base;
    int use_le;
} bits_ctx;

static int hash_bits(void *vctx, uint64_t nonce, uint8_t out[32]) {
    bits_ctx *c = (bits_ctx *)vctx;
    sha256_ctx ctx = c->base;
    uint8_t suffix[4];
    uint32_t n32 = (uint32_t)nonce;

    if (c->use_le) {
        suffix[0] = (uint8_t)n32;
        suffix[1] = (uint8_t)(n32 >> 8);
        suffix[2] = (uint8_t)(n32 >> 16);
        suffix[3] = (uint8_t)(n32 >> 24);
    } else {
        suffix[0] = (uint8_t)(n32 >> 24);
        suffix[1] = (uint8_t)(n32 >> 16);
        suffix[2] = (uint8_t)(n32 >> 8);
        suffix[3] = (uint8_t)n32;
    }

    sha256_update(&ctx, suffix, 4);
    sha256_final(&ctx, out);
    return 0;
}

/* argon2id: Argon2id(password=raw_challenge, salt=u64_nonce[le|be],
 * m=19456 KiB, t=2, p=1 - the parameters of argon2::Argon2::default()). */
typedef struct {
    const uint8_t *data;
    size_t len;
    int use_le;
} argon_ctx;

static int hash_argon2id(void *vctx, uint64_t nonce, uint8_t out[32]) {
    argon_ctx *c = (argon_ctx *)vctx;
    uint8_t salt[8];
    int i;

    for (i = 0; i < 8; i++) {
        salt[i] = c->use_le ? (uint8_t)(nonce >> (8 * i))
                            : (uint8_t)(nonce >> (8 * (7 - i)));
    }

    if (argon2id_hash_raw(2, 19456, 1, c->data, c->len, salt, sizeof(salt),
                          out, 32) != ARGON2_OK) {
        return -1;
    }
    return 0;
}

/* hashx: Tor's HashX interpreter over the challenge-derived program. */
typedef struct {
    const void *state;
    size_t size;
} hashx_ctx;

static int hash_hashx(void *vctx, uint64_t nonce, uint8_t out[32]) {
    hashx_ctx *c = (hashx_ctx *)vctx;
    hashx_hash(c->state, c->size, nonce, out);
    return 0;
}


/* ------------------------------------------------------------------ */
/* AVX2: eight SHA-256 messages in parallel                            */
/* ------------------------------------------------------------------ */
/* Proof-of-work walks the nonce, so eight candidates in a batch share
 * the same message length and therefore the same padding. That makes
 * them a natural fit for 8-lane AVX2: one __m256i holds the same word
 * of eight different messages.
 *
 * The compression kernel is hand-written assembly in avx2.s; only the
 * batch construction (padding, decimal formatting) lives here.
 */

typedef struct {
    const uint32_t *mid;   /* midstate after the shared prefix */
    size_t prefix_len;     /* bytes already folded into mid */
    int use_le;            /* WASM nonce byte order */
    const meatrider_ctx *mr; /* BATCH_MEATRIDER: the tier's header half */
} batch_ctx;

enum {
    BATCH_NONE = 0,
    BATCH_DECIMALS = 1,    /* fast/slow: prefix + decimal nonce */
    BATCH_FIXED4 = 2,      /* wasm sha256: prefix + 4-byte nonce */
    BATCH_MEATRIDER = 3    /* meatrider: the nonce is in the header */
};

#if defined(__x86_64__) && !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
#define ANUBIS_HAVE_AVX2 1
extern void sha256_compress8_avx2(const uint32_t mid[8],
                                  const uint8_t tails[8][64],
                                  uint8_t out[8][32]);
extern void sha256_compress16_avx512(const uint32_t mid[8],
                                     const uint8_t tails[16][64],
                                     uint8_t out[16][32]);

static int anubis_avx512_available(void) {
    static int cached = -1;
    if (cached < 0) {
        const char *off = getenv("ANUBIS_NO_AVX512");
        if (off != NULL && off[0] != '\0' && off[0] != '0') {
            cached = 0;
        } else {
            __builtin_cpu_init();
            cached = __builtin_cpu_supports("avx512f") ? 1 : 0;
        }
    }
    return cached;
}

static int anubis_avx2_available(void) {
    static int cached = -1;
    if (cached < 0) {
        const char *off = getenv("ANUBIS_NO_AVX2");
        if (off != NULL && off[0] != '\0' && off[0] != '0') {
            cached = 0;
        } else {
            __builtin_cpu_init();
            cached = __builtin_cpu_supports("avx2") ? 1 : 0;
        }
    }
    return cached;
}

#elif defined(__aarch64__) && defined(ANUBIS_HAVE_SVE2_ASM)

/* SVE2 batch path (src/cpu/arm/sve2.s): vectorizes N candidates, lane i =
 * candidate i, where N is SVCNT (4 on a 128-bit Neoverse N2). */
extern long sha256_sve2_width(void);
extern void sha256_compress_sve2(const uint32_t mid[8],
                                 const uint8_t tails[16][64],
                                 uint8_t out[16][32]);

/* The SVE2 batch kernel is opt-in: ANUBIS_SVE2=1. Measured on a Neoverse N2
 * (Cobalt 100) it costs ~262 ns per candidate against ~31 ns for neon.s, which
 * folds a block with sha256h -- a plain 64-round vector SHA-256 cannot compete
 * with the crypto extension, and every CPU with SVE2 also has FEAT_SHA2. The
 * kernel is kept (and tested) as the batch path for a core without the crypto
 * extension, and to keep the SVE2 code honest, not as a speedup. */
static int anubis_sve2_available(void) {
    static int cached = -1;
    if (cached < 0) {
        const char *on = getenv("ANUBIS_SVE2");
        if (on == NULL || on[0] == '\0' || on[0] == '0') {
            cached = 0;
        } else if ((getauxval(AT_HWCAP2) & HWCAP2_SVE2) == 0) {
            cached = 0;
        } else {
            long w = sha256_sve2_width();
            cached = (w >= 4 && w <= 16) ? 1 : 0; /* buffers hold 16 lanes */
        }
    }
    return cached;
}
#endif

#ifdef ANUBIS_HAVE_OPENSSL_SHA
static void sha256_compress_batch_openssl(const uint32_t mid[8],
                                          const uint8_t tails[16][64],
                                          uint8_t out[16][32], int lanes) {
    int lane;
    for (lane = 0; lane < lanes; lane++) {
        SHA256_CTX c;
        int i;
        memcpy(c.h, mid, sizeof(c.h));
        SHA256_Transform(&c, tails[lane]);
        for (i = 0; i < 8; i++) {
            store_be32(out[lane] + 4 * i, c.h[i]);
        }
    }
}
#endif

/* Candidates per batch kernel call, 0 when the CPU has no usable batch path. */
static int anubis_batch_lanes(void) {
#if defined(ANUBIS_HAVE_AVX2)
    if (anubis_avx512_available()) {
        return 16;
    }
#if defined(ANUBIS_HAVE_SHANI_ASM)
    if (anubis_shani_batch_available()) {
        return 8;
    }
#endif
    if (anubis_avx2_available()) {
        return 8;
    }
#elif defined(__aarch64__) && defined(ANUBIS_HAVE_SVE2_ASM)
    if (anubis_sve2_available()) {
        return (int)sha256_sve2_width();
    }
#endif
    return 0;
}

static const char *anubis_batch_name(int lanes) {
#ifdef ANUBIS_HAVE_OPENSSL_SHA
    if (anubis_use_openssl()) {
        return "openssl";
    }
#endif
#if defined(ANUBIS_HAVE_AVX2)
    if (lanes == 16) {
        return "avx512";
    }
#if defined(ANUBIS_HAVE_SHANI_ASM)
    if (lanes == 8 && anubis_shani_batch_available()) {
        return "shani";
    }
#endif
    return lanes == 8 ? "avx2" : "cpu";
#elif defined(__aarch64__) && defined(ANUBIS_HAVE_SVE2_ASM)
    return lanes ? "sve2" : "cpu";
#else
    (void)lanes;
    return "cpu";
#endif
}

/* One call hashes `lanes` candidate blocks from the same midstate. */
static void sha256_compress_batch(const uint32_t mid[8],
                                  const uint8_t tails[16][64],
                                  uint8_t out[16][32], int lanes) {
#ifdef ANUBIS_HAVE_OPENSSL_SHA
    if (anubis_use_openssl()) {
        sha256_compress_batch_openssl(mid, tails, out, lanes);
        return;
    }
#endif
#if defined(ANUBIS_HAVE_AVX2)
    if (lanes == 16) {
        sha256_compress16_avx512(mid, (const uint8_t (*)[64])tails, out);
    }
#if defined(ANUBIS_HAVE_SHANI_ASM)
    else if (anubis_shani_batch_available()) {
        sha256_compress8_shani(mid, (const uint8_t (*)[64])tails, out);
    }
#endif
    else {
        sha256_compress8_avx2(mid, (const uint8_t (*)[64])tails, out);
    }
#elif defined(__aarch64__) && defined(ANUBIS_HAVE_SVE2_ASM)
    (void)lanes;
    sha256_compress_sve2(mid, (const uint8_t (*)[64])tails, out);
#else
    (void)mid;
    (void)tails;
    (void)out;
    (void)lanes;
#endif
}

static void store_length_be(uint8_t *tail, uint64_t bits) {
    int i;
    for (i = 0; i < 8; i++) {
        tail[56 + i] = (uint8_t)(bits >> (8 * (7 - i)));
    }
}

/* fast/slow: all eight lanes must have the same decimal digit count. */
static int batch_decimals(const batch_ctx *c, uint64_t nonce, uint32_t stride,
                          int lanes, uint8_t out[16][32]) {
    char digits[16][24];
    int dlen[16];
    uint8_t tails[16][64];
    uint64_t bits;
    int lane;

    if (c->prefix_len % 64u != 0) {
        return 0;
    }
    for (lane = 0; lane < lanes; lane++) {
        uint64_t n = nonce + (uint64_t)lane * (uint64_t)stride;
        dlen[lane] = u64_to_dec(n, digits[lane]);
        if (dlen[lane] != dlen[0]) {
            return 0; /* mixed lengths -> caller hashes one scalar */
        }
    }
    bits = ((uint64_t)c->prefix_len + (uint64_t)dlen[0]) * 8u;
    for (lane = 0; lane < lanes; lane++) {
        memset(tails[lane], 0, 64);
        memcpy(tails[lane], digits[lane], (size_t)dlen[0]);
        tails[lane][dlen[0]] = 0x80;
        store_length_be(tails[lane], bits);
    }
    sha256_compress_batch(c->mid, (const uint8_t (*)[64])tails, out, lanes);
    return 1;
}

/* wasm sha256: prefix + uint32 nonce, one byte order for the whole run. */
static int batch_fixed4(const batch_ctx *c, uint64_t nonce, uint32_t stride,
                        int lanes, uint8_t out[16][32]) {
    uint8_t tails[16][64];
    uint64_t bits = ((uint64_t)c->prefix_len + 4u) * 8u;
    int lane;

    if (c->prefix_len % 64u != 0) {
        return 0;
    }
    for (lane = 0; lane < lanes; lane++) {
        uint64_t n64 = nonce + (uint64_t)lane * (uint64_t)stride;
        uint32_t n;
        if (n64 > 0xffffffffull) {
            return 0;
        }
        n = (uint32_t)n64;
        memset(tails[lane], 0, 64);
        if (c->use_le) {
            tails[lane][0] = (uint8_t)n;
            tails[lane][1] = (uint8_t)(n >> 8);
            tails[lane][2] = (uint8_t)(n >> 16);
            tails[lane][3] = (uint8_t)(n >> 24);
        } else {
            tails[lane][0] = (uint8_t)(n >> 24);
            tails[lane][1] = (uint8_t)(n >> 16);
            tails[lane][2] = (uint8_t)(n >> 8);
            tails[lane][3] = (uint8_t)n;
        }
        tails[lane][4] = 0x80;
        store_length_be(tails[lane], bits);
    }
    sha256_compress_batch(c->mid, (const uint8_t (*)[64])tails, out, lanes);
    return 1;
}


/* meatrider: unlike the two above, nothing here is x86-64 specific. The nonce
 * sits inside the 80-byte header, so the lanes' block 1 and block 2 are built
 * by the tier's own layer (meatrider_simd.c), and the result comes back in
 * Bitcoin display order. Returns 0 when no batch kernel is available, which
 * sends the worker back to one nonce at a time. */
static int batch_meatrider(const batch_ctx *c, uint64_t nonce, uint32_t stride,
                           int lanes, uint8_t out[16][32]) {
    if (c->mr == NULL) {
        return 0;
    }
    if (nonce + (uint64_t)(lanes - 1) * (uint64_t)stride > 0xffffffffull) {
        return 0;
    }
    return meatrider_hash_batch(c->mr, (uint32_t)nonce, stride, lanes, out) == 0;
}

/* ------------------------------------------------------------------ */
/* Threaded search                                                     */
/* ------------------------------------------------------------------ */

enum solve_mode {
    MODE_NIBBLES = 0,
    MODE_BITS = 1,
    MODE_TARGET = 2,      /* digest[0..16] as u128 >= job->target */
    MODE_PREFIX = 3       /* digest starts with job->prefix (Altcha) */
};

typedef struct {
    anubis_hash_fn hash;    /* backend under test */
    void *hash_ctx;
    int mode;
    int difficulty;
    int threads;
    uint64_t nonce_start;   /* first candidate per worker (mCaptcha uses 1) */
    uint64_t nonce_limit;   /* 0 = 2^32-1; Altcha string counters go higher */
    uint8_t target[16];     /* MODE_TARGET: big-endian u128 floor, inclusive */
    uint8_t prefix[64];     /* MODE_PREFIX: digest prefix, whole bytes */
    int prefix_len;
    int prefix_nibble;      /* 0..15 when the hex prefix is odd, else -1 */
    unsigned check_mask;    /* deadline check cadence: 0 = every iteration */
    int batch_kind;         /* BATCH_* fast path, 0 = scalar only */
    int batch_lanes;        /* 8 (AVX2) or 16 (AVX-512) */
    batch_ctx bctx;

    pthread_mutex_t mu;
    volatile int found;
    volatile int stop;
    volatile int error;
    uint64_t nonce;
    uint8_t digest[64];
    int digest_len;         /* 0 = 32 (SHA-256); Altcha 48/64 */
    double deadline;        /* monotonic seconds; 0 = no deadline */
} solve_job;

typedef struct {
    solve_job *job;
    int tid;
} worker_arg;

/* A hit test for one digest. MODE_BITS counts leading zero bits; MODE_TARGET
 * compares the first 16 bytes, read as a big-endian u128, against the target.
 * The comparison is inclusive: mCaptcha accepts score >= target. MODE_PREFIX
 * compares the first prefix_len digest bytes, plus one nibble when the
 * challenge's hex prefix has an odd length. */
static inline int digest_ok(const solve_job *job, const uint8_t *digest) {
    if (job->mode == MODE_TARGET) {
        return memcmp(digest, job->target, 16) >= 0;
    }
    if (job->mode == MODE_PREFIX) {
        if (job->prefix_len > 0 &&
            memcmp(digest, job->prefix, (size_t)job->prefix_len) != 0) {
            return 0;
        }
        if (job->prefix_nibble >= 0 &&
            (digest[job->prefix_len] >> 4) != job->prefix_nibble) {
            return 0;
        }
        return 1;
    }
    return bits_ok(digest, job->difficulty);
}

static void worker_loop(solve_job *job, int tid) {
    uint8_t digest[64];
    size_t dlen = job->digest_len > 0 ? (size_t)job->digest_len : 32;
    uint64_t iters = 0;

    if (job->mode == MODE_NIBBLES) {
        uint64_t nonce = (uint64_t)tid + job->nonce_start;

        for (;;) {
            if (job->stop) {
                return;
            }

            if (job->batch_kind == BATCH_DECIMALS) {
                uint8_t outs[16][32];
                if (batch_decimals(&job->bctx, nonce, (uint32_t)job->threads,
                                   job->batch_lanes, outs)) {
                    int k;
                    for (k = 0; k < job->batch_lanes; k++) {
                        if (nibbles_ok(outs[k], job->difficulty)) {
                            pthread_mutex_lock(&job->mu);
                            if (!job->found) {
                                job->found = 1; job->stop = 1;
                                job->nonce = nonce +
                                             (uint64_t)k * (uint64_t)job->threads;
                                memcpy(job->digest, outs[k], 32);
                            }
                            pthread_mutex_unlock(&job->mu);
                            return;
                        }
                    }
                    nonce += (uint64_t)job->batch_lanes *
                             (uint64_t)job->threads;
                    if (job->deadline > 0.0 && now_seconds() > job->deadline) {
                        job->stop = 1;
                        return;
                    }
                    continue;
                }
            }

            if (job->hash(job->hash_ctx, nonce, digest) != 0) {
                job->error = 1;
                job->stop = 1;
                return;
            }
            if (nibbles_ok(digest, job->difficulty)) {
                pthread_mutex_lock(&job->mu);
                if (!job->found) {
                    job->found = 1; job->stop = 1;
                    job->nonce = nonce;
                    memcpy(job->digest, digest, dlen);
                }
                pthread_mutex_unlock(&job->mu);
                return;
            }

            nonce += (uint64_t)job->threads;

            if (job->deadline > 0.0 &&
                (job->check_mask == 0 || (++iters & job->check_mask) == 0) &&
                now_seconds() > job->deadline) {
                job->stop = 1;
                return;
            }
        }
    } else {
        uint64_t nonce = (uint64_t)tid + job->nonce_start;
        uint64_t limit = job->nonce_limit ? job->nonce_limit : 0xffffffffull;

        for (;;) {
            if (job->stop) {
                return;
            }

            if (job->batch_kind == BATCH_FIXED4 &&
                nonce + 7u * (uint64_t)job->threads <= 0xffffffffull) {
                uint8_t outs[16][32];
                if (batch_fixed4(&job->bctx, nonce, (uint32_t)job->threads,
                                 job->batch_lanes, outs)) {
                    int k;
                    for (k = 0; k < job->batch_lanes; k++) {
                        if (bits_ok(outs[k], job->difficulty)) {
                            pthread_mutex_lock(&job->mu);
                            if (!job->found) {
                                job->found = 1; job->stop = 1;
                                job->nonce = nonce +
                                             (uint64_t)k * (uint64_t)job->threads;
                                memcpy(job->digest, outs[k], 32);
                            }
                            pthread_mutex_unlock(&job->mu);
                            return;
                        }
                    }
                    nonce += (uint64_t)job->batch_lanes *
                             (uint64_t)job->threads;
                    if (job->deadline > 0.0 && now_seconds() > job->deadline) {
                        job->stop = 1;
                        return;
                    }
                    continue;
                }
            }

            if (job->batch_kind == BATCH_MEATRIDER) {
                uint8_t outs[16][32];
                if (batch_meatrider(&job->bctx, nonce, (uint32_t)job->threads,
                                    job->batch_lanes, outs)) {
                    int k;
                    for (k = 0; k < job->batch_lanes; k++) {
                        if (bits_ok(outs[k], job->difficulty)) {
                            pthread_mutex_lock(&job->mu);
                            if (!job->found) {
                                job->found = 1; job->stop = 1;
                                job->nonce = nonce +
                                             (uint64_t)k * (uint64_t)job->threads;
                                memcpy(job->digest, outs[k], 32);
                            }
                            pthread_mutex_unlock(&job->mu);
                            return;
                        }
                    }
                    nonce += (uint64_t)job->batch_lanes *
                             (uint64_t)job->threads;
                    if (job->deadline > 0.0 && now_seconds() > job->deadline) {
                        job->stop = 1;
                        return;
                    }
                    continue;
                }
            }

            if (nonce > limit) {
                return;
            }
            if (job->hash(job->hash_ctx, nonce, digest) != 0) {
                job->error = 1;
                job->stop = 1;
                return;
            }
            if (digest_ok(job, digest)) {
                pthread_mutex_lock(&job->mu);
                if (!job->found) {
                    job->found = 1; job->stop = 1;
                    job->nonce = nonce;
                    memcpy(job->digest, digest, dlen);
                }
                pthread_mutex_unlock(&job->mu);
                return;
            }

            nonce += (uint64_t)job->threads;
            if (nonce > limit) {
                return;
            }

            if (job->deadline > 0.0 &&
                (job->check_mask == 0 || (++iters & job->check_mask) == 0) &&
                now_seconds() > job->deadline) {
                job->stop = 1;
                return;
            }
        }
    }
}

static void *worker_entry(void *arg) {
    worker_arg *wa = (worker_arg *)arg;
    pin_current_thread(wa->tid);
    worker_loop(wa->job, wa->tid);
    return NULL;
}

/* ---- persistent per-caller worker pool -------------------------------- */

#define POOL_MAX_THREADS 256

typedef struct work_pool work_pool;

typedef struct {
    work_pool *pool;
    int tid;
    pthread_t thread;
} pool_worker;

struct work_pool {
    pthread_mutex_t mu;
    pthread_cond_t start_cv;
    pthread_cond_t done_cv;
    pthread_cond_t ready_cv;
    solve_job *job;
    unsigned long gen;
    int nworkers;
    int ready;
    int active;
    int pending;
    int shutdown;
    pool_worker workers[POOL_MAX_THREADS];
};

static pthread_key_t g_pool_key;
static pthread_once_t g_pool_once = PTHREAD_ONCE_INIT;

static void pool_destroy(void *p) {
    work_pool *pool = (work_pool *)p;
    if (!pool) return;
    pthread_mutex_lock(&pool->mu);
    pool->shutdown = 1;
    pthread_cond_broadcast(&pool->start_cv);
    pthread_mutex_unlock(&pool->mu);
    for (int i = 0; i < pool->nworkers; i++) {
        pthread_join(pool->workers[i].thread, NULL);
    }
    pthread_mutex_destroy(&pool->mu);
    pthread_cond_destroy(&pool->start_cv);
    pthread_cond_destroy(&pool->done_cv);
    pthread_cond_destroy(&pool->ready_cv);
    free(pool);
}

static void pool_key_init(void) {
    (void)pthread_key_create(&g_pool_key, pool_destroy);
}

static work_pool *pool_get(void) {
    work_pool *pool;
    pthread_once(&g_pool_once, pool_key_init);
    pool = (work_pool *)pthread_getspecific(g_pool_key);
    if (pool) return pool;
    pool = (work_pool *)calloc(1, sizeof *pool);
    if (!pool) return NULL;
    pthread_mutex_init(&pool->mu, NULL);
    pthread_cond_init(&pool->start_cv, NULL);
    pthread_cond_init(&pool->done_cv, NULL);
    pthread_cond_init(&pool->ready_cv, NULL);
    if (pthread_setspecific(g_pool_key, pool) != 0) {
        pool_destroy(pool);
        return NULL;
    }
    return pool;
}

static void *pool_worker_main(void *arg) {
    pool_worker *w = (pool_worker *)arg;
    work_pool *pool = w->pool;
    unsigned long seen;

    pin_current_thread(w->tid);
    pthread_mutex_lock(&pool->mu);
    seen = pool->gen;
    pool->ready++;
    pthread_cond_broadcast(&pool->ready_cv);
    for (;;) {
        solve_job *job = NULL;
        while (!pool->shutdown && pool->gen == seen) {
            pthread_cond_wait(&pool->start_cv, &pool->mu);
        }
        if (pool->shutdown) {
            pthread_mutex_unlock(&pool->mu);
            return NULL;
        }
        seen = pool->gen;
        if (w->tid < pool->active) job = pool->job;
        pthread_mutex_unlock(&pool->mu);
        if (job) {
            worker_loop(job, w->tid);
            pthread_mutex_lock(&pool->mu);
            if (--pool->pending == 0) pthread_cond_signal(&pool->done_cv);
            /* Keep the mutex held for the top of the loop. */
        } else {
            pthread_mutex_lock(&pool->mu);
        }
    }
}

/* Make sure the pool has at least `want` workers, up to POOL_MAX_THREADS.
 * Returns the number actually available (possibly 0 on failure). */
static int pool_grow(work_pool *pool, int want) {
    int created = 0;
    if (want > POOL_MAX_THREADS) want = POOL_MAX_THREADS;
    pthread_mutex_lock(&pool->mu);
    while (pool->nworkers < want) {
        int idx = pool->nworkers;
        int rc;
        pool->workers[idx].pool = pool;
        pool->workers[idx].tid = idx;
        pthread_mutex_unlock(&pool->mu);
        rc = pthread_create(&pool->workers[idx].thread, NULL,
                            pool_worker_main, &pool->workers[idx]);
        pthread_mutex_lock(&pool->mu);
        if (rc != 0) break;
        pool->nworkers++;
        created++;
    }
    while (created > 0 && pool->ready < pool->nworkers) {
        pthread_cond_wait(&pool->ready_cv, &pool->mu);
    }
    want = pool->nworkers;
    pthread_mutex_unlock(&pool->mu);
    return want;
}

/* Run `job` on the persistent pool. Updates job->threads to the number of
 * workers that will actually run it. Returns 0 on success, -1 when no worker
 * could be created (caller falls back to spawning). */
static int pool_run(solve_job *job) {
    work_pool *pool = pool_get();
    int n;
    if (!pool) return -1;
    n = pool_grow(pool, job->threads);
    if (n <= 0) return -1;
    if (n > job->threads) n = job->threads;
    job->threads = n;
    pthread_mutex_lock(&pool->mu);
    pool->job = job;
    pool->active = n;
    pool->pending = n;
    pool->gen++;
    pthread_cond_broadcast(&pool->start_cv);
    while (pool->pending > 0) {
        pthread_cond_wait(&pool->done_cv, &pool->mu);
    }
    pool->job = NULL;
    pthread_mutex_unlock(&pool->mu);
    return 0;
}

/* Adaptive thread count: tiny expected work does not repay waking many
 * workers, while a real search should use all requested threads. */
static int adaptive_threads(solve_job *job) {
    int t = job->threads;
    uint64_t expected;
    uint64_t t1, t2, t4;
    const char *off = getenv("ANUBIS_ADAPTIVE_THREADS");

    if (t <= 1) return 1;
    if (off && off[0] == '0' && off[1] == '\0') return t;
    if (job->mode == MODE_NIBBLES) {
        int d = job->difficulty;
        if (d <= 0) return 1;
        if (d >= 16) return t;
        expected = 1ull << (4 * d);
    } else if (job->mode == MODE_BITS) {
        int d = job->difficulty;
        if (d <= 0) return 1;
        if (d >= 32) return t;
        expected = 1ull << d;
    } else {
        return t;
    }
    if (job->hash == hash_argon2id) {
        if (expected <= 1) return 1;
        if (expected <= 4) return t < 2 ? t : 2;
        return t;
    }
    if (job->hash == hash_hashx) {
        t1 = 128;
        t2 = 1024;
        t4 = 4096;
    } else {
        t1 = 1024;
        t2 = 8192;
        t4 = 32768;
    }
    if (expected <= t1) return 1;
    if (expected <= t2) return t < 2 ? t : 2;
    if (expected <= t4) return t < 4 ? t : 4;
    return t;
}

/* Old spawn-per-solve path, kept as the fallback if the pool cannot start or
 * ANUBIS_THREAD_POOL=0 is set. */
static int spawn_search(solve_job *job, double t0, uint64_t *out_nonce,
                        char out_hex[65], double *out_ms) {
    pthread_t *tids = NULL;
    worker_arg *args = NULL;
    int i;
    int rc = ANUBIS_OK;

    tids = (pthread_t *)calloc((size_t)job->threads, sizeof(*tids));
    args = (worker_arg *)calloc((size_t)job->threads, sizeof(*args));
    if (!tids || !args) {
        rc = ANUBIS_ERR_INTERNAL;
        goto done;
    }
    for (i = 0; i < job->threads; i++) {
        args[i].job = job;
        args[i].tid = i;
        if (pthread_create(&tids[i], NULL, worker_entry, &args[i]) != 0) {
            job->threads = i;
            if (i == 0) rc = ANUBIS_ERR_INTERNAL;
            break;
        }
    }
    for (i = 0; i < job->threads; i++) {
        pthread_join(tids[i], NULL);
    }
    if (out_ms) *out_ms = (now_seconds() - t0) * 1000.0;
    if (job->found) {
        *out_nonce = job->nonce;
        to_hex(job->digest, 32, out_hex);
    } else if (job->error) {
        rc = ANUBIS_ERR_INTERNAL;
    } else if (rc == ANUBIS_OK) {
        rc = ANUBIS_ERR_UNSOLVED;
    }
done:
    free(tids);
    free(args);
    return rc;
}

/*
 * Run the threaded search. Returns ANUBIS_OK with *out_nonce / out_hex filled
 * in, ANUBIS_ERR_UNSOLVED on exhaustion/timeout, or an error code.
 */
static int run_search(solve_job *job, uint64_t *out_nonce, char out_hex[65],
                      double *out_ms) {
    int rc = ANUBIS_OK;
    double t0;
    const char *pool_off = getenv("ANUBIS_THREAD_POOL");

    pthread_mutex_init(&job->mu, NULL);
    job->threads = adaptive_threads(job);
    t0 = now_seconds();

    if (job->threads <= 1) {
        worker_loop(job, 0);
    } else if (pool_off && pool_off[0] == '0' && pool_off[1] == '\0') {
        rc = spawn_search(job, t0, out_nonce, out_hex, out_ms);
        pthread_mutex_destroy(&job->mu);
        return rc;
    } else if (pool_run(job) != 0) {
        rc = spawn_search(job, t0, out_nonce, out_hex, out_ms);
        pthread_mutex_destroy(&job->mu);
        return rc;
    }

    if (out_ms) {
        *out_ms = (now_seconds() - t0) * 1000.0;
    }

    if (job->found) {
        *out_nonce = job->nonce;
        to_hex(job->digest, 32, out_hex);
    } else if (job->error) {
        rc = ANUBIS_ERR_INTERNAL;
    } else {
        rc = ANUBIS_ERR_UNSOLVED;
    }
    pthread_mutex_destroy(&job->mu);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Public API: JavaScript fast/slow challenges (leading zero nibbles)  */
/* ------------------------------------------------------------------ */

/* Which kernel produced the last solve on this process: "avx512", "avx2",
 * "cpu", "shani", "cuda", "vulkan", "opencl", "levelzero", "tpu", "hashx",
 * "argon2id" or "meatrider". A user interface labels the work with it; no
 * verification path reads it, and a solve that falls back overwrites it. */
static const char *g_active_kernel = "cpu";

static void note_kernel(const char *name) {
    g_active_kernel = name;
}

ANUBIS_EXPORT
const char *anubis_active_kernel(void) {
    return g_active_kernel;
}

/* ------------------------------------------------------------------ */
/* GPU power: what the Intel GPU is clocked at, and raising its floor  */
/*                                                                     */
/* An iGPU clocks itself: userspace cannot ask i915 for a frequency.   */
/* What it can read is the RPS state under /sys/class/drm/cardN, and   */
/* what it can do with the right permission is raise gt_min_freq_mhz   */
/* to the boost clock, so the governor cannot idle down between        */
/* dispatches.  On a normal desktop those files are root-only, so the  */
/* attempt reports EACCES instead of pretending to be boosted.         */
/*                                                                     */
/* The measured reason this matters: on the same machine a cold GPU    */
/* retires command streams at ~10 M/s and a warm one at ~200 M/s; the  */
/* hashing rate moves 146 -> 265 M hashes/s between the two.           */
/* ------------------------------------------------------------------ */
#if defined(__linux__)
#include <dirent.h>
#include <errno.h>

static char g_gpu_card[32];
static int g_gpu_min_saved = -1;
static int g_gpu_boost_on;
static int g_gpu_looked;

#define GPU_SYSFS "/sys/class/drm"

static void gpu_find_card(void) {
    DIR *d;
    struct dirent *e;

    if (g_gpu_looked) {
        return;
    }
    g_gpu_looked = 1;
    d = opendir(GPU_SYSFS);
    if (!d) {
        return;
    }
    while ((e = readdir(d)) != NULL) {
        char path[512];
        FILE *f;

        if (strncmp(e->d_name, "card", 4) != 0 || !e->d_name[4] ||
            strlen(e->d_name) >= sizeof(g_gpu_card)) {
            continue;
        }
        snprintf(path, sizeof(path), GPU_SYSFS "/%s/gt_max_freq_mhz",
                 e->d_name);
        f = fopen(path, "r");
        if (f) {
            fclose(f);
            snprintf(g_gpu_card, sizeof(g_gpu_card), "%s", e->d_name);
            break;
        }
    }
    closedir(d);
}

static int gpu_read_int(const char *name) {
    char path[512];
    FILE *f;
    int v = -1;

    gpu_find_card();
    if (!g_gpu_card[0]) {
        return -1;
    }
    snprintf(path, sizeof(path), GPU_SYSFS "/%s/%s", g_gpu_card, name);
    f = fopen(path, "r");
    if (!f) {
        return -1;
    }
    if (fscanf(f, "%d", &v) != 1) {
        v = -1;
    }
    fclose(f);
    return v;
}

static int gpu_write_int(const char *name, int value) {
    char path[512];
    FILE *f;
    int rc = -1;

    gpu_find_card();
    if (!g_gpu_card[0]) {
        errno = ENODEV;
        return -1;
    }
    snprintf(path, sizeof(path), GPU_SYSFS "/%s/%s", g_gpu_card, name);
    f = fopen(path, "w");
    if (!f) {
        return -1;          /* EACCES on a stock system */
    }
    if (fprintf(f, "%d\n", value) > 0 && fflush(f) == 0 && !ferror(f)) {
        rc = 0;
    } else {
        errno = EIO;
    }
    if (fclose(f) != 0 && rc == 0) {
        rc = -1;
    }
    return rc;
}

/* Current GPU clock in MHz: the actual one when the driver reports it, the
 * requested one otherwise. 0 when there is no Intel GPU here. */
ANUBIS_EXPORT
int anubis_gpu_freq_mhz(void) {
    int v = gpu_read_int("gt_act_freq_mhz");

    if (v <= 0) {
        v = gpu_read_int("gt_cur_freq_mhz");
    }
    return v > 0 ? v : 0;
}

/* enable != 0: raise the frequency floor to the boost clock.
 * enable == 0: put the old floor back.
 * Returns 0 on success, -1 when the kernel or the permissions say no
 * (errno is EACCES for the usual "not root" case). */
ANUBIS_EXPORT
int anubis_gpu_boost(int enable) {
    int target, min;

    gpu_find_card();
    if (!g_gpu_card[0]) {
        errno = ENODEV;
        return -1;
    }
    if (!enable) {
        if (!g_gpu_boost_on || g_gpu_min_saved < 0) {
            return 0;
        }
        if (gpu_write_int("gt_min_freq_mhz", g_gpu_min_saved) != 0) {
            return -1;
        }
        g_gpu_boost_on = 0;
        g_gpu_min_saved = -1;
        return 0;
    }
    if (g_gpu_boost_on) {
        return 0;
    }
    target = gpu_read_int("gt_boost_freq_mhz");
    if (target <= 0) {
        target = gpu_read_int("gt_RP0_freq_mhz");
    }
    if (target <= 0) {
        target = gpu_read_int("gt_max_freq_mhz");
    }
    min = gpu_read_int("gt_min_freq_mhz");
    if (target <= 0) {
        errno = ENODEV;
        return -1;
    }
    if (min == target) {
        g_gpu_boost_on = 1;    /* already pinned by someone else */
        return 0;
    }
    if (gpu_write_int("gt_min_freq_mhz", target) != 0) {
        return -1;
    }
    g_gpu_min_saved = min;
    g_gpu_boost_on = 1;
    return 0;
}

/* A JSON snapshot of what the GPU is doing, for a UI or a benchmark. */
ANUBIS_EXPORT
const char *anubis_gpu_power_state(void) {
    static char buf[640];
    char profile[32] = "unknown";
    char path[512], *nl;
    FILE *f;
    int writable = 0;

    gpu_find_card();
    snprintf(path, sizeof(path), "/sys/firmware/acpi/platform_profile");
    f = fopen(path, "r");
    if (f) {
        if (fgets(profile, sizeof(profile), f)) {
            nl = strchr(profile, '\n');
            if (nl) {
                *nl = 0;
            }
        }
        fclose(f);
    }
    if (g_gpu_card[0]) {
        snprintf(path, sizeof(path), GPU_SYSFS "/%s/gt_min_freq_mhz",
                 g_gpu_card);
        writable = access(path, W_OK) == 0;
    }
    snprintf(buf, sizeof(buf),
             "{\"card\":\"%s\",\"cur_mhz\":%d,\"act_mhz\":%d,"
             "\"min_mhz\":%d,\"max_mhz\":%d,\"boost_mhz\":%d,"
             "\"rp0_mhz\":%d,\"rpn_mhz\":%d,\"writable\":%d,"
             "\"boost\":%d,\"profile\":\"%s\"}",
             g_gpu_card[0] ? g_gpu_card : "",
             gpu_read_int("gt_cur_freq_mhz"),
             gpu_read_int("gt_act_freq_mhz"),
             gpu_read_int("gt_min_freq_mhz"),
             gpu_read_int("gt_max_freq_mhz"),
             gpu_read_int("gt_boost_freq_mhz"),
             gpu_read_int("gt_RP0_freq_mhz"),
             gpu_read_int("gt_RPn_freq_mhz"),
             writable, g_gpu_boost_on, profile);
    return buf;
}

/* ANUBIS_GPU_BOOST=1 pins the floor at startup when the process may. */
__attribute__((constructor))
static void anubis_gpu_boost_init(void) {
    const char *v = getenv("ANUBIS_GPU_BOOST");

    if (v && *v && strcmp(v, "0") != 0 && strcmp(v, "off") != 0) {
        (void)anubis_gpu_boost(1);
    }
}
#else
ANUBIS_EXPORT
int anubis_gpu_freq_mhz(void) {
    return 0;
}

ANUBIS_EXPORT
int anubis_gpu_boost(int enable) {
    (void)enable;
    errno = ENOSYS;
    return -1;
}

ANUBIS_EXPORT
const char *anubis_gpu_power_state(void) {
    return "{}";
}
#endif

ANUBIS_EXPORT
int anubis_solve_nibbles(const char *challenge, int difficulty, int threads,
                         int64_t max_nonce, double budget_ms,
                         uint64_t *out_nonce, char *out_hex,
                         double *out_ms) {
    solve_job job;
    fast_ctx ctx;
    size_t clen;

    if (!challenge || !out_nonce || !out_hex) {
        return ANUBIS_ERR_ARG;
    }
    if (difficulty < 0 || difficulty > 64) {
        return ANUBIS_ERR_ARG;
    }
    if (threads < 1) {
        threads = 1;
    }
    if (threads > 256) {
        threads = 256;
    }

    memset(&job, 0, sizeof(job));
    job.mode = MODE_NIBBLES;
    job.hash = hash_fast;
    job.hash_ctx = &ctx;
    job.check_mask = 0x3ffu;
    job.difficulty = difficulty;
    job.threads = threads;
    if (budget_ms > 0.0) {
        job.deadline = now_seconds() + budget_ms / 1000.0;
    }

    clen = strlen(challenge);
    sha256_init(&ctx.base);
    sha256_update(&ctx.base, challenge, clen);

    job.batch_lanes = 0;
    if (clen % 64u == 0) {
        job.batch_lanes = anubis_batch_lanes();
    }
    job.batch_kind = job.batch_lanes ? BATCH_DECIMALS : BATCH_NONE;
    job.bctx.mid = ctx.base.h;
    job.bctx.prefix_len = clen;
    job.bctx.use_le = 0;

    /* max_nonce is accepted for API symmetry; the search is unbounded like
     * the browser implementation (nonce is a JS Number, printed in decimal). */
    (void)max_nonce;

#if defined(ANUBIS_HAVE_PTX)
    if (backend_allowed(A_FAST, "ptx") && clen % 64u == 0 &&
        ptx_sha_wanted() && anubis_ptx_available()) {
        uint64_t expected = 1;
        int i;
        for (i = 0; i < difficulty && i < 40; i++) {
            expected *= 16;
        }
        if (expected >= ptx_min_work(0)) {
            uint32_t gnonce = 0;
            char ghex[65];
            double gms = 0.0;
            uint64_t cap = expected < (0xFFFFFFFFull / 8)
                               ? expected * 8
                               : 0xFFFFFFFFull;
            note_kernel("ptx");
            double gstart = now_seconds();
            int grc = anubis_ptx_solve(ctx.base.h, (uint32_t)clen, 0, 0,
                                       difficulty, 0, cap, budget_ms, &gnonce,
                                       ghex, &gms);
            if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
                return ANUBIS_ERR_UNSOLVED;
            }
            if (grc == 0 &&
                gpu_hit_ok_nibbles(challenge, gnonce, difficulty, ghex)) {
                *out_nonce = gnonce;
                memcpy(out_hex, ghex, 65);
                if (out_ms != NULL) {
                    *out_ms = gms;
                }
                return ANUBIS_OK;
            }
        }
    }
#endif

#if defined(ANUBIS_HAVE_CUDA)
    if (backend_allowed(A_FAST, "cuda") && clen % 64u == 0 &&
        anubis_cuda_available()) {
        uint64_t expected = 1;
        int i;
        for (i = 0; i < difficulty && i < 40; i++) {
            expected *= 16;
        }
        if (expected >= cuda_min_work(0)) {
            uint32_t gnonce = 0;
            char ghex[65];
            double gms = 0.0;
            uint64_t cap = expected < (0xFFFFFFFFull / 8)
                               ? expected * 8
                               : 0xFFFFFFFFull;
            double gstart = now_seconds();
            int grc = anubis_cuda_solve(ctx.base.h, (uint32_t)clen, 0, 0,
                                        difficulty, 0, cap, budget_ms,
                                        &gnonce, ghex, &gms);
            if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
                return ANUBIS_ERR_UNSOLVED;
            }
            if (grc == 0 &&
                gpu_hit_ok_nibbles(challenge, gnonce, difficulty, ghex)) {
                *out_nonce = gnonce;
                memcpy(out_hex, ghex, 65);
                if (out_ms != NULL) {
                    *out_ms = gms;
                }
                return ANUBIS_OK;
            }
        }
    }
#endif

#if defined(ANUBIS_HAVE_I915)
    if (backend_allowed(A_FAST, "i915") && clen % 64u <= 35u &&
        anubis_i915_available()) {
        uint64_t expected = 1;
        int i;
        for (i = 0; i < difficulty && i < 40; i++) {
            expected *= 16;
        }
        if (expected >= i915_min_work(0)) {
            uint32_t gnonce = 0;
            char ghex[65];
            double gms = 0.0;
            uint64_t cap = expected < (0xFFFFFFFFull / 8)
                               ? expected * 8
                               : 0xFFFFFFFFull;
            note_kernel("i915");
            double gstart = now_seconds();
            int grc = anubis_i915_solve(ctx.base.h, (const uint8_t *)challenge,
                                        (uint32_t)clen, 0, 0, difficulty, 0,
                                        cap, budget_ms, &gnonce, ghex, &gms);
            if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
                return ANUBIS_ERR_UNSOLVED;
            }
            if (grc == 0 &&
                gpu_hit_ok_nibbles(challenge, gnonce, difficulty, ghex)) {
                *out_nonce = gnonce;
                memcpy(out_hex, ghex, 65);
                if (out_ms != NULL) {
                    *out_ms = gms;
                }
                return ANUBIS_OK;
            }
        }
    }
#endif

#if defined(ANUBIS_HAVE_LEVELZERO)
    if (backend_allowed(A_FAST, "levelzero") && clen % 64u == 0 &&
        anubis_l0_available()) {
        uint64_t expected = 1;
        int i;
        for (i = 0; i < difficulty && i < 40; i++) {
            expected *= 16;
        }
        if (expected >= l0_min_work(0)) {
            uint32_t gnonce = 0;
            char ghex[65];
            double gms = 0.0;
            uint64_t cap = expected < (0xFFFFFFFFull / 8)
                               ? expected * 8
                               : 0xFFFFFFFFull;
            double gstart = now_seconds();
            int grc = anubis_l0_solve(ctx.base.h, (uint32_t)clen, 0, 0,
                                      difficulty, 0, cap, budget_ms, &gnonce,
                                      ghex, &gms);
            if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
                return ANUBIS_ERR_UNSOLVED;
            }
            if (grc == 0 &&
                gpu_hit_ok_nibbles(challenge, gnonce, difficulty, ghex)) {
                *out_nonce = gnonce;
                memcpy(out_hex, ghex, 65);
                if (out_ms != NULL) {
                    *out_ms = gms;
                }
                return ANUBIS_OK;
            }
        }
    }
#endif

#if defined(ANUBIS_HAVE_VULKAN)
    if (backend_allowed(A_FAST, "vulkan") && clen % 64u == 0 &&
        anubis_vulkan_available()) {
        uint64_t expected = 1;
        int i;
        for (i = 0; i < difficulty && i < 40; i++) {
            expected *= 16;
        }
        if (expected >= vulkan_min_work(0)) {
            uint32_t gnonce = 0;
            char ghex[65];
            double gms = 0.0;
            uint64_t cap = expected < (0xFFFFFFFFull / 8)
                               ? expected * 8
                               : 0xFFFFFFFFull;
            double gstart = now_seconds();
            int grc = anubis_vulkan_solve(ctx.base.h, (uint32_t)clen, 0, 0,
                                          difficulty, 0, cap, budget_ms,
                                          &gnonce, ghex, &gms);
            if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
                return ANUBIS_ERR_UNSOLVED;
            }
            if (grc == 0 &&
                gpu_hit_ok_nibbles(challenge, gnonce, difficulty, ghex)) {
                *out_nonce = gnonce;
                memcpy(out_hex, ghex, 65);
                if (out_ms != NULL) {
                    *out_ms = gms;
                }
                return ANUBIS_OK;
            }
        }
    }
#endif

#if defined(ANUBIS_HAVE_OPENCL)
    if (backend_allowed(A_FAST, "opencl") && clen % 64u <= 35u &&
        opencl_enabled() && anubis_opencl_available()) {
        uint64_t expected = 1;
        int i;
        for (i = 0; i < difficulty && i < 40; i++) {
            expected *= 16;
        }
        if (expected >= opencl_min_work(0)) {
            uint32_t gnonce = 0;
            char ghex[65];
            double gms = 0.0;
            uint64_t cap = expected < (0xFFFFFFFFull / 8)
                               ? expected * 8
                               : 0xFFFFFFFFull;
            double gstart = now_seconds();
            int grc = anubis_opencl_solve(ctx.base.h, (const uint8_t *)challenge,
                                          (uint32_t)clen, 0, 0, difficulty, 0,
                                          cap, budget_ms, &gnonce, ghex, &gms);
            if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
                return ANUBIS_ERR_UNSOLVED;
            }
            if (grc == 0 &&
                gpu_hit_ok_nibbles(challenge, gnonce, difficulty, ghex)) {
                *out_nonce = gnonce;
                memcpy(out_hex, ghex, 65);
                if (out_ms != NULL) {
                    *out_ms = gms;
                }
                return ANUBIS_OK;
            }
        }
    }
#endif

    if (g_bench_strict && !pref_is_cpu(A_FAST)) {
        return ANUBIS_ERR_UNSOLVED;
    }
    note_kernel(anubis_batch_name(job.batch_lanes));
    return run_search(&job, out_nonce, out_hex, out_ms);
}

ANUBIS_EXPORT
int anubis_verify_nibbles(const char *challenge, uint64_t nonce, int difficulty,
                          char *out_hex) {
    sha256_ctx c;
    uint8_t digest[32];
    char num[24];
    int n;

    if (!challenge || !out_hex) {
        return ANUBIS_ERR_ARG;
    }
    if (difficulty < 0 || difficulty > 64) {
        return ANUBIS_ERR_ARG;
    }

    sha256_init(&c);
    sha256_update(&c, challenge, strlen(challenge));
    n = u64_to_dec(nonce, num);
    sha256_update(&c, num, (size_t)n);
    sha256_final(&c, digest);
    to_hex(digest, 32, out_hex);

    return nibbles_ok(digest, difficulty) ? ANUBIS_OK : ANUBIS_ERR_UNSOLVED;
}

/* ------------------------------------------------------------------ */
/* Public API: WASM sha256 challenge (leading zero bits)               */
/* ------------------------------------------------------------------ */

ANUBIS_EXPORT
int anubis_solve_bits(const char *challenge_hex, int difficulty, int threads,
                      double budget_ms, uint32_t *out_nonce, char *out_hex,
                      double *out_ms) {
    solve_job job;
    bits_ctx ctx;
    uint8_t raw[4096];
    size_t raw_len = 0;
    uint64_t nonce64 = 0;
    int rc;

    if (!challenge_hex || !out_nonce || !out_hex) {
        return ANUBIS_ERR_ARG;
    }
    if (difficulty < 0 || difficulty > 256) {
        return ANUBIS_ERR_ARG;
    }
    if (threads < 1) {
        threads = 1;
    }
    if (threads > 256) {
        threads = 256;
    }

    rc = hex_decode(challenge_hex, raw, sizeof(raw), &raw_len);
    if (rc != ANUBIS_OK) {
        return rc;
    }

    memset(&job, 0, sizeof(job));
    job.mode = MODE_BITS;
    job.hash = hash_bits;
    job.hash_ctx = &ctx;
    job.check_mask = 0x3ffu;
    job.difficulty = difficulty;
    job.threads = threads;
    if (budget_ms > 0.0) {
        job.deadline = now_seconds() + budget_ms / 1000.0;
    }

    ctx.use_le = raw_len > 0 && raw[raw_len - 1] >= 0x80;
    sha256_init(&ctx.base);
    sha256_update(&ctx.base, raw, raw_len);

    job.batch_lanes = 0;
    if (raw_len % 64u == 0) {
        job.batch_lanes = anubis_batch_lanes();
    }
    job.batch_kind = job.batch_lanes ? BATCH_FIXED4 : BATCH_NONE;
    job.bctx.mid = ctx.base.h;
    job.bctx.prefix_len = raw_len;
    job.bctx.use_le = ctx.use_le;

#if defined(ANUBIS_HAVE_PTX)
    if (backend_allowed(A_SHA, "ptx") && raw_len % 64u == 0 &&
        ptx_sha_wanted() && anubis_ptx_available()) {
        uint64_t expected = 1;
        int i;
        for (i = 0; i < difficulty && i < 40; i++) {
            expected *= 2;
        }
        if (expected >= ptx_min_work(1)) {
            uint32_t gnonce = 0;
            char ghex[65];
            double gms = 0.0;
            uint64_t cap = expected < (0xFFFFFFFFull / 8)
                               ? expected * 8
                               : 0xFFFFFFFFull;
            note_kernel("ptx");
            double gstart = now_seconds();
            int grc = anubis_ptx_solve(ctx.base.h, (uint32_t)raw_len, 1,
                                       ctx.use_le, difficulty, 1, cap,
                                       budget_ms, &gnonce, ghex, &gms);
            if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
                return ANUBIS_ERR_UNSOLVED;
            }
            if (grc == 0 &&
                gpu_hit_ok_bits(challenge_hex, gnonce, difficulty, ghex)) {
                *out_nonce = gnonce;
                memcpy(out_hex, ghex, 65);
                if (out_ms != NULL) {
                    *out_ms = gms;
                }
                return ANUBIS_OK;
            }
        }
    }
#endif

#if defined(ANUBIS_HAVE_CUDA)
    if (backend_allowed(A_SHA, "cuda") && raw_len % 64u == 0 &&
        anubis_cuda_available()) {
        uint64_t expected = 1;
        int i;
        for (i = 0; i < difficulty && i < 40; i++) {
            expected *= 2;
        }
        if (expected >= cuda_min_work(1)) {
            uint32_t gnonce = 0;
            char ghex[65];
            double gms = 0.0;
            uint64_t cap = expected < (0xFFFFFFFFull / 8)
                               ? expected * 8
                               : 0xFFFFFFFFull;
            note_kernel("cuda");
            double gstart = now_seconds();
            int grc = anubis_cuda_solve(ctx.base.h, (uint32_t)raw_len, 1,
                                        ctx.use_le, difficulty, 1, cap,
                                        budget_ms, &gnonce, ghex, &gms);
            if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
                return ANUBIS_ERR_UNSOLVED;
            }
            if (grc == 0 &&
                gpu_hit_ok_bits(challenge_hex, gnonce, difficulty, ghex)) {
                *out_nonce = gnonce;
                memcpy(out_hex, ghex, 65);
                if (out_ms != NULL) {
                    *out_ms = gms;
                }
                return ANUBIS_OK;
            }
        }
    }
#endif

#if defined(ANUBIS_HAVE_I915)
    if (backend_allowed(A_SHA, "i915") && raw_len % 64u <= 51u &&
        anubis_i915_available()) {
        uint64_t expected = 1;
        int i;
        for (i = 0; i < difficulty && i < 40; i++) {
            expected *= 2;
        }
        if (expected >= i915_min_work(1)) {
            uint32_t gnonce = 0;
            char ghex[65];
            double gms = 0.0;
            uint64_t cap = expected < (0xFFFFFFFFull / 8)
                               ? expected * 8
                               : 0xFFFFFFFFull;
            note_kernel("i915");
            double gstart = now_seconds();
            int grc = anubis_i915_solve(ctx.base.h, raw, (uint32_t)raw_len,
                                        1, ctx.use_le, difficulty, 1,
                                        cap, budget_ms, &gnonce, ghex, &gms);
            if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
                return ANUBIS_ERR_UNSOLVED;
            }
            if (grc == 0 &&
                gpu_hit_ok_bits(challenge_hex, gnonce, difficulty, ghex)) {
                *out_nonce = gnonce;
                memcpy(out_hex, ghex, 65);
                if (out_ms != NULL) {
                    *out_ms = gms;
                }
                return ANUBIS_OK;
            }
        }
    }
#endif

#if defined(ANUBIS_HAVE_LEVELZERO)
    if (backend_allowed(A_SHA, "levelzero") && raw_len % 64u == 0 &&
        anubis_l0_available()) {
        uint64_t expected = 1;
        int i;
        for (i = 0; i < difficulty && i < 40; i++) {
            expected *= 2;
        }
        if (expected >= l0_min_work(1)) {
            uint32_t gnonce = 0;
            char ghex[65];
            double gms = 0.0;
            uint64_t cap = expected < (0xFFFFFFFFull / 8)
                               ? expected * 8
                               : 0xFFFFFFFFull;
            note_kernel("levelzero");
            double gstart = now_seconds();
            int grc = anubis_l0_solve(ctx.base.h, (uint32_t)raw_len, 1,
                                      ctx.use_le, difficulty, 1, cap,
                                      budget_ms, &gnonce, ghex, &gms);
            if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
                return ANUBIS_ERR_UNSOLVED;
            }
            if (grc == 0 &&
                gpu_hit_ok_bits(challenge_hex, gnonce, difficulty, ghex)) {
                *out_nonce = gnonce;
                memcpy(out_hex, ghex, 65);
                if (out_ms != NULL) {
                    *out_ms = gms;
                }
                return ANUBIS_OK;
            }
        }
    }
#endif

#if defined(ANUBIS_HAVE_VULKAN)
    if (backend_allowed(A_SHA, "vulkan") && raw_len % 64u == 0 &&
        anubis_vulkan_available()) {
        uint64_t expected = 1;
        int i;
        for (i = 0; i < difficulty && i < 40; i++) {
            expected *= 2;
        }
        if (expected >= vulkan_min_work(0)) {
            uint32_t gnonce = 0;
            char ghex[65];
            double gms = 0.0;
            uint64_t cap = expected < (0xFFFFFFFFull / 8)
                               ? expected * 8
                               : 0xFFFFFFFFull;
            note_kernel("vulkan");
            double gstart = now_seconds();
            int grc = anubis_vulkan_solve(ctx.base.h, (uint32_t)raw_len, 1,
                                          ctx.use_le, difficulty, 1, cap,
                                          budget_ms, &gnonce, ghex, &gms);
            if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
                return ANUBIS_ERR_UNSOLVED;
            }
            if (grc == 0 &&
                gpu_hit_ok_bits(challenge_hex, gnonce, difficulty, ghex)) {
                *out_nonce = gnonce;
                memcpy(out_hex, ghex, 65);
                if (out_ms != NULL) {
                    *out_ms = gms;
                }
                return ANUBIS_OK;
            }
        }
    }
#endif

#if defined(ANUBIS_HAVE_OPENCL)
    if (backend_allowed(A_SHA, "opencl") && raw_len % 64u <= 51u &&
        opencl_enabled() && anubis_opencl_available()) {
        uint64_t expected = 1;
        int i;
        for (i = 0; i < difficulty && i < 40; i++) {
            expected *= 2;
        }
        if (expected >= opencl_min_work(1)) {
            uint32_t gnonce = 0;
            char ghex[65];
            double gms = 0.0;
            uint64_t cap = expected < (0xFFFFFFFFull / 8)
                               ? expected * 8
                               : 0xFFFFFFFFull;
            note_kernel("opencl");
            double gstart = now_seconds();
            int grc = anubis_opencl_solve(ctx.base.h, raw, (uint32_t)raw_len,
                                          1, ctx.use_le, difficulty, 1, cap,
                                          budget_ms, &gnonce, ghex, &gms);
            if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
                return ANUBIS_ERR_UNSOLVED;
            }
            if (grc == 0 &&
                gpu_hit_ok_bits(challenge_hex, gnonce, difficulty, ghex)) {
                *out_nonce = gnonce;
                memcpy(out_hex, ghex, 65);
                if (out_ms != NULL) {
                    *out_ms = gms;
                }
                return ANUBIS_OK;
            }
        }
    }
#endif

#if defined(ANUBIS_HAVE_TPU)
    /* One 64-byte block per nonce is the shape the TPU is good at, so this
     * path takes the raw challenge and has the same 51-byte limit as OpenCL. */
    if (backend_allowed(A_SHA, "tpu") && raw_len > 0 &&
        raw_len + 4 <= 55 && tpu_enabled() && anubis_tpu_available()) {
        uint64_t expected = 1;
        int i;
        for (i = 0; i < difficulty && i < 40; i++) {
            expected *= 2;
        }
        if (expected >= tpu_min_work(1)) {
            uint32_t gnonce = 0;
            char ghex[65];
            double gms = 0.0;
            uint64_t cap = expected < (0xFFFFFFFFull / 8)
                               ? expected * 8
                               : 0xFFFFFFFFull;
            note_kernel("tpu");
            double gstart = now_seconds();
            int grc = anubis_tpu_solve(raw, (uint32_t)raw_len, difficulty,
                                       ctx.use_le, cap, budget_ms, &gnonce,
                                       ghex, &gms);
            if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
                return ANUBIS_ERR_UNSOLVED;
            }
            if (grc == 0 &&
                tpu_hit_ok_bits(challenge_hex, gnonce, difficulty, ghex)) {
                *out_nonce = gnonce;
                memcpy(out_hex, ghex, 65);
                if (out_ms != NULL) {
                    *out_ms = gms;
                }
                return ANUBIS_OK;
            }
        }
    }
#endif

    if (g_bench_strict && !pref_is_cpu(A_SHA)) {
        return ANUBIS_ERR_UNSOLVED;
    }
    note_kernel(anubis_batch_name(job.batch_lanes));
    rc = run_search(&job, &nonce64, out_hex, out_ms);
    if (rc == ANUBIS_OK) {
        *out_nonce = (uint32_t)nonce64;
    }
    return rc;
}

ANUBIS_EXPORT
int anubis_verify_bits(const char *challenge_hex, uint32_t nonce, int difficulty,
                       char *out_hex) {
    sha256_ctx c;
    uint8_t raw[4096];
    size_t raw_len = 0;
    uint8_t digest[32];
    uint8_t suffix[4];
    int use_le;
    int rc;

    if (!challenge_hex || !out_hex) {
        return ANUBIS_ERR_ARG;
    }
    if (difficulty < 0 || difficulty > 256) {
        return ANUBIS_ERR_ARG;
    }

    rc = hex_decode(challenge_hex, raw, sizeof(raw), &raw_len);
    if (rc != ANUBIS_OK) {
        return rc;
    }
    use_le = raw_len > 0 && raw[raw_len - 1] >= 0x80;

    if (use_le) {
        suffix[0] = (uint8_t)nonce;
        suffix[1] = (uint8_t)(nonce >> 8);
        suffix[2] = (uint8_t)(nonce >> 16);
        suffix[3] = (uint8_t)(nonce >> 24);
    } else {
        suffix[0] = (uint8_t)(nonce >> 24);
        suffix[1] = (uint8_t)(nonce >> 16);
        suffix[2] = (uint8_t)(nonce >> 8);
        suffix[3] = (uint8_t)nonce;
    }

    sha256_init(&c);
    sha256_update(&c, raw, raw_len);
    sha256_update(&c, suffix, 4);
    sha256_final(&c, digest);
    to_hex(digest, 32, out_hex);

    return bits_ok(digest, difficulty) ? ANUBIS_OK : ANUBIS_ERR_UNSOLVED;
}

/* ------------------------------------------------------------------ */
/* Public API: WASM argon2id challenge (leading zero bits)             */
/* ------------------------------------------------------------------ */

/* argon2::Argon2::default() uses m=19456 KiB, so each worker needs ~19 MiB. */
#define ANUBIS_ARGON2_THREADS_MAX 64

static int argon2id_digest(const uint8_t *raw, size_t raw_len, uint32_t nonce,
                           uint8_t out[32]) {
    uint8_t salt[8];
    int use_le = raw_len > 0 && raw[raw_len - 1] >= 0x80;
    uint64_t n = (uint64_t)nonce;
    int i;

    for (i = 0; i < 8; i++) {
        salt[i] = use_le ? (uint8_t)(n >> (8 * i))
                         : (uint8_t)(n >> (8 * (7 - i)));
    }

    return argon2id_hash_raw(2, 19456, 1, raw, raw_len, salt, sizeof(salt),
                             out, 32) == ARGON2_OK
               ? ANUBIS_OK
               : ANUBIS_ERR_INTERNAL;
}

ANUBIS_EXPORT
int anubis_solve_argon2id(const char *challenge_hex, int difficulty, int threads,
                          double budget_ms, uint32_t *out_nonce, char *out_hex,
                          double *out_ms) {
    solve_job job;
    argon_ctx ctx;
    uint8_t raw[4096];
    size_t raw_len = 0;
    uint64_t nonce64 = 0;
    int rc;

    if (!challenge_hex || !out_nonce || !out_hex) {
        return ANUBIS_ERR_ARG;
    }
    if (difficulty < 0 || difficulty > 256) {
        return ANUBIS_ERR_ARG;
    }
    if (threads < 1) {
        threads = 1;
    }
    if (threads > ANUBIS_ARGON2_THREADS_MAX) {
        threads = ANUBIS_ARGON2_THREADS_MAX;
    }

    rc = hex_decode(challenge_hex, raw, sizeof(raw), &raw_len);
    if (rc != ANUBIS_OK) {
        return rc;
    }

    memset(&job, 0, sizeof(job));
    job.mode = MODE_BITS;
    job.hash = hash_argon2id;
    job.hash_ctx = &ctx;
    job.check_mask = 0; /* one Argon2 hash is milliseconds: check every loop */
    job.difficulty = difficulty;
    job.threads = threads;
    if (budget_ms > 0.0) {
        job.deadline = now_seconds() + budget_ms / 1000.0;
    }

    ctx.data = raw;
    ctx.len = raw_len;
    ctx.use_le = raw_len > 0 && raw[raw_len - 1] >= 0x80;

#if defined(ANUBIS_HAVE_CUDA)
    if (backend_allowed(A_ARGON, "cuda") && gpu_argon2_enabled() &&
        anubis_cuda_argon2_available()) {
        uint64_t expected = 1;
        uint64_t cap;
        uint32_t gnonce = 0;
        char ghex[65];
        double gms = 0.0;
        int i;
        for (i = 0; i < difficulty && i < 32; i++) {
            expected *= 2;
        }
        cap = expected < (0xFFFFFFFFull / 8) ? expected * 8 : 0xFFFFFFFFull;
        double gstart = now_seconds();
        int grc = anubis_cuda_argon2_solve(raw, raw_len, ctx.use_le, difficulty,
                                           cap, budget_ms, &gnonce, ghex, &gms);
        if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
            return ANUBIS_ERR_UNSOLVED;
        }
        if (grc == 0 &&
            gpu_hit_ok_argon2id(challenge_hex, gnonce, difficulty, ghex)) {
            *out_nonce = gnonce;
            memcpy(out_hex, ghex, 65);
            if (out_ms != NULL) {
                *out_ms = gms;
            }
            return ANUBIS_OK;
        }
    }
#endif

#if defined(ANUBIS_HAVE_LEVELZERO)
    if (backend_allowed(A_ARGON, "levelzero") && gpu_argon2_enabled() &&
        anubis_l0_argon2_available()) {
        uint64_t expected = 1;
        uint64_t cap;
        uint32_t gnonce = 0;
        char ghex[65];
        double gms = 0.0;
        int i;
        for (i = 0; i < difficulty && i < 32; i++) {
            expected *= 2;
        }
        cap = expected < (0xFFFFFFFFull / 8) ? expected * 8 : 0xFFFFFFFFull;
        double gstart = now_seconds();
        int grc = anubis_l0_argon2_solve(raw, raw_len, ctx.use_le, difficulty,
                                         cap, budget_ms, &gnonce, ghex, &gms);
        if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
            return ANUBIS_ERR_UNSOLVED;
        }
        if (grc == 0 &&
            gpu_hit_ok_argon2id(challenge_hex, gnonce, difficulty, ghex)) {
            *out_nonce = gnonce;
            memcpy(out_hex, ghex, 65);
            if (out_ms != NULL) {
                *out_ms = gms;
            }
            return ANUBIS_OK;
        }
    }
#endif

#if defined(ANUBIS_HAVE_VULKAN)
    if (backend_allowed(A_ARGON, "vulkan") && gpu_argon2_enabled() &&
        anubis_vulkan_argon2_available()) {
        uint64_t expected = 1;
        uint64_t cap;
        uint32_t gnonce = 0;
        char ghex[65];
        double gms = 0.0;
        int i;
        for (i = 0; i < difficulty && i < 32; i++) {
            expected *= 2;
        }
        cap = expected < (0xFFFFFFFFull / 8) ? expected * 8 : 0xFFFFFFFFull;
        double gstart = now_seconds();
        int grc = anubis_vulkan_argon2_solve(raw, raw_len, ctx.use_le,
                                             difficulty, cap, budget_ms,
                                             &gnonce, ghex, &gms);
        if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
            return ANUBIS_ERR_UNSOLVED;
        }
        if (grc == 0 &&
            gpu_hit_ok_argon2id(challenge_hex, gnonce, difficulty, ghex)) {
            *out_nonce = gnonce;
            memcpy(out_hex, ghex, 65);
            if (out_ms != NULL) {
                *out_ms = gms;
            }
            return ANUBIS_OK;
        }
    }
#endif

    if (g_bench_strict && !pref_is_cpu(A_ARGON)) {
        return ANUBIS_ERR_UNSOLVED;
    }
    note_kernel("argon2id");
    rc = run_search(&job, &nonce64, out_hex, out_ms);
    if (rc == ANUBIS_OK) {
        *out_nonce = (uint32_t)nonce64;
    }
    return rc;
}

ANUBIS_EXPORT
int anubis_verify_argon2id(const char *challenge_hex, uint32_t nonce,
                           int difficulty, char *out_hex) {
    uint8_t raw[4096];
    size_t raw_len = 0;
    uint8_t digest[32];
    int rc;

    if (!challenge_hex || !out_hex) {
        return ANUBIS_ERR_ARG;
    }
    if (difficulty < 0 || difficulty > 256) {
        return ANUBIS_ERR_ARG;
    }

    rc = hex_decode(challenge_hex, raw, sizeof(raw), &raw_len);
    if (rc != ANUBIS_OK) {
        return rc;
    }
    rc = argon2id_digest(raw, raw_len, nonce, digest);
    if (rc != ANUBIS_OK) {
        return rc;
    }
    to_hex(digest, 32, out_hex);

    return bits_ok(digest, difficulty) ? ANUBIS_OK : ANUBIS_ERR_UNSOLVED;
}

/* ------------------------------------------------------------------ */
/* Public API: WASM hashx challenge (leading zero bits)                */
/* ------------------------------------------------------------------ */

ANUBIS_EXPORT
int anubis_solve_hashx(const char *challenge_hex, int difficulty, int threads,
                       double budget_ms, uint32_t *out_nonce, char *out_hex,
                       double *out_ms) {
    solve_job job;
    hashx_ctx ctx;
    uint8_t raw[4096];
    size_t raw_len = 0;
    uint64_t nonce64 = 0;
    void *state = NULL;
    size_t state_size = 0;
    int rc;

    if (!challenge_hex || !out_nonce || !out_hex) {
        return ANUBIS_ERR_ARG;
    }
    if (difficulty < 0 || difficulty > 256) {
        return ANUBIS_ERR_ARG;
    }
    if (threads < 1) {
        threads = 1;
    }
    if (threads > 256) {
        threads = 256;
    }

    rc = hex_decode(challenge_hex, raw, sizeof(raw), &raw_len);
    if (rc != ANUBIS_OK) {
        return rc;
    }

    rc = hashx_init(raw, raw_len, &state, &state_size);
    if (rc != 0) {
        return ANUBIS_ERR_INTERNAL;
    }

    memset(&job, 0, sizeof(job));
    job.mode = MODE_BITS;
    job.hash = hash_hashx;
    job.hash_ctx = &ctx;
    job.check_mask = 0x3ffu;
    job.difficulty = difficulty;
    job.threads = threads;
    if (budget_ms > 0.0) {
        job.deadline = now_seconds() + budget_ms / 1000.0;
    }

    ctx.state = state;
    ctx.size = state_size;

#if defined(ANUBIS_HAVE_PTX)
    /* The program-specialized PTX kernel is the fastest HashX accelerator
     * this library has (24.5x the CUDA interpreter on one T4), so it goes
     * ahead of CUDA inside the same opt-in. If the driver rejects a generated
     * kernel, the interpreter in the same .so is the second try. */
    if (backend_allowed(A_HASHX, "ptx") && gpu_hashx_enabled() &&
        anubis_ptx_hashx_jit_available()) {
        uint64_t expected = 1;
        uint64_t cap;
        uint32_t gnonce = 0;
        char ghex[65];
        double gms = 0.0;
        int i;
        int grc;

        for (i = 0; i < difficulty && i < 32; i++) {
            expected *= 2;
        }
        cap = expected < (0xFFFFFFFFull / 8) ? expected * 8 : 0xFFFFFFFFull;
        note_kernel("ptx");
        double gstart = now_seconds();
        grc = anubis_ptx_hashx_solve_state(state, state_size, difficulty, cap,
                                           budget_ms,
                                           anubis_ptx_hashx_jit_enabled_for(
                                               difficulty),
                                           &gnonce, ghex, &gms);
        if (grc < 0 && anubis_ptx_hashx_available()) {
            grc = anubis_ptx_hashx_solve_state(state, state_size, difficulty,
                                               cap, budget_ms, 0, &gnonce,
                                               ghex, &gms);
        }
        if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
            hashx_free(state);
            return ANUBIS_ERR_UNSOLVED;
        }
        if (grc == 0 &&
            gpu_hit_ok_hashx(challenge_hex, gnonce, difficulty, ghex)) {
            hashx_free(state);
            *out_nonce = gnonce;
            memcpy(out_hex, ghex, 65);
            if (out_ms != NULL) {
                *out_ms = gms;
            }
            return ANUBIS_OK;
        }
    }
#endif

#if defined(ANUBIS_HAVE_CUDA)
    if (backend_allowed(A_HASHX, "cuda") && gpu_hashx_enabled() &&
        anubis_cuda_hashx_available()) {
        uint64_t expected = 1;
        uint64_t cap;
        uint32_t gnonce = 0;
        char ghex[65];
        double gms = 0.0;
        int i;
        for (i = 0; i < difficulty && i < 32; i++) {
            expected *= 2;
        }
        cap = expected < (0xFFFFFFFFull / 8) ? expected * 8 : 0xFFFFFFFFull;
        double gstart = now_seconds();
        int grc = anubis_cuda_hashx_solve(state, state_size, difficulty, cap,
                                          budget_ms, &gnonce, ghex, &gms);
        if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
            hashx_free(state);
            return ANUBIS_ERR_UNSOLVED;
        }
        if (grc == 0 &&
            gpu_hit_ok_hashx(challenge_hex, gnonce, difficulty, ghex)) {
            hashx_free(state);
            *out_nonce = gnonce;
            memcpy(out_hex, ghex, 65);
            if (out_ms != NULL) {
                *out_ms = gms;
            }
            return ANUBIS_OK;
        }
    }
#endif

#if defined(ANUBIS_HAVE_I915)
    if (backend_allowed(A_HASHX, "i915") && i915_hashx_enabled() &&
        anubis_i915_available()) {
        uint64_t expected = 1;
        uint64_t cap;
        uint32_t gnonce = 0;
        char ghex[65];
        double gms = 0.0;
        int i;
        for (i = 0; i < difficulty && i < 32; i++) {
            expected *= 2;
        }
        cap = expected < (0xFFFFFFFFull / 8) ? expected * 8 : 0xFFFFFFFFull;
        note_kernel("i915");
        double gstart = now_seconds();
        int grc = anubis_i915_hashx_solve(state, state_size, difficulty, cap,
                                          budget_ms, &gnonce, ghex, &gms);
        if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
            hashx_free(state);
            return ANUBIS_ERR_UNSOLVED;
        }
        if (grc == 0 &&
            gpu_hit_ok_hashx(challenge_hex, gnonce, difficulty, ghex)) {
            hashx_free(state);
            *out_nonce = gnonce;
            memcpy(out_hex, ghex, 65);
            if (out_ms != NULL) {
                *out_ms = gms;
            }
            return ANUBIS_OK;
        }
    }
#endif

#if defined(ANUBIS_HAVE_LEVELZERO)
    if (backend_allowed(A_HASHX, "levelzero") && l0_hashx_enabled() &&
        anubis_l0_hashx_available()) {
        uint64_t expected = 1;
        uint64_t cap;
        uint32_t gnonce = 0;
        char ghex[65];
        double gms = 0.0;
        int i;
        for (i = 0; i < difficulty && i < 32; i++) {
            expected *= 2;
        }
        cap = expected < (0xFFFFFFFFull / 8) ? expected * 8 : 0xFFFFFFFFull;
        double gstart = now_seconds();
        int grc = anubis_l0_hashx_solve(state, state_size, difficulty, cap,
                                        budget_ms, &gnonce, ghex, &gms);
        if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
            hashx_free(state);
            return ANUBIS_ERR_UNSOLVED;
        }
        if (grc == 0 &&
            gpu_hit_ok_hashx(challenge_hex, gnonce, difficulty, ghex)) {
            hashx_free(state);
            *out_nonce = gnonce;
            memcpy(out_hex, ghex, 65);
            if (out_ms != NULL) {
                *out_ms = gms;
            }
            return ANUBIS_OK;
        }
    }
#endif

#if defined(ANUBIS_HAVE_VULKAN)
    if (backend_allowed(A_HASHX, "vulkan") && vulkan_hashx_enabled() &&
        anubis_vulkan_hashx_available()) {
        uint64_t expected = 1;
        uint64_t cap;
        uint32_t gnonce = 0;
        char ghex[65];
        double gms = 0.0;
        int i;
        for (i = 0; i < difficulty && i < 32; i++) {
            expected *= 2;
        }
        cap = expected < (0xFFFFFFFFull / 8) ? expected * 8 : 0xFFFFFFFFull;
        double gstart = now_seconds();
        int grc = anubis_vulkan_hashx_solve(state, state_size, difficulty, cap,
                                            budget_ms, &gnonce, ghex, &gms);
        if (gpu_search_exhausted(grc, cap, budget_ms, gstart)) {
            hashx_free(state);
            return ANUBIS_ERR_UNSOLVED;
        }
        if (grc == 0 &&
            gpu_hit_ok_hashx(challenge_hex, gnonce, difficulty, ghex)) {
            hashx_free(state);
            *out_nonce = gnonce;
            memcpy(out_hex, ghex, 65);
            if (out_ms != NULL) {
                *out_ms = gms;
            }
            return ANUBIS_OK;
        }
    }
#endif

    if (g_bench_strict && !pref_is_cpu(A_HASHX)) {
        return ANUBIS_ERR_UNSOLVED;
    }
    note_kernel("hashx");
    rc = run_search(&job, &nonce64, out_hex, out_ms);
    hashx_free(state);

    if (rc == ANUBIS_OK) {
        *out_nonce = (uint32_t)nonce64;
    }
    return rc;
}

ANUBIS_EXPORT
int anubis_verify_hashx(const char *challenge_hex, uint32_t nonce, int difficulty,
                        char *out_hex) {
    uint8_t raw[4096];
    size_t raw_len = 0;
    uint8_t digest[32];
    void *state = NULL;
    size_t state_size = 0;
    int rc;

    if (!challenge_hex || !out_hex) {
        return ANUBIS_ERR_ARG;
    }
    if (difficulty < 0 || difficulty > 256) {
        return ANUBIS_ERR_ARG;
    }

    rc = hex_decode(challenge_hex, raw, sizeof(raw), &raw_len);
    if (rc != ANUBIS_OK) {
        return rc;
    }
    rc = hashx_init(raw, raw_len, &state, &state_size);
    if (rc != 0) {
        return ANUBIS_ERR_INTERNAL;
    }
    hashx_hash(state, state_size, (uint64_t)nonce, digest);
    hashx_free(state);

    to_hex(digest, 32, out_hex);
    return bits_ok(digest, difficulty) ? ANUBIS_OK : ANUBIS_ERR_UNSOLVED;
}

/* ------------------------------------------------------------------ */
/* Public API: meatrider challenge (SHA-256d over a Bitcoin header)    */
/* ------------------------------------------------------------------ */

/* The header, the SHA-256d and the price ladder live in
 * src/meatrider/meatrider.c, which is also compiled into wasm/, so the browser
 * kernel and this library cannot drift. This file only carries the search and
 * the verification policy. */

typedef struct {
    meatrider_ctx ctx;
} meatrider_job_ctx;

static int hash_meatrider(void *vctx, uint64_t nonce, uint8_t out[32]) {
    meatrider_job_ctx *c = (meatrider_job_ctx *)vctx;
    if (nonce > 0xffffffffull) {
        return 1;
    }
    meatrider_hash(&c->ctx, (uint32_t)nonce, out);
    return 0;
}

#if defined(MEATRIDER_HAVE_SIMD)
/* The same search with SHA-NI doing the two compressions: ~80 cycles per block
 * instead of ~940. Chosen once per call, never branched on per hash. */
static int hash_meatrider_shani(void *vctx, uint64_t nonce, uint8_t out[32]) {
    meatrider_job_ctx *c = (meatrider_job_ctx *)vctx;
    if (nonce > 0xffffffffull) {
        return 1;
    }
    meatrider_hash_shani(&c->ctx, (uint32_t)nonce, out);
    return 0;
}
#endif

static int meatrider_random_data(const char *challenge_hex, uint8_t rd[32]) {
    uint8_t raw[64];
    size_t raw_len = 0;
    int rc;

    if (challenge_hex == NULL) {
        return ANUBIS_ERR_ARG;
    }
    rc = hex_decode(challenge_hex, raw, sizeof raw, &raw_len);
    if (rc != ANUBIS_OK) {
        return rc;
    }
    /* every Anubis tier is handed a 32-byte randomData; meatrider needs exactly
     * that because the header has a 32-byte prev-block field and no room for
     * an arbitrary-length message. */
    if (raw_len != 32) {
        return ANUBIS_ERR_ARG;
    }
    memcpy(rd, raw, 32);
    return ANUBIS_OK;
}

/* One search on a named backend, or on whatever this machine has when
 * `backend` is negative. The accelerators get first refusal and the CPU is
 * always the fallback, which is the library's rule everywhere else. */
static int meatrider_solve_on(int backend, const char *challenge_hex,
                              int difficulty, int threads, double budget_ms,
                              uint32_t *out_nonce, char *out_hex,
                              double *out_ms) {
    solve_job job;
    meatrider_job_ctx ctx;
    anubis_hash_fn hash = hash_meatrider;
    uint8_t rd[32];
    uint64_t nonce64 = 0;
    int lanes = 0;
    int rc;

    if (!challenge_hex || !out_nonce || !out_hex) {
        return ANUBIS_ERR_ARG;
    }
    if (difficulty < 1 || difficulty > 255) {
        return ANUBIS_ERR_ARG;
    }
    if (threads < 1) {
        threads = 1;
    }
    if (threads > 256) {
        threads = 256;
    }

    rc = meatrider_random_data(challenge_hex, rd);
    if (rc != ANUBIS_OK) {
        return rc;
    }
    if (meatrider_ctx_init(&ctx.ctx, rd, difficulty) != 0) {
        return ANUBIS_ERR_INTERNAL;
    }

    if (backend < 0) {
        backend = meatrider_backend_active();
    }
    note_kernel(meatrider_backend_name(backend));

    /* An accelerator covers the whole 32-bit space in one dispatch, so it is
     * asked first and the thread pool is not started at all. Below ~2^20
     * hashes that is a loss: a dispatch costs about 60 ms (pipeline plus
     * round trip) where the AVX2 kernel does 2^20 in 150 ms and 2^11 in a
     * millisecond. The threshold is the crossover at 6.9 MHash/s CPU against
     * 154 MHash/s GPU plus the dispatch, and it moves with
     * ANUBIS_MEATRIDER_MIN_WORK=hashes (0 = always use the accelerator). */
    if (backend >= MR_BACKEND_OPENCL) {
        double min_work = 1u << 20;
        const char *mw = getenv("ANUBIS_MEATRIDER_MIN_WORK");
        if (mw != NULL && mw[0] != '\0') {
            min_work = strtod(mw, NULL);
        }
        if (min_work > 0.0) {
            double expected = 1.0;
            int i;
            for (i = 0; i < difficulty; i++) {
                expected *= 2.0;
            }
            if (expected < min_work) {
                backend = MR_BACKEND_SCALAR;
            }
        }
    }
    if (backend >= MR_BACKEND_OPENCL) {
        double started = now_seconds();
        uint32_t accel_nonce = 0;
        uint8_t accel_digest[32];
        uint8_t check[32];

        rc = meatrider_backend_gpu_solve(backend, &ctx.ctx, 0, 0, budget_ms,
                                         &accel_nonce, accel_digest);
        if (rc == 0) {
            /* Every GPU hit is re-derived here before it is believed: a kernel
             * bug costs a wasted dispatch, never a wrong answer. */
            meatrider_digest(rd, difficulty, accel_nonce, check);
            if (memcmp(check, accel_digest, 32) == 0 &&
                bits_ok(check, difficulty)) {
                *out_nonce = accel_nonce;
                to_hex(check, 32, out_hex);
                if (out_ms != NULL) {
                    *out_ms = (now_seconds() - started) * 1000.0;
                }
                return ANUBIS_OK;
            }
        } else if (rc > 0) {
            /* The kernel ran and the range or the budget ran out. */
            return ANUBIS_ERR_UNSOLVED;
        }
        /* -1: not compiled in, no device, or the dispatch failed. The CPU is
         * the fallback, as it is for every other tier. */
        backend = MR_BACKEND_SCALAR;
    }

#if defined(MEATRIDER_HAVE_SIMD)
    if (backend != MR_BACKEND_SCALAR && meatrider_shani_available()) {
        hash = hash_meatrider_shani;
    }
#endif
    switch (backend) {
    case MR_BACKEND_AVX512:
        lanes = 16;
        break;
    case MR_BACKEND_AVX2:
        lanes = 8;
        break;
    default:
        /* Not a CPU kernel we can name (a pinned accelerator that was not
         * usable, or "auto" with none): take the widest thing this CPU has. */
        if (backend != MR_BACKEND_SCALAR && backend != MR_BACKEND_SHANI) {
            lanes = meatrider_batch_width();
#if defined(MEATRIDER_HAVE_SIMD)
            if (lanes == 0 && meatrider_shani_available()) {
                hash = hash_meatrider_shani;
            }
#endif
        }
        break;
    }

    memset(&job, 0, sizeof(job));
    job.mode = MODE_BITS;
    job.hash = hash;
    job.hash_ctx = &ctx;
    job.check_mask = 0x3ffu;
    job.difficulty = difficulty;
    job.threads = threads;
    /* The tier's vector kernels hash 8 or 16 nonces per pair of compressions;
     * the nonce sits inside the header, so the lanes' block 1 and block 2 come
     * from meatrider_simd.c rather than from the sha256 tier's padding code. */
    job.batch_kind = lanes != 0 ? BATCH_MEATRIDER : BATCH_NONE;
    job.batch_lanes = lanes;
    job.bctx.mr = &ctx.ctx;
    if (budget_ms > 0.0) {
        job.deadline = now_seconds() + budget_ms / 1000.0;
    }

    rc = run_search(&job, &nonce64, out_hex, out_ms);
    if (rc == ANUBIS_OK) {
        *out_nonce = (uint32_t)nonce64;
    }
    return rc;
}

ANUBIS_EXPORT
int anubis_solve_meatrider(const char *challenge_hex, int difficulty, int threads,
                           double budget_ms, uint32_t *out_nonce, char *out_hex,
                           double *out_ms) {
    if (pref_set(A_MR)) {
        int i;
        int n = anubis_meatrider_backend_count();
        for (i = 0; i < n; i++) {
            const char *name = anubis_meatrider_backend_name(i);
            if (name != NULL && strcmp(name, g_pref[A_MR]) == 0 &&
                anubis_meatrider_backend_available(i)) {
                return anubis_meatrider_backend_solve(
                    challenge_hex, difficulty, i, threads, budget_ms, out_nonce,
                    out_hex, out_ms);
            }
        }
        if (g_bench_strict) {
            return ANUBIS_ERR_UNSOLVED;
        }
    }
    return meatrider_solve_on(-1, challenge_hex, difficulty, threads, budget_ms,
                              out_nonce, out_hex, out_ms);
}

ANUBIS_EXPORT
int anubis_meatrider_backend_count(void) {
    return MR_BACKEND_COUNT;
}

ANUBIS_EXPORT
const char *anubis_meatrider_backend_name(int backend) {
    return meatrider_backend_name(backend);
}

ANUBIS_EXPORT
int anubis_meatrider_backend_available(int backend) {
    return meatrider_backend_available(backend);
}

ANUBIS_EXPORT
int anubis_meatrider_backend_active(void) {
    return meatrider_backend_active();
}

ANUBIS_EXPORT
int anubis_meatrider_backend_solve(const char *challenge_hex, int difficulty,
                                   int backend, int threads, double budget_ms,
                                   uint32_t *out_nonce, char *out_hex,
                                   double *out_ms) {
    return meatrider_solve_on(backend, challenge_hex, difficulty, threads,
                              budget_ms, out_nonce, out_hex, out_ms);
}

ANUBIS_EXPORT
int anubis_meatrider_backend_digest(const char *challenge_hex, int difficulty,
                                    int backend, uint32_t nonce, char *out_hex) {
    meatrider_ctx ctx;
    uint8_t rd[32];
    uint8_t digest[32];
    int rc;

    if (challenge_hex == NULL || out_hex == NULL) {
        return ANUBIS_ERR_ARG;
    }
    if (difficulty < 1 || difficulty > 255) {
        return ANUBIS_ERR_ARG;
    }
    rc = meatrider_random_data(challenge_hex, rd);
    if (rc != ANUBIS_OK) {
        return rc;
    }
    if (meatrider_ctx_init(&ctx, rd, difficulty) != 0) {
        return ANUBIS_ERR_INTERNAL;
    }
    if (meatrider_backend_digest(backend, &ctx, nonce, digest) != 0) {
        return ANUBIS_ERR_INTERNAL;
    }
    to_hex(digest, 32, out_hex);
    return ANUBIS_OK;
}


ANUBIS_EXPORT
int anubis_set_preferred_backend(const char *algorithm, const char *backend) {
    int a = alg_index(algorithm);
    if (a < 0) {
        return ANUBIS_ERR_ARG;
    }
    pthread_mutex_lock(&g_pref_mu);
    if (backend == NULL || *backend == '\0' || strcmp(backend, "auto") == 0) {
        g_pref[a][0] = '\0';
    } else {
        snprintf(g_pref[a], sizeof(g_pref[a]), "%s", backend);
    }
    pthread_mutex_unlock(&g_pref_mu);
    return ANUBIS_OK;
}

ANUBIS_EXPORT
const char *anubis_get_preferred_backend(const char *algorithm) {
    int a = alg_index(algorithm);
    if (a < 0) {
        return "auto";
    }
    return g_pref[a][0] ? g_pref[a] : "auto";
}


/* ------------------------------------------------------------------ */
/* Backend benchmark and auto-tuning                                  */
/* ------------------------------------------------------------------ */

typedef struct bench_row {
    const char *backend;
    int ok;
    double rate;
    double ms;
} bench_row;

static const char BENCH_FAST[] =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const char BENCH_HEX64[] =
    "abababababababababababababababababababababababababababababababab"
    "abababababababababababababababababababababababababababababababab";
static const char BENCH_RD32[] =
    "abababababababababababababababababababababababababababababababab";

static const char *const BENCH_FAST_BACKENDS[] = {
    "cuda", "i915", "levelzero", "vulkan", "opencl", "cpu"
};
static const char *const BENCH_SHA_BACKENDS[] = {
    "cuda", "i915", "levelzero", "vulkan", "opencl", "tpu", "ptx", "cpu"
};
static const char *const BENCH_ARGON_BACKENDS[] = {
    "cuda", "levelzero", "vulkan", "cpu"
};
static const char *const BENCH_HASHX_BACKENDS[] = {
    "cuda", "i915", "levelzero", "vulkan", "ptx", "cpu"
};

/* Run one backend on a fixed challenge and return its rate.  The preference
 * is set for the duration, and g_bench_strict stops the solve from falling
 * back to another backend or to the CPU.  Call from one thread only. */
static int bench_gpu_name(const char *backend) {
    return strcmp(backend, "cuda") == 0 || strcmp(backend, "ptx") == 0 ||
           strcmp(backend, "i915") == 0 ||
           strcmp(backend, "levelzero") == 0 || strcmp(backend, "vulkan") == 0 ||
           strcmp(backend, "opencl") == 0 || strcmp(backend, "tpu") == 0;
}

static double bench_one(int alg, const char *backend, int difficulty,
                        const char *challenge, double budget_ms,
                        double *out_ms) {
    char saved[sizeof(g_pref[0])];
    int saved_strict = g_bench_strict;
    double rate = 0.0;
    double last_ms = 0.0;
    int threads = anubis_default_threads();
    int pass;
    int passes = bench_gpu_name(backend) ? 2 : 1;

    snprintf(saved, sizeof(saved), "%s", g_pref[alg]);
    snprintf(g_pref[alg], sizeof(g_pref[alg]), "%s", backend);
    g_bench_strict = 1;
    if (budget_ms <= 0.0) {
        budget_ms = 4000.0;
    }

    for (pass = 0; pass < passes; pass++) {
        uint64_t n64 = 0;
        uint32_t n32 = 0;
        char hex[65];
        double ms = 0.0;
        int rc;
        if (alg == A_FAST) {
            rc = anubis_solve_nibbles(challenge, difficulty, threads, 0,
                                      budget_ms, &n64, hex, &ms);
            n32 = (uint32_t)n64;
        } else if (alg == A_SHA) {
            rc = anubis_solve_bits(challenge, difficulty, threads, budget_ms,
                                   &n32, hex, &ms);
            n64 = n32;
        } else if (alg == A_ARGON) {
            rc = anubis_solve_argon2id(challenge, difficulty, threads, budget_ms,
                                       &n32, hex, &ms);
            n64 = n32;
        } else if (alg == A_HASHX) {
            rc = anubis_solve_hashx(challenge, difficulty, threads, budget_ms,
                                    &n32, hex, &ms);
            n64 = n32;
        } else {
            rc = anubis_solve_meatrider(challenge, difficulty, threads, budget_ms,
                                        &n32, hex, &ms);
            n64 = n32;
        }
        if (rc != ANUBIS_OK || ms <= 0.0) {
            rate = 0.0;
            break;
        }
        last_ms = ms;
        rate = (double)(n64 + 1) / (ms / 1000.0);
    }

    g_bench_strict = saved_strict;
    snprintf(g_pref[alg], sizeof(g_pref[alg]), "%s", saved);

    if (out_ms != NULL) {
        *out_ms = last_ms;
    }
    return rate;
}

static int bench_build(int alg, double budget_ms, bench_row *rows, int max_rows,
                       int *out_n, int *out_difficulty) {
    const char *challenge;
    int difficulty;
    int n = 0;

    switch (alg) {
    case A_FAST:
        challenge = BENCH_FAST;
        difficulty = 6;
        for (size_t i = 0; i < sizeof(BENCH_FAST_BACKENDS) / sizeof(*BENCH_FAST_BACKENDS) && n < max_rows; i++) {
            rows[n].backend = BENCH_FAST_BACKENDS[i];
            rows[n].ok = 0;
            rows[n].rate = bench_one(alg, rows[n].backend, difficulty, challenge,
                                     budget_ms, &rows[n].ms);
            rows[n].ok = rows[n].rate > 0.0;
            n++;
        }
        break;
    case A_SHA:
        challenge = BENCH_HEX64;
        difficulty = 23;
        for (size_t i = 0; i < sizeof(BENCH_SHA_BACKENDS) / sizeof(*BENCH_SHA_BACKENDS) && n < max_rows; i++) {
            rows[n].backend = BENCH_SHA_BACKENDS[i];
            rows[n].ok = 0;
            rows[n].rate = bench_one(alg, rows[n].backend, difficulty, challenge,
                                     budget_ms, &rows[n].ms);
            rows[n].ok = rows[n].rate > 0.0;
            n++;
        }
        break;
    case A_ARGON:
        challenge = BENCH_HEX64;
        difficulty = 6;
        for (size_t i = 0; i < sizeof(BENCH_ARGON_BACKENDS) / sizeof(*BENCH_ARGON_BACKENDS) && n < max_rows; i++) {
            rows[n].backend = BENCH_ARGON_BACKENDS[i];
            rows[n].ok = 0;
            rows[n].rate = bench_one(alg, rows[n].backend, difficulty, challenge,
                                     budget_ms, &rows[n].ms);
            rows[n].ok = rows[n].rate > 0.0;
            n++;
        }
        break;
    case A_HASHX:
        challenge = BENCH_RD32;
        difficulty = 20;
        for (size_t i = 0; i < sizeof(BENCH_HASHX_BACKENDS) / sizeof(*BENCH_HASHX_BACKENDS) && n < max_rows; i++) {
            rows[n].backend = BENCH_HASHX_BACKENDS[i];
            rows[n].ok = 0;
            rows[n].rate = bench_one(alg, rows[n].backend, difficulty, challenge,
                                     budget_ms, &rows[n].ms);
            rows[n].ok = rows[n].rate > 0.0;
            n++;
        }
        break;
    default: {
        int count = anubis_meatrider_backend_count();
        challenge = BENCH_RD32;
        difficulty = 22;
        for (int i = 0; i < count && n < max_rows; i++) {
            const char *name = anubis_meatrider_backend_name(i);
            if (name == NULL) {
                continue;
            }
            rows[n].backend = name;
            rows[n].ok = 0;
            rows[n].rate = bench_one(alg, name, difficulty, challenge,
                                     budget_ms, &rows[n].ms);
            rows[n].ok = rows[n].rate > 0.0;
            n++;
        }
        break;
    }
    }

    *out_n = n;
    *out_difficulty = difficulty;
    return 0;
}

static int json_append(char *out, size_t cap, size_t *used, const char *fmt, ...) {
    va_list ap;
    int wrote;
    if (*used >= cap) {
        return -1;
    }
    va_start(ap, fmt);
    wrote = vsnprintf(out + *used, cap - *used, fmt, ap);
    va_end(ap);
    if (wrote < 0 || (size_t)wrote >= cap - *used) {
        return -1;
    }
    *used += (size_t)wrote;
    return 0;
}

static int bench_json(int alg, double budget_ms, char *json, size_t cap,
                      int apply) {
    bench_row rows[32];
    int n = 0;
    int difficulty = 0;
    double best = 0.0;
    const char *fastest = "none";
    size_t used = 0;
    int i;

    if (cap == 0 || json == NULL) {
        return ANUBIS_ERR_ARG;
    }
    json[0] = '\0';
    bench_build(alg, budget_ms, rows, (int)(sizeof(rows) / sizeof(rows[0])),
                &n, &difficulty);
    for (i = 0; i < n; i++) {
        if (rows[i].rate > best) {
            best = rows[i].rate;
            fastest = rows[i].backend;
        }
    }
    if (apply && best > 0.0) {
        snprintf(g_pref[alg], sizeof(g_pref[alg]), "%s", fastest);
    }
    if (json_append(json, cap, &used,
                    "{\"algorithm\":\"%s\",\"difficulty\":%d,\"fastest\":\"%s\","
                    "\"results\":[",
                    g_alg_names[alg], difficulty, fastest) != 0) {
        json[0] = '\0';
        return ANUBIS_ERR_ARG;
    }
    for (i = 0; i < n; i++) {
        if (json_append(json, cap, &used,
                        "%s{\"backend\":\"%s\",\"ok\":%s,\"rate\":%.1f,"
                        "\"ms\":%.3f}",
                        i ? "," : "", rows[i].backend,
                        rows[i].ok ? "true" : "false", rows[i].rate,
                        rows[i].ms) != 0) {
            json[0] = '\0';
            return ANUBIS_ERR_ARG;
        }
    }
    if (json_append(json, cap, &used, "]}") != 0) {
        json[0] = '\0';
        return ANUBIS_ERR_ARG;
    }
    return ANUBIS_OK;
}

ANUBIS_EXPORT
int anubis_benchmark_algorithm(const char *algorithm, double budget_ms,
                               char *json, size_t cap) {
    int a = alg_index(algorithm);
    if (a < 0) {
        return ANUBIS_ERR_ARG;
    }
    return bench_json(a, budget_ms, json, cap, 0);
}

ANUBIS_EXPORT
int anubis_benchmark_all(double budget_ms, char *json, size_t cap) {
    size_t used = 0;
    int a;
    if (json == NULL || cap == 0) {
        return ANUBIS_ERR_ARG;
    }
    json[0] = '\0';
    if (json_append(json, cap, &used, "{\"backends\":[") != 0) {
        return ANUBIS_ERR_ARG;
    }
    for (a = 0; a < A_COUNT; a++) {
        char one[2048];
        if (bench_json(a, budget_ms, one, sizeof(one), 0) != ANUBIS_OK ||
            json_append(json, cap, &used, "%s%s", a ? "," : "", one) != 0) {
            json[0] = '\0';
            return ANUBIS_ERR_ARG;
        }
    }
    if (json_append(json, cap, &used, "]}") != 0) {
        json[0] = '\0';
        return ANUBIS_ERR_ARG;
    }
    return ANUBIS_OK;
}

ANUBIS_EXPORT
int anubis_autotune_all(double budget_ms, char *json, size_t cap) {
    size_t used = 0;
    int a;
    if (json == NULL || cap == 0) {
        return ANUBIS_ERR_ARG;
    }
    json[0] = '\0';
    if (json_append(json, cap, &used, "{\"backends\":[") != 0) {
        return ANUBIS_ERR_ARG;
    }
    for (a = 0; a < A_COUNT; a++) {
        char one[2048];
        if (bench_json(a, budget_ms, one, sizeof(one), 1) != ANUBIS_OK ||
            json_append(json, cap, &used, "%s%s", a ? "," : "", one) != 0) {
            json[0] = '\0';
            return ANUBIS_ERR_ARG;
        }
    }
    if (json_append(json, cap, &used, "]}") != 0) {
        json[0] = '\0';
        return ANUBIS_ERR_ARG;
    }
    return ANUBIS_OK;
}

ANUBIS_EXPORT
int anubis_verify_meatrider(const char *challenge_hex, uint32_t nonce,
                            int difficulty, char *out_hex) {
    uint8_t rd[32];
    uint8_t digest[32];
    int rc;

    if (!challenge_hex || !out_hex) {
        return ANUBIS_ERR_ARG;
    }
    if (difficulty < 1 || difficulty > 255) {
        return ANUBIS_ERR_ARG;
    }

    rc = meatrider_random_data(challenge_hex, rd);
    if (rc != ANUBIS_OK) {
        return rc;
    }
    if (meatrider_digest(rd, difficulty, nonce, digest) != 0) {
        return ANUBIS_ERR_INTERNAL;
    }
    to_hex(digest, 32, out_hex);

    return bits_ok(digest, difficulty) ? ANUBIS_OK : ANUBIS_ERR_UNSOLVED;
}

ANUBIS_EXPORT
int anubis_meatrider_header(const char *challenge_hex, int difficulty,
                            uint32_t nonce, char *out_hex) {
    meatrider_ctx ctx;
    uint8_t rd[32];
    uint8_t header[MEATRIDER_HEADER_LEN];
    int rc;

    if (!challenge_hex || !out_hex) {
        return ANUBIS_ERR_ARG;
    }
    rc = meatrider_random_data(challenge_hex, rd);
    if (rc != ANUBIS_OK) {
        return rc;
    }
    if (meatrider_ctx_init(&ctx, rd, difficulty) != 0) {
        return ANUBIS_ERR_ARG;
    }
    meatrider_header(&ctx, nonce, header);
    to_hex(header, MEATRIDER_HEADER_LEN, out_hex);
    return ANUBIS_OK;
}

ANUBIS_EXPORT
unsigned anubis_meatrider_bits(int difficulty) {
    return meatrider_bits(difficulty);
}

ANUBIS_EXPORT
double anubis_meatrider_price_usd(int difficulty, double usd_per_th_day) {
    return meatrider_price_usd(difficulty, usd_per_th_day);
}

ANUBIS_EXPORT
double anubis_meatrider_asic_seconds(int difficulty, double hashrate) {
    return meatrider_asic_seconds(difficulty, hashrate);
}

ANUBIS_EXPORT
const char *anubis_meatrider_tier(int difficulty) {
    return meatrider_tier_name(difficulty);
}

ANUBIS_EXPORT
int anubis_meatrider_difficulty_for_usd(double usd, double usd_per_th_day) {
    return meatrider_difficulty_for_usd(usd, usd_per_th_day);
}

/* ------------------------------------------------------------------ */
/* Public API: tensor challenge (one int8 GEMM, digest of the result)  */
/* ------------------------------------------------------------------ */

/* `tensor` is the tier where acceleration is the point rather than a
 * bonus: the work is a single integer GEMM and nothing else.
 *
 *   N      = 64 * clamp(difficulty, 2, 16)     (512 at difficulty 8)
 *   seed   = SHA256(raw challenge bytes)
 *   stream = SHA256(seed || u32le(counter)) for counter = 0, 1, ...
 *   A[i]   = stream[i] & 0x7f        uint8, row-major N x N
 *   B[i]   = (int8)stream[N*N + i]   int8,  row-major N x N
 *   C      = A * B, exact int32
 *   digest = SHA256(C as N*N little-endian int32)
 *
 * There is no nonce search. The proof is the digest, so the client pays one
 * GEMM per challenge and the server pays one GEMM per accepted pass instead
 * of 2^difficulty of them. A client cannot shortcut the work either: the
 * digest covers every output element, so producing it means producing C.
 *
 * A is masked to seven bits on purpose. A pair of products then always fits
 * an i16 (2 * 127 * 127 = 32258 < 32767), which is what lets the wasm and
 * x86 kernels use the widening multiply-add instructions without saturation.
 * The accumulation cannot overflow int32: |C| <= 127 * 128 * N <= 16.6M at
 * N = 1024.
 *
 * Everything here is integer, in a fixed order, so every implementation
 * (this one, the wasm kernel, WebNN, the pure-JavaScript fallback) produces
 * the same bytes. That is the whole reason the tier is verifiable at all: a
 * float GEMM would reassociate and stop matching after the first kernel.
 */

#define ANUBIS_TENSOR_MIN_DIFFICULTY 2
#define ANUBIS_TENSOR_MAX_DIFFICULTY 16

static int tensor_dim(int difficulty) {
    int d = difficulty;

    if (d < ANUBIS_TENSOR_MIN_DIFFICULTY) {
        d = ANUBIS_TENSOR_MIN_DIFFICULTY;
    }
    if (d > ANUBIS_TENSOR_MAX_DIFFICULTY) {
        d = ANUBIS_TENSOR_MAX_DIFFICULTY;
    }
    return 64 * d;
}

/* Fill A and B from SHA256(seed || u32le(counter)), consuming the stream in
 * order: the first N*N bytes are A, the next N*N are B. */
static void tensor_expand(const uint8_t seed[32], uint8_t *a, int8_t *b,
                          size_t count) {
    sha256_ctx base;
    size_t pos = 0;
    uint32_t counter = 0;

    sha256_init(&base);
    sha256_update(&base, seed, 32);

    while (pos < 2 * count) {
        sha256_ctx c = base;
        uint8_t ctr[4];
        uint8_t block[32];
        size_t i;

        ctr[0] = (uint8_t)counter;
        ctr[1] = (uint8_t)(counter >> 8);
        ctr[2] = (uint8_t)(counter >> 16);
        ctr[3] = (uint8_t)(counter >> 24);
        sha256_update(&c, ctr, sizeof ctr);
        sha256_final(&c, block);

        for (i = 0; i < sizeof block && pos < 2 * count; i++, pos++) {
            if (pos < count) {
                a[pos] = (uint8_t)(block[i] & 0x7f);
            } else {
                b[pos - count] = (int8_t)block[i];
            }
        }
        counter++;
    }
}

typedef struct {
    const uint8_t *a;
    const int8_t *b;
    int32_t *c;
    int n;
    int begin;
    int end;
} tensor_job;

/* i-k-j: the inner loop walks one row of B and one row of C, so the only
 * streams are sequential and the expression vectorises to widening
 * multiply-adds on every target that has them. */
static void tensor_gemm_rows(const tensor_job *job) {
    const int n = job->n;
    int i;

    for (i = job->begin; i < job->end; i++) {
        int32_t *row = job->c + (size_t)i * (size_t)n;
        const uint8_t *arow = job->a + (size_t)i * (size_t)n;
        int k;

        memset(row, 0, (size_t)n * sizeof *row);
        for (k = 0; k < n; k++) {
            const int32_t av = (int32_t)arow[k];
            const int8_t *brow = job->b + (size_t)k * (size_t)n;
            int j;

            for (j = 0; j < n; j++) {
                row[j] += av * (int32_t)brow[j];
            }
        }
    }
}

static void *tensor_gemm_thread(void *p) {
    tensor_gemm_rows((const tensor_job *)p);
    return NULL;
}

/* Rows are independent, so the Gemm splits cleanly. Verification is on the
 * request path: one thread makes a difficulty-16 pass (N = 1024) take about a
 * second, which is not acceptable for a gate. */
static void tensor_gemm(const uint8_t *a, const int8_t *b, int32_t *c, int n) {
    tensor_job jobs[16];
    pthread_t tids[16];
    int threads = anubis_default_threads();
    int started = 0;
    int t;

    if (threads > n / 32) {
        threads = n / 32;
    }
    if (threads > 16) {
        threads = 16;
    }
    if (threads < 1) {
        threads = 1;
    }

    for (t = 0; t < threads; t++) {
        jobs[t].a = a;
        jobs[t].b = b;
        jobs[t].c = c;
        jobs[t].n = n;
        jobs[t].begin = n * t / threads;
        jobs[t].end = n * (t + 1) / threads;
    }

    if (threads == 1) {
        tensor_gemm_rows(&jobs[0]);
        return;
    }

    for (t = 0; t < threads; t++) {
        if (pthread_create(&tids[t], NULL, tensor_gemm_thread, &jobs[t]) != 0) {
            break;
        }
        started++;
    }
    /* runs the slices whose thread never started, including after a failure */
    for (t = started; t < threads; t++) {
        tensor_gemm_rows(&jobs[t]);
    }
    for (t = 0; t < started; t++) {
        pthread_join(tids[t], NULL);
    }
}

ANUBIS_EXPORT
int anubis_tensor_digest(const char *challenge_hex, int difficulty, char *out_hex) {
    uint8_t seed[32];
    uint8_t *a = NULL;
    int8_t *b = NULL;
    int32_t *c = NULL;
    uint8_t *ser = NULL;
    uint8_t digest[32];
    sha256_ctx s;
    uint8_t raw[4096];
    size_t raw_len = 0;
    int n;
    int rc = ANUBIS_ERR_INTERNAL;
    size_t cells;
    size_t i;

    if (challenge_hex == NULL || out_hex == NULL) {
        return ANUBIS_ERR_ARG;
    }
    if (difficulty < 0) {
        return ANUBIS_ERR_ARG;
    }

    rc = hex_decode(challenge_hex, raw, sizeof raw, &raw_len);
    if (rc != ANUBIS_OK) {
        return rc;
    }

    n = tensor_dim(difficulty);
    cells = (size_t)n * (size_t)n;

    a = malloc(cells);
    b = malloc(cells);
    c = malloc(cells * sizeof *c);
    ser = malloc(cells * 4);
    if (a == NULL || b == NULL || c == NULL || ser == NULL) {
        goto out;
    }

    /* The seed is the *decoded* challenge bytes, not the hex text: the
     * browser hands the wasm kernel exactly those bytes, and the page hashes
     * the same array, so all three paths start from identical input. */
    sha256_init(&s);
    sha256_update(&s, raw, raw_len);
    sha256_final(&s, seed);

    tensor_expand(seed, a, b, cells);
    tensor_gemm(a, b, c, n);

    for (i = 0; i < cells; i++) {
        uint32_t v = (uint32_t)c[i];
        ser[4 * i + 0] = (uint8_t)v;
        ser[4 * i + 1] = (uint8_t)(v >> 8);
        ser[4 * i + 2] = (uint8_t)(v >> 16);
        ser[4 * i + 3] = (uint8_t)(v >> 24);
    }

    sha256_init(&s);
    sha256_update(&s, ser, cells * 4);
    sha256_final(&s, digest);
    to_hex(digest, 32, out_hex);
    rc = ANUBIS_OK;

out:
    free(a);
    free(b);
    free(c);
    free(ser);
    return rc;
}

ANUBIS_EXPORT
int anubis_verify_tensor(const char *challenge_hex, uint32_t nonce, int difficulty,
                         char *out_hex) {
    (void)nonce; /* the proof is deterministic: the nonce is always 0 */
    return anubis_tensor_digest(challenge_hex, difficulty, out_hex);
}

/* ------------------------------------------------------------------ */
/* Public API: tensor-v, the sampled-proof tensor tier                 */
/* ------------------------------------------------------------------ */
/*
 * `tensor` asks the server to recompute the whole GEMM, so the cost is 1:1.
 * `tensor-v` keeps the client's work at one GEMM but makes the server check
 * only a random sample of committed output elements:
 *
 *   N          = 64 * clamp(difficulty, 2, 16)          (same as tensor)
 *   seed       = SHA256(raw challenge bytes)
 *   stream     = SHA256(seed || u32le(counter)) for counter = 0, 1, ...
 *   A[i][k]    = stream[i*N + k] & 0x7f                 uint8,  row-major
 *   BT[j][k]   = int8(stream[N*N + j*N + k])            int8,   row-major
 *   C[i][j]    = sum_k A[i][k] * BT[j][k]               exact int32
 *
 * BT is the transpose of the `tensor` tier's B, which makes one column of B
 * one contiguous row here: a verifier that only needs C[i][j] hashes N/32
 * stream blocks, not the whole matrix.
 *
 * The client commits to C in blocks of 32 int32 values:
 *
 *   chal  = SHA256("ANUBIS-TENSOR-VC" || raw)
 *   leaf  = SHA256("ANUBIS-TENSOR-VL" || chal || u32le(block) || block bytes)
 *   node  = SHA256("ANUBIS-TENSOR-VN" || left || right)   (odd last duplicated)
 *   root  = the top node
 *
 * The server samples k block indices and one element inside each from
 * SHA256("ANUBIS-TENSOR-VS" || secret || challenge || root). The client sends
 * the sampled blocks with Merkle proofs; the server hashes them up to the
 * root and recomputes only those elements, O(k*N) work against the client's
 * N^3. A client that computed a fraction f of the elements passes with
 * probability f^k, so k is the security parameter.
 *
 * Nothing here changes the `tensor` tier: same challenge bytes, same A, and
 * the same deterministic integer arithmetic. Only the proof is different.
 */

#define TV_BLOCK 32
#define TV_MAGIC 0x31565654u   /* "TVV1" little-endian */
#define TV_MAX_DEPTH 32
#define TV_MAX_SAMPLES 1024

static const uint8_t tv_dom_leaf[16] = {
    'A', 'N', 'U', 'B', 'I', 'S', '-', 'T',
    'E', 'N', 'S', 'O', 'R', '-', 'V', 'L'};
static const uint8_t tv_dom_node[16] = {
    'A', 'N', 'U', 'B', 'I', 'S', '-', 'T',
    'E', 'N', 'S', 'O', 'R', '-', 'V', 'N'};
static const uint8_t tv_dom_chal[16] = {
    'A', 'N', 'U', 'B', 'I', 'S', '-', 'T',
    'E', 'N', 'S', 'O', 'R', '-', 'V', 'C'};
static const uint8_t tv_dom_samp[16] = {
    'A', 'N', 'U', 'B', 'I', 'S', '-', 'T',
    'E', 'N', 'S', 'O', 'R', '-', 'V', 'S'};

static void tv_put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t tv_get_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/* Bytes [off, off+len) of the counter-mode stream. Random access is O(len/32)
 * hashes because the counter is part of the message. */
static void tv_stream_bytes(const uint8_t seed[32], size_t off, size_t len,
                            uint8_t *out) {
    while (len > 0) {
        uint8_t block[32];
        uint8_t ctr[4];
        sha256_ctx c;
        size_t start = off % 32;
        size_t take = 32 - start;

        if (take > len) {
            take = len;
        }
        tv_put_u32(ctr, (uint32_t)(off / 32));
        sha256_init(&c);
        sha256_update(&c, seed, 32);
        sha256_update(&c, ctr, sizeof ctr);
        sha256_final(&c, block);
        memcpy(out, block + start, take);
        out += take;
        off += take;
        len -= take;
    }
}

/* Fill A and BT from the stream, sequentially. */
static void tv_expand(const uint8_t seed[32], uint8_t *a, int8_t *bt,
                      size_t cells) {
    size_t pos = 0;
    uint32_t counter = 0;
    sha256_ctx base;

    sha256_init(&base);
    sha256_update(&base, seed, 32);
    while (pos < 2 * cells) {
        uint8_t block[32];
        uint8_t ctr[4];
        sha256_ctx c;
        size_t i;

        tv_put_u32(ctr, counter);
        c = base;
        sha256_update(&c, ctr, sizeof ctr);
        sha256_final(&c, block);
        for (i = 0; i < 32 && pos < 2 * cells; i++, pos++) {
            if (pos < cells) {
                a[pos] = (uint8_t)(block[i] & 0x7f);
            } else {
                bt[pos - cells] = (int8_t)block[i];
            }
        }
        counter++;
    }
}

typedef struct {
    const uint8_t *a;
    const int8_t *bt;
    int32_t *c;
    int n;
    int begin;
    int end;
} tv_job;

/* i-j-k dot products: A row i and BT row j are both contiguous. */
static void tv_gemm_rows(const tv_job *job) {
    const int n = job->n;
    int i;

    for (i = job->begin; i < job->end; i++) {
        const uint8_t *arow = job->a + (size_t)i * (size_t)n;
        int32_t *crow = job->c + (size_t)i * (size_t)n;
        int j;

        for (j = 0; j < n; j++) {
            const int8_t *brow = job->bt + (size_t)j * (size_t)n;
            int32_t sum = 0;
            int k;

            for (k = 0; k < n; k++) {
                sum += (int32_t)arow[k] * (int32_t)brow[k];
            }
            crow[j] = sum;
        }
    }
}

static void *tv_gemm_thread(void *p) {
    tv_gemm_rows((const tv_job *)p);
    return NULL;
}

static void tv_gemm(const uint8_t *a, const int8_t *bt, int32_t *c, int n) {
    tv_job jobs[16];
    pthread_t tids[16];
    int threads = anubis_default_threads();
    int started = 0;
    int t;

    if (threads > n / 32) threads = n / 32;
    if (threads > 16) threads = 16;
    if (threads < 1) threads = 1;

    for (t = 0; t < threads; t++) {
        jobs[t].a = a;
        jobs[t].bt = bt;
        jobs[t].c = c;
        jobs[t].n = n;
        jobs[t].begin = n * t / threads;
        jobs[t].end = n * (t + 1) / threads;
    }
    if (threads == 1) {
        tv_gemm_rows(&jobs[0]);
        return;
    }
    for (t = 0; t < threads; t++) {
        if (pthread_create(&tids[t], NULL, tv_gemm_thread, &jobs[t]) != 0) break;
        started++;
    }
    for (t = started; t < threads; t++) tv_gemm_rows(&jobs[t]);
    for (t = 0; t < started; t++) pthread_join(tids[t], NULL);
}

static void tv_leaf(const uint8_t chal[32], uint32_t block,
                    const uint8_t bytes[TV_BLOCK * 4], uint8_t out[32]) {
    sha256_ctx c;
    uint8_t idx[4];

    tv_put_u32(idx, block);
    sha256_init(&c);
    sha256_update(&c, tv_dom_leaf, sizeof tv_dom_leaf);
    sha256_update(&c, chal, 32);
    sha256_update(&c, idx, sizeof idx);
    sha256_update(&c, bytes, TV_BLOCK * 4);
    sha256_final(&c, out);
}

static void tv_node(const uint8_t left[32], const uint8_t right[32],
                    uint8_t out[32]) {
    sha256_ctx c;

    sha256_init(&c);
    sha256_update(&c, tv_dom_node, sizeof tv_dom_node);
    sha256_update(&c, left, 32);
    sha256_update(&c, right, 32);
    sha256_final(&c, out);
}

typedef struct {
    int n;
    size_t cells;
    size_t leaves;
    int levels;
    size_t off[TV_MAX_DEPTH];
    size_t cnt[TV_MAX_DEPTH];
    uint8_t *tree;
    uint8_t *chal;
    int32_t *c;
} tv_tree;

static void tv_tree_free(tv_tree *t) {
    if (t == NULL) return;
    free(t->tree);
    free(t->chal);
    free(t->c);
    memset(t, 0, sizeof *t);
}

/* Build C and its Merkle tree. The client needs `c` only to serialize the
 * sampled blocks; the server builds the same leaves from the witness. */
static int tv_tree_build(const char *challenge_hex, int difficulty, tv_tree *t) {
    uint8_t raw[4096];
    size_t raw_len = 0;
    uint8_t seed[32];
    uint8_t *a = NULL;
    int8_t *bt = NULL;
    size_t cells, total = 0;
    int n, l, i;
    sha256_ctx sc;
    uint8_t block[TV_BLOCK * 4];

    memset(t, 0, sizeof *t);
    if (challenge_hex == NULL || difficulty < 0) return ANUBIS_ERR_ARG;
    if (hex_decode(challenge_hex, raw, sizeof raw, &raw_len) != ANUBIS_OK) {
        return ANUBIS_ERR_ARG;
    }

    n = tensor_dim(difficulty);
    cells = (size_t)n * (size_t)n;
    if (cells % TV_BLOCK != 0) return ANUBIS_ERR_INTERNAL;

    t->n = n;
    t->cells = cells;
    t->leaves = cells / TV_BLOCK;
    t->chal = malloc(32);
    t->c = malloc(cells * sizeof *t->c);
    a = malloc(cells);
    bt = malloc(cells);
    if (t->chal == NULL || t->c == NULL || a == NULL || bt == NULL) {
        free(a);
        free(bt);
        tv_tree_free(t);
        return ANUBIS_ERR_INTERNAL;
    }

    sha256_init(&sc);
    sha256_update(&sc, raw, raw_len);
    sha256_final(&sc, seed);

    sha256_init(&sc);
    sha256_update(&sc, tv_dom_chal, sizeof tv_dom_chal);
    sha256_update(&sc, raw, raw_len);
    sha256_final(&sc, t->chal);

    tv_expand(seed, a, bt, cells);
    tv_gemm(a, bt, t->c, n);
    free(a);
    free(bt);

    /* levels: leaves, then ceil(n/2), ... until one node */
    t->levels = 0;
    t->cnt[0] = t->leaves;
    total = t->leaves;
    while (t->cnt[t->levels] > 1) {
        t->levels++;
        if (t->levels >= TV_MAX_DEPTH) {
            tv_tree_free(t);
            return ANUBIS_ERR_INTERNAL;
        }
        t->cnt[t->levels] = (t->cnt[t->levels - 1] + 1) / 2;
        total += t->cnt[t->levels];
    }
    t->levels++; /* number of levels, including the root level */
    t->off[0] = 0;
    for (l = 1; l < t->levels; l++) {
        t->off[l] = t->off[l - 1] + t->cnt[l - 1];
    }
    t->tree = malloc(total * 32);
    if (t->tree == NULL) {
        tv_tree_free(t);
        return ANUBIS_ERR_INTERNAL;
    }

    for (i = 0; i < (int)t->leaves; i++) {
        size_t e = (size_t)i * TV_BLOCK;
        size_t j;

        for (j = 0; j < TV_BLOCK; j++) {
            tv_put_u32(block + 4 * j, (uint32_t)t->c[e + j]);
        }
        tv_leaf(t->chal, (uint32_t)i, block,
                t->tree + (t->off[0] + (size_t)i) * 32);
    }
    for (l = 1; l < t->levels; l++) {
        size_t count = t->cnt[l];
        size_t prev = t->cnt[l - 1];
        size_t j;

        for (j = 0; j < count; j++) {
            const uint8_t *left = t->tree + (t->off[l - 1] + 2 * j) * 32;
            const uint8_t *right = (2 * j + 1 < prev)
                                       ? t->tree + (t->off[l - 1] + 2 * j + 1) * 32
                                       : left;
            tv_node(left, right, t->tree + (t->off[l] + j) * 32);
        }
    }
    return ANUBIS_OK;
}

/* Write the sibling path for `block` (levels-1 hashes, level 0 first). */
static void tv_proof(const tv_tree *t, uint32_t block, uint8_t *out) {
    int l;

    for (l = 0; l + 1 < t->levels; l++) {
        size_t idx = (size_t)block >> l;
        size_t sib = idx ^ 1;
        const uint8_t *node;

        if (sib >= t->cnt[l]) sib = idx; /* duplicated last node */
        node = t->tree + (t->off[l] + sib) * 32;
        memcpy(out + (size_t)l * 32, node, 32);
    }
}

static int tv_seed_and_chal(const char *challenge_hex, uint8_t seed[32],
                            uint8_t chal[32], uint8_t raw[4096], size_t *raw_len) {
    sha256_ctx c;

    if (hex_decode(challenge_hex, raw, 4096, raw_len) != ANUBIS_OK) {
        return ANUBIS_ERR_ARG;
    }
    sha256_init(&c);
    sha256_update(&c, raw, *raw_len);
    sha256_final(&c, seed);
    sha256_init(&c);
    sha256_update(&c, tv_dom_chal, sizeof tv_dom_chal);
    sha256_update(&c, raw, *raw_len);
    sha256_final(&c, chal);
    return ANUBIS_OK;
}

ANUBIS_EXPORT
int anubis_tensor_v_root(const char *challenge_hex, int difficulty, char *root_hex) {
    tv_tree t;
    int rc;

    if (root_hex == NULL) return ANUBIS_ERR_ARG;
    rc = tv_tree_build(challenge_hex, difficulty, &t);
    if (rc != ANUBIS_OK) return rc;
    to_hex(t.tree + t.off[t.levels - 1] * 32, 32, root_hex);
    tv_tree_free(&t);
    return ANUBIS_OK;
}

/* The verifier's sample. `secret` is server-side and never leaves the box;
 * `count` blocks and one element position per block are returned. */
ANUBIS_EXPORT
int anubis_tensor_v_sample(const char *challenge_hex, int difficulty,
                           const char *root_hex, const char *secret, int count,
                           uint32_t *blocks, uint32_t *positions) {
    uint8_t raw[4096], root[32], material[32], word_block[32];
    size_t raw_len = 0, root_len = 0;
    sha256_ctx c;
    uint32_t words[8];
    int wi = 8;
    uint32_t counter = 0;
    size_t nleaves;
    int i;

    if (!challenge_hex || !root_hex || !secret || count <= 0 ||
        count > TV_MAX_SAMPLES || !blocks || !positions) {
        return ANUBIS_ERR_ARG;
    }
    if (hex_decode(root_hex, root, sizeof root, &root_len) != ANUBIS_OK ||
        root_len != 32) {
        return ANUBIS_ERR_ARG;
    }
    if (hex_decode(challenge_hex, raw, sizeof raw, &raw_len) != ANUBIS_OK) {
        return ANUBIS_ERR_ARG;
    }
    nleaves = ((size_t)tensor_dim(difficulty) * (size_t)tensor_dim(difficulty)) /
              TV_BLOCK;

    sha256_init(&c);
    sha256_update(&c, tv_dom_samp, sizeof tv_dom_samp);
    sha256_update(&c, secret, strlen(secret));
    sha256_update(&c, raw, raw_len);
    sha256_update(&c, root, 32);
    sha256_final(&c, material);

    /* used[] is small: at most TV_MAX_SAMPLES entries, checked linearly. */
    for (i = 0; i < count; i++) {
        uint32_t candidate;
        int tries;

        for (tries = 0; tries < 4096; tries++) {
            int j, dup = 0;

            if (wi == 8) {
                uint8_t ctr[4];
                sha256_ctx wc;
                tv_put_u32(ctr, counter++);
                sha256_init(&wc);
                sha256_update(&wc, material, 32);
                sha256_update(&wc, ctr, sizeof ctr);
                sha256_final(&wc, word_block);
                for (j = 0; j < 8; j++) {
                    words[j] = tv_get_u32(word_block + 4 * j);
                }
                wi = 0;
            }
            candidate = words[wi++] % (uint32_t)nleaves;
            for (j = 0; j < i; j++) {
                if (blocks[j] == candidate) { dup = 1; break; }
            }
            if (!dup) break;
        }
        if (tries == 4096) return ANUBIS_ERR_INTERNAL;
        blocks[i] = candidate;
        if (wi == 8) {
            uint8_t ctr[4];
            sha256_ctx wc;
            tv_put_u32(ctr, counter++);
            sha256_init(&wc);
            sha256_update(&wc, material, 32);
            sha256_update(&wc, ctr, sizeof ctr);
            sha256_final(&wc, word_block);
            {
                int j;
                for (j = 0; j < 8; j++) words[j] = tv_get_u32(word_block + 4 * j);
            }
            wi = 0;
        }
        positions[i] = words[wi++] % TV_BLOCK;
    }
    return ANUBIS_OK;
}

ANUBIS_EXPORT
int anubis_tensor_v_witness(const char *challenge_hex, int difficulty,
                            const uint32_t *blocks, const uint32_t *positions,
                            int count, char *out_hex, size_t out_cap) {
    tv_tree t;
    int rc;
    int i, l;
    size_t proof_len, blob_len, pos;
    uint8_t *blob = NULL;

    if (!challenge_hex || !blocks || !positions || count <= 0 ||
        count > TV_MAX_SAMPLES || !out_hex) {
        return ANUBIS_ERR_ARG;
    }
    rc = tv_tree_build(challenge_hex, difficulty, &t);
    if (rc != ANUBIS_OK) return rc;

    for (i = 0; i < count; i++) {
        if (blocks[i] >= t.leaves || positions[i] >= TV_BLOCK) {
            tv_tree_free(&t);
            return ANUBIS_ERR_ARG;
        }
    }
    proof_len = (size_t)(t.levels - 1) * 32;
    blob_len = 16 + (size_t)count * 12 + (size_t)count * proof_len +
               (size_t)count * TV_BLOCK * 4;
    if (out_cap < blob_len * 2 + 1) {
        tv_tree_free(&t);
        return ANUBIS_ERR_ARG;
    }
    blob = malloc(blob_len);
    if (blob == NULL) {
        tv_tree_free(&t);
        return ANUBIS_ERR_INTERNAL;
    }

    tv_put_u32(blob + 0, TV_MAGIC);
    tv_put_u32(blob + 4, (uint32_t)t.n);
    tv_put_u32(blob + 8, (uint32_t)count);
    tv_put_u32(blob + 12, (uint32_t)t.leaves);
    pos = 16;
    for (i = 0; i < count; i++) {
        tv_put_u32(blob + pos, blocks[i]); pos += 4;
        tv_put_u32(blob + pos, positions[i]); pos += 4;
        tv_put_u32(blob + pos, (uint32_t)(t.levels - 1)); pos += 4;
    }
    for (i = 0; i < count; i++) {
        tv_proof(&t, blocks[i], blob + pos);
        pos += proof_len;
    }
    for (i = 0; i < count; i++) {
        size_t e = (size_t)blocks[i] * TV_BLOCK;
        for (l = 0; l < TV_BLOCK; l++) {
            tv_put_u32(blob + pos, (uint32_t)t.c[e + l]);
            pos += 4;
        }
    }
    to_hex(blob, blob_len, out_hex);
    free(blob);
    tv_tree_free(&t);
    return ANUBIS_OK;
}

/* The verifier must check that the witness answers *its* sample, not a set of
 * blocks the client chose. This parses only the descriptors. */
ANUBIS_EXPORT
int anubis_tensor_v_check_sample(const char *witness_hex,
                                 const uint32_t *blocks,
                                 const uint32_t *positions, int count) {
    uint8_t *w = NULL;
    size_t wlen;
    uint32_t magic, nw, wcount;
    int i, rc = ANUBIS_ERR_ARG;

    if (!witness_hex || !blocks || !positions || count <= 0) return ANUBIS_ERR_ARG;
    wlen = strlen(witness_hex);
    if (wlen == 0 || (wlen & 1)) return ANUBIS_ERR_ARG;
    w = malloc(wlen / 2);
    if (w == NULL) return ANUBIS_ERR_INTERNAL;
    if (hex_decode(witness_hex, w, wlen / 2, &wlen) != ANUBIS_OK || wlen < 16) {
        goto out;
    }
    magic = tv_get_u32(w + 0);
    nw = tv_get_u32(w + 4);
    wcount = tv_get_u32(w + 8);
    if (magic != TV_MAGIC || nw == 0 || wcount != (uint32_t)count) goto out;
    for (i = 0; i < count; i++) {
        if (tv_get_u32(w + 16 + (size_t)i * 12) != blocks[i] ||
            tv_get_u32(w + 16 + (size_t)i * 12 + 4) != positions[i]) {
            goto out;
        }
    }
    rc = ANUBIS_OK;
out:
    free(w);
    return rc;
}

/* Server side: check the proofs and recompute the sampled elements. The cost
 * is O(count * N) hashes/MACs, never the whole N^3 product. */
ANUBIS_EXPORT
int anubis_tensor_v_verify(const char *challenge_hex, int difficulty,
                           const char *root_hex, const char *witness_hex,
                           char *err, size_t err_cap) {
    uint8_t raw[4096], seed[32], chal[32], root[32];
    size_t raw_len = 0, root_len = 0, wlen;
    uint8_t *w = NULL;
    size_t proof_len;
    uint32_t magic, nw, count, leaves;
    int i, l, rc = ANUBIS_ERR_ARG;
    size_t nleaves;
    uint8_t arow[4096], brow[4096];

    if (err && err_cap) err[0] = '\0';
    if (!challenge_hex || !root_hex || !witness_hex) return ANUBIS_ERR_ARG;
    if (hex_decode(root_hex, root, sizeof root, &root_len) != ANUBIS_OK ||
        root_len != 32) {
        if (err) snprintf(err, err_cap, "root is not 32 bytes");
        return ANUBIS_ERR_ARG;
    }
    if (tv_seed_and_chal(challenge_hex, seed, chal, raw, &raw_len) != ANUBIS_OK) {
        if (err) snprintf(err, err_cap, "challenge is not hex");
        return ANUBIS_ERR_ARG;
    }
    wlen = strlen(witness_hex);
    if (wlen == 0 || (wlen & 1)) {
        if (err) snprintf(err, err_cap, "witness is not hex");
        return ANUBIS_ERR_ARG;
    }
    w = malloc(wlen / 2);
    if (w == NULL) return ANUBIS_ERR_INTERNAL;
    if (hex_decode(witness_hex, w, wlen / 2, &wlen) != ANUBIS_OK) {
        if (err) snprintf(err, err_cap, "witness is not hex");
        goto out;
    }
    if (wlen < 16) {
        if (err) snprintf(err, err_cap, "witness is too short");
        goto out;
    }
    magic = tv_get_u32(w + 0);
    nw = tv_get_u32(w + 4);
    count = tv_get_u32(w + 8);
    leaves = tv_get_u32(w + 12);
    if (magic != TV_MAGIC || nw != (uint32_t)tensor_dim(difficulty)) {
        if (err) snprintf(err, err_cap, "witness header mismatch");
        goto out;
    }
    nleaves = ((size_t)nw * (size_t)nw) / TV_BLOCK;
    if (count == 0 || count > TV_MAX_SAMPLES || leaves != nleaves) {
        if (err) snprintf(err, err_cap, "witness sample count mismatch");
        goto out;
    }
    {
        int levels = 0;
        size_t c = nleaves;
        while (c > 1) { c = (c + 1) / 2; levels++; }
        proof_len = (size_t)levels * 32;
        if (wlen != 16 + (size_t)count * 12 + (size_t)count * proof_len +
                       (size_t)count * TV_BLOCK * 4) {
            if (err) snprintf(err, err_cap, "witness length mismatch");
            goto out;
        }
    }

    /* descriptors */
    for (i = 0; i < (int)count; i++) {
        uint32_t block = tv_get_u32(w + 16 + (size_t)i * 12);
        uint32_t depth = tv_get_u32(w + 16 + (size_t)i * 12 + 8);
        if (block >= nleaves || depth != proof_len / 32) {
            if (err) snprintf(err, err_cap, "witness descriptor %d is invalid", i);
            goto out;
        }
    }

    {
        size_t proof_off = 16 + (size_t)count * 12;
        size_t block_off = proof_off + (size_t)count * proof_len;

        for (i = 0; i < (int)count; i++) {
            uint32_t block = tv_get_u32(w + 16 + (size_t)i * 12);
            uint32_t at = tv_get_u32(w + 16 + (size_t)i * 12 + 4);
            const uint8_t *block_bytes = w + block_off + (size_t)i * TV_BLOCK * 4;
            uint8_t cur[32];
            size_t idx = block;

            if (at >= TV_BLOCK) {
                if (err) snprintf(err, err_cap, "sample %d has a bad position", i);
                goto out;
            }
            tv_leaf(chal, block, block_bytes, cur);
            for (l = 0; l < (int)(proof_len / 32); l++) {
                const uint8_t *sib = w + proof_off + (size_t)i * proof_len +
                                     (size_t)l * 32;
                uint8_t next[32];
                if ((idx & 1) != 0) {
                    tv_node(sib, cur, next);
                } else {
                    tv_node(cur, sib, next);
                }
                memcpy(cur, next, 32);
                idx >>= 1;
            }
            if (memcmp(cur, root, 32) != 0) {
                if (err) snprintf(err, err_cap, "sample %d does not match the root", i);
                goto out;
            }

            /* Recompute C[block*32+at] from the stream. */
            {
                size_t global = (size_t)block * TV_BLOCK + at;
                size_t row = global / nw;
                size_t col = global % nw;
                int32_t want = (int32_t)tv_get_u32(block_bytes + at * 4);
                int32_t sum = 0;
                int k;

                tv_stream_bytes(seed, row * nw, nw, arow);
                tv_stream_bytes(seed, (size_t)nw * nw + col * nw, nw, brow);
                for (k = 0; k < (int)nw; k++) {
                    sum += (int32_t)(arow[k] & 0x7f) * (int32_t)(int8_t)brow[k];
                }
                if (sum != want) {
                    if (err) snprintf(err, err_cap, "sample %d element mismatch", i);
                    goto out;
                }
            }
        }
    }
    rc = ANUBIS_OK;
out:
    free(w);
    return rc;
}

/* CUDA solve for the tensor tier. The GPU produces C; the digest, and unless
 * GPU verification was disabled the comparison that proves the GPU honest,
 * stay on the CPU. That is the same rule the other backends follow: a GPU
 * that quietly miscomputes one element must fail closed here rather than mint
 * a challenge the server would reject anyway. */
ANUBIS_EXPORT
int anubis_solve_tensor(const char *challenge_hex, int difficulty, int threads,
                        double budget_ms, uint32_t *out_nonce, char *out_hex,
                        double *out_ms) {
    uint8_t raw[4096];
    size_t raw_len = 0;
    double t0 = 0.0;
    (void)threads;   /* one GEMM: thread count is the GPU's business */
    (void)budget_ms; /* and so is the time, it is milliseconds */
    if (out_nonce != NULL) {
        *out_nonce = 0;
    }
    if (challenge_hex == NULL || out_hex == NULL) {
        return ANUBIS_ERR_ARG;
    }
    if (hex_decode(challenge_hex, raw, sizeof raw, &raw_len) != ANUBIS_OK) {
        return ANUBIS_ERR_ARG;
    }
#if defined(ANUBIS_HAVE_CUDA)
    if (anubis_cuda_tensor_available()) {
        int n = tensor_dim(difficulty);
        size_t cells = (size_t)n * (size_t)n;
        int32_t *c = malloc(cells * sizeof *c);
        if (c != NULL) {
            uint8_t seed[32];
            sha256_ctx s;
            double gpu_ms = 0.0;
            int rc;
            sha256_init(&s);
            sha256_update(&s, raw, raw_len);
            sha256_final(&s, seed);
            t0 = now_seconds();
            rc = anubis_cuda_tensor_c(seed, n, c, &gpu_ms);
            if (rc == 0) {
                uint8_t *le = malloc(cells * 4);
                if (le == NULL) {
                    free(c);
                    return ANUBIS_ERR_INTERNAL;
                }
                {
                    uint8_t digest[32];
                    char check[65];
                    size_t i;
                    for (i = 0; i < cells; i++) {
                        uint32_t v = (uint32_t)c[i];
                        le[4 * i + 0] = (uint8_t)v;
                        le[4 * i + 1] = (uint8_t)(v >> 8);
                        le[4 * i + 2] = (uint8_t)(v >> 16);
                        le[4 * i + 3] = (uint8_t)(v >> 24);
                    }
                    sha256_init(&s);
                    sha256_update(&s, le, cells * 4);
                    sha256_final(&s, digest);
                    to_hex(digest, 32, out_hex);
                    free(le);
                    if (anubis_gpu_verify() &&
                        (anubis_tensor_digest(challenge_hex, difficulty, check) !=
                             ANUBIS_OK ||
                         strcmp(check, out_hex) != 0)) {
                        fprintf(stderr,
                                "anubis: CUDA tensor digest %s is not the CPU digest %s; "
                                "falling back\n",
                                out_hex, check);
                        free(c);
                        {
                            int frc = anubis_tensor_digest(challenge_hex, difficulty, out_hex);
                            if (out_ms != NULL) {
                                *out_ms = (now_seconds() - t0) * 1000.0;
                            }
                            return frc;
                        }
                    }
                    free(c);
                    if (out_ms != NULL) {
                        *out_ms = (now_seconds() - t0) * 1000.0;
                    }
                    return ANUBIS_OK;
                }
            }
            free(c);
        }
    }
#endif
    t0 = now_seconds();
    {
        int rc = anubis_tensor_digest(challenge_hex, difficulty, out_hex);
        if (out_ms != NULL) {
            *out_ms = (now_seconds() - t0) * 1000.0;
        }
        return rc;
    }
}

/* ------------------------------------------------------------------ */
/* Public API: helpers                                                 */
/* ------------------------------------------------------------------ */

/* Plain SHA-256 for unit tests and diagnostics. */
ANUBIS_EXPORT
int anubis_sha256_hex(const char *data, size_t len, char *out_hex) {
    sha256_ctx c;
    uint8_t digest[32];

    if (!out_hex || (!data && len)) {
        return ANUBIS_ERR_ARG;
    }
    sha256_init(&c);
    sha256_update(&c, data, len);
    sha256_final(&c, digest);
    to_hex(digest, 32, out_hex);
    return ANUBIS_OK;
}

ANUBIS_EXPORT
const char *anubis_solver_version(void) {
    return "2.120";
}

ANUBIS_EXPORT
const char *anubis_solver_codename(void) {
    return "methionylthreonylthreonylglutaminylalanylprolylthreonylphenylalanylthreonylglutaminylprolylleucylglutaminylserylvalylvalylvalylleucylglutamylglycylserylthreonylalanylthreonylphenylalanylglutamylalanylhistidylisoleucylserylglycylphenylalanylprolylvalylprolylglutamylvalylseryltryptophylphenylalanylarginylaspartylglycylglutaminylvalylisoleucylserylthreonylserylthreonylleucylprolylglycylvalylglutaminylisoleucylserylphenylalanylserylaspartylglycylarginylalanyllysylleucylthreonylisoleucylprolylalanylvalylthreonyllysylalanylasparaginylserylglycylarginyltyrosylserylleucyllysylalanylthreonylasparaginylglycylserylglycylglutaminylalanylthreonylserylthreonylalanylglutamylleucylleucylvalyllysylalanylglutamylthreonylalanylprolylprolylasparaginylphenylalanylvalylglutaminylarginylleucylglutaminylserylmethionylthreonylvalylarginylglutaminylglycylserylglutaminylvalylarginylleucylglutaminylvalylarginylvalylthreonylglycylisoleucylprolylasparaginylprolylvalylvalyllysylphenylalanyltyrosylarginylaspartylglycylalanylglutamylisoleucylglutaminylserylserylleucylaspartylphenylalanylglutaminylisoleucylserylglutaminylglutamylglycylaspartylleucyltyrosylserylleucylleucylisoleucylalanylglutamylalanyltyrosylprolylglutamylaspartylserylglycylthreonyltyrosylserylvalylasparaginylalanylthreonylasparaginylserylvalylglycylarginylalanylthreonylserylthreonylalanylglutamylleucylleucylvalylglutaminylglycylglutamylglutamylglutamylvalylprolylalanyllysyllysylthreonyllysylthreonylisoleucylvalylserylthreonylalanylglutaminylisoleucylserylglutamylserylarginylglutaminylthreonylarginylisoleucylglutamyllysyllysylisoleucylglutamylalanylhistidylphenylalanylaspartylalanylarginylserylisoleucylalanylthreonylvalylglutamylmethionylvalylisoleucylaspartylglycylalanylalanylglycylglutaminylglutaminylleucylprolylhistidyllysylthreonylprolylprolylarginylisoleucylprolylprolyllysylprolyllysylserylarginylserylprolylthreonylprolylprolylserylisoleucylalanylalanyllysylalanylglutaminylleucylalanylarginylglutaminylglutaminylserylprolylserylprolylisoleucylarginylhistidylserylprolylserylprolylvalylarginylhistidylvalylarginylalanylprolylthreonylprolylserylprolylvalylarginylserylvalylserylprolylalanylalanylarginylisoleucylserylthreonylserylprolylisoleucylarginylserylvalylarginylserylprolylleucylleucylmethionylarginyllysylthreonylglutaminylalanylserylthreonylvalylalanylthreonylglycylprolylglutamylvalylprolylprolylprolyltryptophyllysylglutaminylglutamylglycyltyrosylvalylalanylserylserylserylglutamylalanylglutamylmethionylarginylglutamylthreonylthreonylleucylthreonylthreonylserylthreonylglutaminylisoleucylarginylthreonylglutamylglutamylarginyltryptophylglutamylglycylarginyltyrosylglycylvalylglutaminylglutamylglutaminylvalylthreonylisoleucylserylglycylalanylalanylglycylalanylalanylalanylserylvalylserylalanylserylalanylseryltyrosylalanylalanylglutamylalanylvalylalanylthreonylglycylalanyllysylglutamylvalyllysylglutaminylaspartylalanylaspartyllysylserylalanylalanylvalylalanylthreonylvalylvalylalanylalanylvalylaspartylmethionylalanylarginylvalylarginylglutamylprolylvalylisoleucylserylalanylvalylglutamylglutaminylthreonylalanylglutaminylarginylthreonylthreonylthreonylthreonylalanylvalylhistidylisoleucylglutaminylprolylalanylglutaminylglutamylglutaminylvalylarginyllysylglutamylalanylglutamyllysylthreonylalanylvalylthreonyllysylvalylvalylvalylalanylalanylaspartyllysylalanyllysylglutamylglutaminylglutamylleucyllysylserylarginylthreonyllysylglutamylisoleucylisoleucylthreonylthreonyllysylglutaminylglutamylglutaminylmethionylhistidylvalylthreonylhistidylglutamylglutaminylisoleucylarginyllysylglutamylthreonylglutamyllysylthreonylphenylalanylvalylprolyllysylvalylvalylisoleucylserylalanylalanyllysylalanyllysylglutamylglutaminylglutamylthreonylarginylisoleucylserylglutamylglutamylisoleucylthreonyllysyllysylglutaminyllysylglutaminylvalylthreonylglutaminylglutamylalanylisoleucylmethionyllysylglutamylthreonylarginyllysylthreonylvalylvalylprolyllysylvalylisoleucylvalylalanylthreonylprolyllysylvalyllysylglutamylglutaminylaspartylleucylvalylserylarginylglycylarginylglutamylglycylisoleucylthreonylthreonyllysylarginylglutamylglutaminylvalylglutaminylisoleucylthreonylglutaminylglutamyllysylmethionylarginyllysylglutamylalanylglutamyllysylthreonylalanylleucylserylthreonylisoleucylalanylvalylalanylthreonylalanyllysylalanyllysylglutamylglutaminylglutamylthreonylisoleucylleucylarginylthreonylarginylglutamylthreonylmethionylalanylthreonylarginylglutaminylglutamylglutaminylisoleucylglutaminylvalylthreonylhistidylglycyllysylvalylaspartylvalylglycyllysyllysylalanylglutamylalanylvalylalanylthreonylvalylvalylalanylalanylvalylaspartylglutaminylalanylarginylvalylarginylglutamylprolylarginylglutamylprolylglycylhistidylleucylglutamylglutamylseryltyrosylalanylglutaminylglutaminylthreonylthreonylleucylglutamyltyrosylglycyltyrosyllysylglutamylarginylisoleucylserylalanylalanyllysylvalylalanylglutamylprolylprolylglutaminylarginylprolylalanylserylglutamylprolylhistidylvalylvalylprolyllysylalanylvalyllysylprolylarginylvalylisoleucylglutaminylalanylprolylserylglutamylthreonylhistidylisoleucyllysylthreonylthreonylaspartylglutaminyllysylglycylmethionylhistidylisoleucylserylserylglutaminylisoleucyllysyllysylthreonylthreonylaspartylleucylthreonylthreonylglutamylarginylleucylvalylhistidylvalylaspartyllysylarginylprolylarginylthreonylalanylserylprolylhistidylphenylalanylthreonylvalylseryllysylisoleucylserylvalylprolyllysylthreonylglutamylhistidylglycyltyrosylglutamylalanylserylisoleucylalanylglycylserylalanylisoleucylalanylthreonylleucylglutaminyllysylglutamylleucylserylalanylthreonylserylserylalanylglutaminyllysylisoleucylthreonyllysylserylvalyllysylalanylprolylthreonylvalyllysylprolylserylglutamylthreonylarginylvalylarginylalanylglutamylprolylthreonylprolylleucylprolylglutaminylphenylalanylprolylphenylalanylalanylaspartylthreonylprolylaspartylthreonyltyrosyllysylserylglutamylalanylglycylvalylglutamylvalyllysyllysylglutamylvalylglycylvalylserylisoleucylthreonylglycylthreonylthreonylvalylarginylglutamylglutamylarginylphenylalanylglutamylvalylleucylhistidylglycylarginylglutamylalanyllysylvalylthreonylglutamylthreonylalanylarginylvalylprolylalanylprolylvalylglutamylisoleucylprolylvalylthreonylprolylprolylthreonylleucylvalylserylglycylleucyllysylasparaginylvalylthreonylvalylisoleucylglutamylglycylglutamylserylvalylthreonylleucylglutamylcysteinylhistidylisoleucylserylglycyltyrosylprolylserylprolylthreonylvalylthreonyltryptophyltyrosylarginylglutamylaspartyltyrosylglutaminylisoleucylglutamylserylserylisoleucylaspartylphenylalanylglutaminylisoleucylthreonylphenylalanylglutaminylserylglycylisoleucylalanylarginylleucylmethionylisoleucylarginylglutamylalanylphenylalanylalanylglutamylaspartylserylglycylarginylphenylalanylthreonylcysteinylserylalanylvalylasparaginylglutamylalanylglycylthreonylvalylserylthreonylserylcysteinyltyrosylleucylalanylvalylglutaminylvalylserylglutamylglutamylphenylalanylglutamyllysylglutamylthreonylthreonylalanylvalylthreonylglutamyllysylphenylalanylthreonylthreonylglutamylglutamyllysylarginylphenylalanylvalylglutamylserylarginylaspartylvalylvalylmethionylthreonylaspartylthreonylserylleucylthreonylglutamylglutamylglutaminylalanylglycylprolylglycylglutamylprolylalanylalanylprolyltyrosylphenylalanylisoleucylthreonyllysylprolylvalylvalylglutaminyllysylleucylvalylglutamylglycylglycylserylvalylvalylphenylalanylglycylcysteinylglutaminylvalylglycylglycylasparaginylprolyllysylprolylhistidylvalyltyrosyltryptophyllysyllysylserylglycylvalylprolylleucylthreonylthreonylglycyltyrosylarginyltyrosyllysylvalylseryltyrosylasparaginyllysylglutaminylthreonylglycylglutamylcysteinyllysylleucylvalylisoleucylserylmethionylthreonylphenylalanylalanylaspartylaspartylalanylglycylglutamyltyrosylthreonylisoleucylvalylvalylarginylasparaginyllysylhistidylglycylglutamylthreonylserylalanylserylalanylserylleucylleucylglutamylglutamylalanylaspartyltyrosylglutamylleucylleucylmethionyllysylserylglutaminylglutaminylglutamylmethionylleucyltyrosylglutaminylthreonylglutaminylvalylthreonylalanylphenylalanylvalylglutaminylglutamylprolylglutamylvalylglycylglutamylthreonylalanylprolylglycylphenylalanylvalyltyrosylserylglutamyltyrosylglutamyllysylglutamyltyrosylglutamyllysylglutamylglutaminylalanylleucylisoleucylarginyllysyllysylmethionylalanyllysylaspartylthreonylvalylvalylvalylarginylthreonyltyrosylvalylglutamylaspartylglutaminylglutamylphenylalanylhistidylisoleucylserylserylphenylalanylglutamylglutamylarginylleucylisoleucyllysylglutamylisoleucylglutamyltyrosylarginylisoleucylisoleucyllysylthreonylthreonylleucylglutamylglutamylleucylleucylglutamylglutamylaspartylglycylglutamylglutamyllysylmethionylalanylvalylaspartylisoleucylserylglutamylserylglutamylalanylvalylglutamylserylglycylphenylalanylaspartylleucylarginylisoleucyllysylasparaginyltyrosylarginylisoleucylleucylglutamylglycylmethionylglycylvalylthreonylphenylalanylhistidylcysteinyllysylmethionylserylglycyltyrosylprolylleucylprolyllysylisoleucylalanyltryptophyltyrosyllysylaspartylglycyllysylarginylisoleucyllysylhistidylglycylglutamylarginyltyrosylglutaminylmethionylaspartylphenylalanylleucylglutaminylaspartylglycylarginylalanylserylleucylarginylisoleucylprolylvalylvalylleucylprolylglutamylaspartylglutamylglycylisoleucyltyrosylthreonylalanylphenylalanylalanylserylasparaginylisoleucyllysylglycylasparaginylalanylisoleucylcysteinylserylglycyllysylleucyltyrosylvalylglutamylprolylalanylalanylprolylleucylglycylalanylprolylthreonyltyrosylisoleucylprolylthreonylleucylglutamylprolylvalylserylarginylisoleucylarginylserylleucylserylprolylarginylserylvalylserylarginylserylprolylisoleucylarginylmethionylserylprolylalanylarginylmethionylserylprolylalanylarginylmethionylserylprolylalanylarginylmethionylserylprolylalanylarginylmethionylserylprolylglycylarginylarginylleucylglutamylglutamylthreonylaspartylglutamylserylglutaminylleucylglutamylarginylleucyltyrosyllysylprolylvalylphenylalanylvalylleucyllysylprolylvalylserylphenylalanyllysylcysteinylleucylglutamylglycylalanylasparaginylcysteinylarginylphenylalanylaspartylleucyllysylvalylvalylglycylarginylprolylmethionylprolylglutamylthreonylphenylalanyltryptophylphenylalanylhistidylaspartylglycylglutaminylglutaminylisoleucylvalylasparaginylaspartyltyrosylthreonylhistidyllysylvalylvalylisoleucyllysylglutamylaspartylglycylthreonylglutaminylserylleucylisoleucylisoleucylvalylprolylalanylthreonylprolylserylaspartylserylglycylglutamyltryptophylthreonylvalylvalylalanylglutaminylasparaginylarginylalanylglycylarginylserylserylisoleucylserylvalylisoleucylleucylthreonylvalylglutamylalanylvalylglutamylhistidylglutaminylvalyllysylprolylmethionylphenylalanylvalylglutamyllysylleucyllysylasparaginylvalylasparaginylisoleucyllysylglutamylglycylserylarginylleucylglutamylmethionyllysylvalylarginylalanylthreonylglycylasparaginylprolylasparaginylprolylaspartylisoleucylvalyltryptophylleucyllysylasparaginylserylaspartylisoleucylisoleucylvalylprolylhistidyllysyltyrosylprolyllysylisoleucylarginylisoleucylglutamylglycylthreonyllysylglycylglutamylalanylalanylleucyllysylisoleucylaspartylserylthreonylvalylserylglutaminylaspartylserylalanyltryptophyltyrosylthreonylalanylthreonylalanylisoleucylasparaginyllysylalanylglycylarginylaspartylthreonylthreonylarginylcysteinyllysylvalylasparaginylvalylglutamylvalylglutamylphenylalanylalanylglutamylprolylglutamylprolylglutamylarginyllysylleucylisoleucylisoleucylprolylarginylglycylthreonyltyrosylarginylalanyllysylglutamylisoleucylalanylalanylprolylglutamylleucylglutamylprolylleucylhistidylleucylarginyltyrosylglycylglutaminylglutamylglutaminyltryptophylglutamylglutamylglycylaspartylleucyltyrosylaspartyllysylglutamyllysylglutaminylglutaminyllysylprolylphenylalanylphenylalanyllysyllysyllysylleucylthreonylserylleucylarginylleucyllysylarginylphenylalanylglycylprolylalanylhistidylphenylalanylglutamylcysteinylarginylleucylthreonylprolylisoleucylserylaspartylprolylthreonylmethionylvalylvalylglutamyltryptophylleucylhistidylaspartylglycyllysylprolylleucylglutamylalanylalanylasparaginylarginylleucylarginylmethionylisoleucylasparaginylglutamylphenylalanylglycyltyrosylcysteinylserylleucylaspartyltyrosylglycylvalylalanyltyrosylserylarginylaspartylserylglycylisoleucylisoleucylthreonylcysteinylarginylalanylthreonylasparaginyllysyltyrosylglycylthreonylaspartylhistidylthreonylserylalanylthreonylleucylisoleucylvalyllysylaspartylglutamyllysylserylleucylvalylglutamylglutamylserylglutaminylleucylprolylglutamylglycylarginyllysylglycylleucylglutaminylarginylisoleucylglutamylglutamylleucylglutamylarginylmethionylalanylhistidylglutamylglycylalanylleucylthreonylglycylvalylthreonylthreonylaspartylglutaminyllysylglutamyllysylglutaminyllysylprolylaspartylisoleucylvalylleucyltyrosylprolylglutamylprolylvalylarginylvalylleucylglutamylglycylglutamylthreonylalanylarginylphenylalanylarginylcysteinylarginylvalylthreonylglycyltyrosylprolylglutaminylprolyllysylvalylasparaginyltryptophyltyrosylleucylasparaginylglycylglutaminylleucylisoleucylarginyllysylseryllysylarginylphenylalanylarginylvalylarginyltyrosylaspartylglycylisoleucylhistidyltyrosylleucylaspartylisoleucylvalylaspartylcysteinyllysylseryltyrosylaspartylthreonylglycylglutamylvalyllysylvalylthreonylalanylglutamylasparaginylprolylglutamylglycylvalylisoleucylglutamylhistidyllysylvalyllysylleucylglutamylisoleucylglutaminylglutaminylarginylglutamylaspartylphenylalanylarginylserylvalylleucylarginylarginylalanylprolylglutamylprolylarginylprolylglutamylphenylalanylhistidylvalylhistidylglutamylprolylglycyllysylleucylglutaminylphenylalanylglutamylvalylglutaminyllysylvalylaspartylarginylprolylvalylaspartylthreonylthreonylglutamylthreonyllysylglutamylvalylvalyllysylleucyllysylarginylalanylglutamylarginylisoleucylthreonylhistidylglutamyllysylvalylprolylglutamylglutamylserylglutamylglutamylleucylarginylseryllysylphenylalanyllysylarginylarginylthreonylglutamylglutamylglycyltyrosyltyrosylglutamylalanylisoleucylthreonylalanylvalylglutamylleucyllysylserylarginyllysyllysylaspartylglutamylseryltyrosylglutamylglutamylleucylleucylarginyllysylthreonyllysylaspartylglutamylleucylleucylhistidyltryptophylthreonyllysylglutamylleucylthreonylglutamylglutamylglutamyllysyllysylalanylleucylalanylglutamylglutamylglycyllysylisoleucylthreonylisoleucylprolylthreonylphenylalanyllysylprolylaspartyllysylisoleucylglutamylleucylserylprolylserylmethionylglutamylalanylprolyllysylisoleucylphenylalanylglutamylarginylisoleucylglutaminylserylglutaminylthreonylvalylglycylglutaminylglycylserylaspartylalanylhistidylphenylalanylarginylvalylarginylvalylvalylglycyllysylprolylaspartylprolylglutamylcysteinylglutamyltryptophyltyrosyllysylasparaginylglycylvalyllysylisoleucylglutamylarginylserylaspartylarginylisoleucyltyrosyltryptophyltyrosyltryptophylprolylglutamylaspartylasparaginylvalylcysteinylglutamylleucylvalylisoleucylarginylaspartylvalylthreonylalanylglutamylaspartylserylalanylserylisoleucylmethionylvalyllysylalanylisoleucylasparaginylisoleucylalanylglycylglutamylthreonylserylserylhistidylalanylphenylalanylleucylleucylvalylglutaminylalanyllysylglutaminylleucylisoleucylthreonylphenylalanylthreonylglutaminylglutamylleucylglutaminylaspartylvalylvalylalanyllysylglutamyllysylaspartylthreonylmethionylalanylthreonylphenylalanylglutamylcysteinylglutamylthreonylserylglutamylprolylphenylalanylvalyllysylvalyllysyltryptophyltyrosyllysylaspartylglycylmethionylglutamylvalylhistidylglutamylglycylaspartyllysyltyrosylarginylmethionylhistidylserylaspartylarginyllysylvalylhistidylphenylalanylleucylserylisoleucylleucylthreonylisoleucylaspartylthreonylserylaspartylalanylglutamylaspartyltyrosylserylcysteinylvalylleucylvalylglutamylaspartylglutamylasparaginylvalyllysylthreonylthreonylalanyllysylleucylisoleucylvalylglutamylglycylalanylvalylvalylglutamylphenylalanylvalyllysylglutamylleucylglutaminylaspartylisoleucylglutamylvalylprolylglutamylseryltyrosylserylglycylglutamylleucylglutamylcysteinylisoleucylvalylserylprolylglutamylasparaginylisoleucylglutamylglycyllysyltryptophyltyrosylhistidylasparaginylaspartylvalylglutamylleucyllysylserylasparaginylglycyllysyltyrosylthreonylisoleucylthreonylserylarginylarginylglycylarginylglutaminylasparaginylleucylthreonylvalyllysylaspartylvalylthreonyllysylglutamylaspartylglutaminylglycylglutamyltyrosylserylphenylalanylvalylisoleucylaspartylglycyllysyllysylthreonylthreonylcysteinyllysylleucyllysylmethionyllysylprolylarginylprolylisoleucylalanylisoleucylleucylglutaminylglycylleucylserylaspartylglutaminyllysylvalylcysteinylglutamylglycylaspartylisoleucylvalylglutaminylleucylglutamylvalyllysylvalylserylleucylglutamylserylvalylglutamylglycylvalyltryptophylmethionyllysylaspartylglycylglutaminylglutamylvalylglutaminylprolylserylaspartylarginylvalylhistidylisoleucylvalylisoleucylaspartyllysylglutaminylserylhistidylmethionylleucylleucylisoleucylglutamylaspartylmethionylthreonyllysylglutamylaspartylalanylglycylasparaginyltyrosylserylphenylalanylthreonylisoleucylprolylalanylleucylglycylleucylserylthreonylserylglycylarginylvalylserylvalyltyrosylserylvalylaspartylvalylisoleucylthreonylprolylleucyllysylaspartylvalylasparaginylvalylisoleucylglutamylglycylthreonyllysylalanylvalylleucylglutamylcysteinyllysylvalylserylvalylprolylaspartylvalylthreonylserylvalyllysyltryptophyltyrosylleucylasparaginylaspartylglutamylglutaminylisoleucyllysylprolylaspartylaspartylarginylvalylglutaminylalanylisoleucylvalyllysylglycylthreonyllysylglutaminylarginylleucylvalylisoleucylasparaginylarginylthreonylhistidylalanylserylaspartylglutamylglycylprolyltyrosyllysylleucylisoleucylvalylglycylarginylvalylglutamylthreonylasparaginylcysteinylasparaginylleucylserylvalylglutamyllysylisoleucyllysylisoleucylisoleucylarginylglycylleucylarginylaspartylleucylthreonylcysteinylthreonylglutamylthreonylglutaminylasparaginylvalylvalylphenylalanylglutamylvalylglutamylleucylserylhistidylserylglycylisoleucylaspartylvalylleucyltryptophylasparaginylphenylalanyllysylaspartyllysylglutamylisoleucyllysylprolylserylseryllysyltyrosyllysylisoleucylglutamylalanylhistidylglycyllysylisoleucyltyrosyllysylleucylthreonylvalylleucylasparaginylmethionylmethionyllysylaspartylaspartylglutamylglycyllysyltyrosylthreonylphenylalanyltyrosylalanylglycylglutamylasparaginylmethionylthreonylserylglycyllysylleucylthreonylvalylalanylglycylglycylalanylisoleucylseryllysylprolylleucylthreonylaspartylglutaminylthreonylvalylalanylglutamylserylglutaminylglutamylalanylvalylphenylalanylglutamylcysteinylglutamylvalylalanylasparaginylprolylaspartylseryllysylglycylglutamyltryptophylleucylarginylaspartylglycyllysylhistidylleucylprolylleucylthreonylasparaginylasparaginylisoleucylarginylserylglutamylserylaspartylglycylhistidyllysylarginylarginylleucylisoleucylisoleucylalanylalanylthreonyllysylleucylaspartylaspartylisoleucylglycylglutamyltyrosylthreonyltyrosyllysylvalylalanylthreonylseryllysylthreonylserylalanyllysylleucyllysylvalylglutamylalanylvalyllysylisoleucyllysyllysylthreonylleucyllysylasparaginylleucylthreonylvalylthreonylglutamylthreonylglutaminylaspartylalanylvalylphenylalanylthreonylvalylglutamylleucylthreonylhistidylprolylasparaginylvalyllysylglycylvalylglutaminyltryptophylisoleucyllysylasparaginylglycylvalylvalylleucylglutamylserylasparaginylglutamyllysyltyrosylalanylisoleucylserylvalyllysylglycylthreonylisoleucyltyrosylserylleucylarginylisoleucyllysylasparaginylcysteinylalanylisoleucylvalylaspartylglutamylserylvalyltyrosylglycylphenylalanylarginylleucylglycylarginylleucylglycylalanylserylalanylarginylleucylhistidylvalylglutamylthreonylvalyllysylisoleucylisoleucyllysyllysylprolyllysylaspartylvalylthreonylalanylleucylglutamylasparaginylalanylthreonylvalylalanylphenylalanylglutamylvalylserylvalylserylhistidylaspartylthreonylvalylprolylvalyllysyltryptophylphenylalanylhistidyllysylserylvalylglutamylisoleucyllysylprolylserylaspartyllysylhistidylarginylleucylvalylserylglutamylarginyllysylvalylhistidyllysylleucylmethionylleucylglutaminylasparaginylisoleucylserylprolylserylaspartylalanylglycylglutamyltyrosylthreonylalanylvalylvalylglycylglutaminylleucylglutamylcysteinyllysylalanyllysylleucylphenylalanylvalylglutamylthreonylleucylhistidylisoleucylthreonyllysylthreonylmethionyllysylasparaginylisoleucylglutamylvalylprolylglutamylthreonyllysylthreonylalanylserylphenylalanylglutamylcysteinylglutamylvalylserylhistidylphenylalanylasparaginylvalylprolylserylmethionyltryptophylleucyllysylasparaginylglycylvalylglutamylisoleucylglutamylmethionylserylglutamyllysylphenylalanyllysylisoleucylvalylvalylglutaminylglycyllysylleucylhistidylglutaminylleucylisoleucylisoleucylmethionylasparaginylthreonylserylthreonylglutamylaspartylserylalanylglutamyltyrosylthreonylphenylalanylvalylcysteinylglycylasparaginylaspartylglutaminylvalylserylalanylthreonylleucylthreonylvalylthreonylprolylisoleucylmethionylisoleucylthreonylserylmethionylleucyllysylaspartylisoleucylasparaginylalanylglutamylglutamyllysylaspartylthreonylisoleucylthreonylphenylalanylglutamylvalylthreonylvalylasparaginyltyrosylglutamylglycylisoleucylseryltyrosyllysyltryptophylleucyllysylasparaginylglycylvalylglutamylisoleucyllysylserylthreonylaspartyllysylcysteinylglutaminylmethionylarginylthreonyllysyllysylleucylthreonylhistidylserylleucylasparaginylisoleucylarginylasparaginylvalylhistidylphenylalanylglycylaspartylalanylalanylaspartyltyrosylthreonylphenylalanylvalylalanylglycyllysylalanylthreonylserylthreonylalanylthreonylleucyltyrosylvalylglutamylalanylarginylhistidylisoleucylglutamylphenylalanylarginyllysylhistidylisoleucyllysylaspartylisoleucyllysylvalylleucylglutamyllysyllysylarginylalanylmethionylphenylalanylglutamylcysteinylglutamylvalylserylglutamylprolylaspartylisoleucylthreonylvalylglutaminyltryptophylmethionyllysylaspartylaspartylglutaminylglutamylleucylglutaminylisoleucylthreonylaspartylarginylisoleucyllysylisoleucylglutaminyllysylglutamyllysyltyrosylvalylhistidylarginylleucylleucylisoleucylprolylserylthreonylarginylmethionylserylaspartylalanylglycyllysyltyrosylthreonylvalylvalylalanylglycylglycylasparaginylvalylserylthreonylalanyllysylleucylphenylalanylvalylglutamylglycylarginylaspartylvalylarginylisoleucylarginylserylisoleucyllysyllysylglutamylvalylglutaminylvalylisoleucylglutamyllysylglutaminylarginylalanylvalylvalylglutamylphenylalanylglutamylvalylasparaginylglutamylaspartylaspartylvalylaspartylalanylhistidyltryptophyltyrosyllysylaspartylglycylisoleucylglutamylisoleucylasparaginylphenylalanylglutaminylvalylglutaminylglutamylarginylhistidyllysyltyrosylvalylvalylglutamylarginylarginylisoleucylhistidylarginylmethionylphenylalanylisoleucylserylglutamylthreonylarginylglutaminylserylaspartylalanylglycylglutamyltyrosylthreonylphenylalanylvalylalanylglycylarginylasparaginylarginylserylserylvalylthreonylleucyltyrosylvalylasparaginylalanylprolylglutamylprolylprolylglutaminylvalylleucylglutaminylglutamylleucylglutaminylprolylvalylthreonylvalylglutaminylserylglycyllysylprolylalanylarginylphenylalanylcysteinylalanylmethionylisoleucylserylglycylarginylprolylglutaminylprolyllysylisoleucylseryltryptophyltyrosyllysylglutamylglutamylglutaminylleucylleucylserylthreonylglycylphenylalanyllysylcysteinyllysylphenylalanylleucylhistidylaspartylglycylglutaminylglutamyltyrosylthreonylleucylleucylleucylisoleucylglutamylalanylphenylalanylprolylglutamylaspartylalanylalanylvalyltyrosylthreonylcysteinylglutamylalanyllysylasparaginylaspartyltyrosylglycylvalylalanylthreonylthreonylserylalanylserylleucylserylvalylglutamylvalylprolylglutamylvalylvalylserylprolylaspartylglutaminylglutamylmethionylprolylvalyltyrosylprolylprolylalanylisoleucylisoleucylthreonylprolylleucylglutaminylaspartylthreonylvalylthreonylserylglutamylglycylglutaminylprolylalanylarginylphenylalanylglutaminylcysteinylarginylvalylserylglycylthreonylaspartylleucyllysylvalylseryltryptophyltyrosylseryllysylaspartyllysyllysylisoleucyllysylprolylserylarginylphenylalanylphenylalanylarginylmethionylthreonylglutaminylphenylalanylglutamylaspartylthreonyltyrosylglutaminylleucylglutamylisoleucylalanylglutamylalanyltyrosylprolylglutamylaspartylglutamylglycylthreonyltyrosylthreonylphenylalanylvalylalanylasparaginylasparaginylalanylvalylglycylglutaminylvalylserylserylthreonylalanylasparaginylleucylserylleucylglutamylalanylprolylglutamylserylisoleucylleucylhistidylglutamylarginylisoleucylglutamylglutaminylglutamylisoleucylglutamylmethionylglutamylmethionyllysylglutamylphenylalanylserylserylserylphenylalanylleucylserylalanylglutamylglutamylglutamylglycylleucylhistidylserylalanylglutamylleucylglutaminylleucylseryllysylisoleucylasparaginylglutamylthreonylleucylglutamylleucylleucylserylglutamylserylprolylvalyltyrosylprolylthreonyllysylphenylalanylaspartylserylglutamyllysylglutamylglycylthreonylglycylprolylisoleucylphenylalanylisoleucyllysylglutamylvalylserylasparaginylalanylaspartylisoleucylserylmethionylglycylaspartylvalylalanylthreonylleucylserylvalylthreonylvalylisoleucylglycylisoleucylprolyllysylprolyllysylisoleucylglutaminyltryptophylphenylalanylphenylalanylasparaginylglycylvalylleucylleucylthreonylprolylserylalanylaspartyltyrosyllysylphenylalanylvalylphenylalanylaspartylglycylaspartylaspartylhistidylserylleucylisoleucylisoleucylleucylphenylalanylthreonyllysylleucylglutamylaspartylglutamylglycylglutamyltyrosylthreonylcysteinylmethionylalanylserylasparaginylaspartyltyrosylglycyllysylthreonylisoleucylcysteinylserylalanyltyrosylleucyllysylisoleucylasparaginylseryllysylglycylglutamylglycylhistidyllysylaspartylthreonylglutamylthreonylglutamylserylalanylvalylalanyllysylserylleucylglutamyllysylleucylglycylglycylprolylcysteinylprolylprolylhistidylphenylalanylleucyllysylglutamylleucyllysylprolylisoleucylarginylcysteinylalanylglutaminylglycylleucylprolylalanylisoleucylphenylalanylglutamyltyrosylthreonylvalylvalylglycylglutamylprolylalanylprolylthreonylvalylthreonyltryptophylphenylalanyllysylglutamylasparaginyllysylglutaminylleucylcysteinylthreonylserylvalyltyrosyltyrosylthreonylisoleucylisoleucylhistidylasparaginylprolylasparaginylglycylserylglycylthreonylphenylalanylisoleucylvalylasparaginylaspartylprolylglutaminylarginylglutamylaspartylserylglycylleucyltyrosylisoleucylcysteinyllysylalanylglutamylasparaginylmethionylleucylglycylglutamylserylthreonylcysteinylalanylalanylglutamylleucylleucylvalylleucylleucylglutamylaspartylthreonylaspartylmethionylthreonylaspartylthreonylprolylcysteinyllysylalanyllysylserylthreonylprolylglutamylalanylprolylglutamylaspartylphenylalanylprolylglutaminylthreonylprolylleucyllysylglycylprolylalanylvalylglutamylalanylleucylaspartylserylglutamylglutaminylglutamylisoleucylalanylthreonylphenylalanylvalyllysylaspartylthreonylisoleucylleucyllysylalanylalanylleucylisoleucylthreonylglutamylglutamylasparaginylglutaminylglutaminylleucylseryltyrosylglutamylhistidylisoleucylalanyllysylalanylasparaginylglutamylleucylserylserylglutaminylleucylprolylleucylglycylalanylglutaminylglutamylleucylglutaminylserylisoleucylleucylglutamylglutaminylaspartyllysylleucylthreonylprolylglutamylserylthreonylarginylglutamylphenylalanylleucylcysteinylisoleucylasparaginylglycylserylisoleucylhistidylphenylalanylglutaminylprolylleucyllysylglutamylprolylserylprolylasparaginylleucylglutaminylleucylglutaminylisoleucylvalylglutaminylserylglutaminyllysylthreonylphenylalanylseryllysylglutamylglycylisoleucylleucylmethionylprolylglutamylglutamylprolylglutamylthreonylglutaminylalanylvalylleucylserylaspartylthreonylglutamyllysylisoleucylphenylalanylprolylserylalanylmethionylserylisoleucylglutamylglutaminylisoleucylasparaginylserylleucylthreonylvalylglutamylprolylleucyllysylthreonylleucylleucylalanylglutamylprolylglutamylglycylasparaginyltyrosylprolylglutaminylserylserylisoleucylglutamylprolylprolylmethionylhistidylseryltyrosylleucylthreonylserylvalylalanylglutamylglutamylvalylleucylserylleucyllysylglutamyllysylthreonylvalylserylaspartylthreonylasparaginylarginylglutamylglutaminylarginylvalylthreonylleucylglutaminyllysylglutaminylglutamylalanylglutaminylserylalanylleucylisoleucylleucylserylglutaminylserylleucylalanylglutamylglycylhistidylvalylglutamylserylleucylglutaminylserylprolylaspartylvalylmethionylisoleucylserylglutaminylvalylasparaginyltyrosylglutamylprolylleucylvalylprolylserylglutamylhistidylserylcysteinylthreonylglutamylglycylglycyllysylisoleucylleucylisoleucylglutamylserylalanylasparaginylprolylleucylglutamylasparaginylalanylglycylglutaminylaspartylserylalanylvalylarginylisoleucylglutamylglutamylglycyllysylserylleucylarginylphenylalanylprolylleucylalanylleucylglutamylglutamyllysylglutaminylvalylleucylleucyllysylglutamylglutamylhistidylserylaspartylasparaginylvalylvalylmethionylprolylprolylaspartylglutaminylisoleucylisoleucylglutamylseryllysylarginylglutamylprolylvalylalanylisoleucyllysyllysylvalylglutaminylglutamylvalylglutaminylglycylarginylaspartylleucylleucylseryllysylglutamylserylleucylleucylserylglycylisoleucylprolylglutamylglutamylglutaminylarginylleucylasparaginylleucyllysylisoleucylglutaminylisoleucylcysteinylarginylalanylleucylglutaminylalanylalanylvalylalanylserylglutamylglutaminylprolylglycylleucylphenylalanylserylglutamyltryptophylleucylarginylasparaginylisoleucylglutamyllysylvalylglutamylvalylglutamylalanylvalylasparaginylisoleucylthreonylglutaminylglutamylprolylarginylhistidylisoleucylmethionylcysteinylmethionyltyrosylleucylvalylthreonylserylalanyllysylserylvalylthreonylglutamylglutamylvalylthreonylisoleucylisoleucylisoleucylglutamylaspartylvalylaspartylprolylglutaminylmethionylalanylasparaginylleucyllysylmethionylglutamylleucylarginylaspartylalanylleucylcysteinylalanylisoleucylisoleucyltyrosylglutamylglutamylisoleucylaspartylisoleucylleucylthreonylalanylglutamylglycylprolylarginylisoleucylglutaminylglutaminylglycylalanyllysylthreonylserylleucylglutaminylglutamylglutamylmethionylaspartylserylphenylalanylserylglycylserylglutaminyllysylvalylglutamylprolylisoleucylthreonylglutamylprolylglutamylvalylglutamylseryllysyltyrosylleucylisoleucylserylthreonylglutamylglutamylvalylseryltyrosylphenylalanylasparaginylvalylglutaminylserylarginylvalyllysyltyrosylleucylaspartylalanylthreonylprolylvalylthreonyllysylglycylvalylalanylserylalanylvalylvalylserylaspartylglutamyllysylglutaminylaspartylglutamylserylleucyllysylprolylserylglutamylglutamyllysylglutamylglutamylserylserylserylglutamylserylglycylthreonylglutamylglutamylvalylalanylthreonylvalyllysylisoleucylglutaminylglutamylalanylglutamylglycylglycylleucylisoleucyllysylglutamylaspartylglycylprolylmethionylisoleucylhistidylthreonylprolylleucylvalylaspartylthreonylvalylserylglutamylglutamylglycylaspartylisoleucylvalylhistidylleucylthreonylthreonylserylisoleucylthreonylasparaginylalanyllysylglutamylvalylasparaginyltryptophyltyrosylphenylalanylglutamylasparaginyllysylleucylvalylprolylserylaspartylglutamyllysylphenylalanyllysylcysteinylleucylglutaminylaspartylglutaminylasparaginylthreonyltyrosylthreonylleucylvalylisoleucylaspartyllysylvalylasparaginylthreonylglutamylaspartylhistidylglutaminylglycylglutamyltyrosylvalylcysteinylglutamylalanylleucylasparaginylaspartylserylglycyllysylthreonylalanylthreonylserylalanyllysylleucylthreonylvalylvalyllysylarginylalanylalanylprolylvalylisoleucyllysylarginyllysylisoleucylglutamylprolylleucylglutamylvalylalanylleucylglycylhistidylleucylalanyllysylphenylalanylthreonylcysteinylglutamylisoleucylglutaminylserylalanylprolylasparaginylvalylarginylphenylalanylglutaminyltryptophylphenylalanyllysylalanylglycylarginylglutamylisoleucyltyrosylglutamylserylaspartyllysylcysteinylserylisoleucylarginylserylseryllysyltyrosylisoleucylserylserylleucylglutamylisoleucylleucylarginylthreonylglutaminylvalylvalylaspartylcysteinylglycylglutamyltyrosylthreonylcysteinyllysylalanylserylasparaginylglutamyltyrosylglycylserylvalylserylcysteinylthreonylalanylthreonylleucylthreonylvalylthreonylvalylprolylglycylglycylglutamyllysyllysylvalylarginyllysylleucylleucylprolylglutamylarginyllysylprolylglutamylprolyllysylglutamylglutamylvalylvalylleucyllysylserylvalylleucylarginyllysylarginylprolylglutamylglutamylglutamylglutamylprolyllysylvalylglutamylprolyllysyllysylleucylglutamyllysylvalyllysyllysylprolylalanylvalylprolylglutamylprolylprolylprolylprolyllysylprolylvalylglutamylglutamylvalylglutamylvalylprolylthreonylvalylthreonyllysylarginylglutamylarginyllysylisoleucylprolylglutamylprolylthreonyllysylvalylprolylglutamylisoleucyllysylprolylalanylisoleucylprolylleucylprolylalanylprolylglutamylprolyllysylprolyllysylprolylglutamylalanylglutamylvalyllysylthreonylisoleucyllysylprolylprolylprolylvalylglutamylprolylglutamylprolylthreonylprolylisoleucylalanylalanylprolylvalylthreonylvalylprolylvalylvalylglycyllysyllysylalanylglutamylalanyllysylalanylprolyllysylglutamylglutamylalanylalanyllysylprolyllysylglycylprolylisoleucyllysylglycylvalylprolyllysyllysylthreonylprolylserylprolylisoleucylglutamylalanylglutamylarginylarginyllysylleucylarginylprolylglycylserylglycylglycylglutamyllysylprolylprolylaspartylglutamylalanylprolylphenylalanylthreonyltyrosylglutaminylleucyllysylalanylvalylprolylleucyllysylphenylalanylvalyllysylglutamylisoleucyllysylaspartylisoleucylisoleucylleucylthreonylglutamylserylglutamylphenylalanylvalylglycylserylserylalanylisoleucylphenylalanylglutamylcysteinylleucylvalylserylprolylserylthreonylalanylisoleucylthreonylthreonyltryptophylmethionyllysylaspartylglycylserylasparaginylisoleucylarginylglutamylserylprolyllysylhistidylarginylphenylalanylisoleucylalanylaspartylglycyllysylaspartylarginyllysylleucylhistidylisoleucylisoleucylaspartylvalylglutaminylleucylserylaspartylalanylglycylglutamyltyrosylthreonylcysteinylvalylleucylarginylleucylglycylasparaginyllysylglutamyllysylthreonylserylthreonylalanyllysylleucylvalylvalylglutamylglutamylleucylprolylvalylarginylphenylalanylvalyllysylthreonylleucylglutamylglutamylglutamylvalylthreonylvalylvalyllysylglycylglutaminylprolylleucyltyrosylleucylserylcysteinylglutamylleucylasparaginyllysylglutamylarginylaspartylvalylvalyltryptophylarginyllysylaspartylglycyllysylisoleucylvalylvalylglutamyllysylprolylglycylarginylisoleucylvalylprolylglycylvalylisoleucylglycylleucylmethionylarginylalanylleucylthreonylisoleucylasparaginylaspartylalanylaspartylaspartylthreonylaspartylalanylglycylthreonyltyrosylthreonylvalylthreonylvalylglutamylasparaginylalanylasparaginylasparaginylleucylglutamylcysteinylserylserylcysteinylvalyllysylvalylvalylglutamylvalylisoleucylarginylaspartyltryptophylleucylvalyllysylprolylisoleucylarginylaspartylglutaminylhistidylvalyllysylprolyllysylglycylthreonylalanylisoleucylphenylalanylalanylcysteinylaspartylisoleucylalanyllysylaspartylthreonylprolylasparaginylisoleucyllysyltryptophylphenylalanyllysylglycyltyrosylaspartylglutamylisoleucylprolylalanylglutamylprolylasparaginylaspartyllysylthreonylglutamylisoleucylleucylarginylaspartylglycylasparaginylhistidylleucyltyrosylleucyllysylisoleucyllysylasparaginylalanylmethionylprolylglutamylaspartylisoleucylalanylglutamyltyrosylalanylvalylglutamylisoleucylglutamylglycyllysylarginyltyrosylprolylalanyllysylleucylthreonylleucylglycylglutamylarginylglutamylvalylglutamylleucylleucyllysylprolylisoleucylglutamylaspartylvalylthreonylisoleucyltyrosylglutamyllysylglutamylserylalanylserylphenylalanylaspartylalanylglutamylisoleucylserylglutamylalanylaspartylisoleucylprolylglycylglutaminyltryptophyllysylleucyllysylglycylglutamylleucylleucylarginylprolylserylprolylthreonylcysteinylglutamylisoleucyllysylalanylglutamylglycylglycyllysylarginylphenylalanylleucylthreonylleucylhistidyllysylvalyllysylleucylaspartylglutaminylalanylglycylglutamylvalylleucyltyrosylglutaminylalanylleucylasparaginylalanylisoleucylthreonylthreonylalanylisoleucylleucylthreonylvalyllysylglutamylisoleucylglutamylleucylaspartylphenylalanylalanylvalylprolylleucyllysylaspartylvalylthreonylvalylprolylglutamylarginylarginylglutaminylalanylarginylphenylalanylglutamylcysteinylvalylleucylthreonylarginylglutamylalanylasparaginylvalylisoleucyltryptophylseryllysylglycylprolylaspartylisoleucylisoleucyllysylserylserylaspartyllysylphenylalanylaspartylisoleucylisoleucylalanylaspartylglycyllysyllysylhistidylisoleucylleucylvalylisoleucylasparaginylaspartylserylglutaminylphenylalanylaspartylaspartylglutamylglycylvalyltyrosylthreonylalanylglutamylvalylglutamylglycyllysyllysylthreonylserylalanylarginylleucylphenylalanylvalylthreonylglycylisoleucylarginylleucyllysylphenylalanylmethionylserylprolylleucylglutamylaspartylglutaminylthreonylvalyllysylglutamylglycylglutamylthreonylalanylthreonylphenylalanylvalylcysteinylglutamylleucylserylhistidylglutamyllysylmethionylhistidylvalylvalyltryptophylphenylalanyllysylasparaginylaspartylalanyllysylleucylhistidylthreonylserylarginylthreonylvalylleucylisoleucylserylserylglutamylglycyllysylthreonylhistidyllysylleucylglutamylmethionyllysylglutamylvalylthreonylleucylaspartylaspartylisoleucylserylglutaminylisoleucyllysylalanylglutaminylvalyllysylglutamylleucylserylserylthreonylalanylglutaminylleucyllysylvalylleucylglutamylalanylaspartylprolyltyrosylphenylalanylthreonylvalyllysylleucylhistidylaspartyllysylthreonylalanylvalylglutamyllysylaspartylglutamylisoleucylthreonylleucyllysylcysteinylglutamylvalylseryllysylaspartylvalylprolylvalyllysyltryptophylphenylalanyllysylaspartylglycylglutamylglutamylisoleucylvalylprolylserylprolyllysyltyrosylserylisoleucyllysylalanylaspartylglycylleucylarginylarginylisoleucylleucyllysylisoleucyllysyllysylalanylaspartylleucyllysylaspartyllysylglycylglutamyltyrosylvalylcysteinylaspartylcysteinylglycylthreonylaspartyllysylthreonyllysylalanylasparaginylvalylthreonylvalylglutamylalanylarginylleucylisoleucylglutamylvalylglutamyllysylprolylleucyltyrosylglycylvalylglutamylvalylphenylalanylvalylglycylglutamylthreonylalanylhistidylphenylalanylglutamylisoleucylglutamylleucylserylglutamylprolylaspartylvalylhistidylglycylglutaminyltryptophyllysylleucyllysylglycylglutaminylprolylleucylthreonylalanylserylprolylaspartylcysteinylglutamylisoleucylisoleucylglutamylaspartylglycyllysyllysylhistidylisoleucylleucylisoleucylleucylhistidylasparaginylcysteinylglutaminylleucylglycylmethionylthreonylglycylglutamylvalylserylphenylalanylglutaminylalanylalanylasparaginylalanyllysylserylalanylalanylasparaginylleucyllysylvalyllysylglutamylleucylprolylleucylisoleucylphenylalanylisoleucylthreonylprolylleucylserylaspartylvalyllysylvalylphenylalanylglutamyllysylaspartylglutamylalanyllysylphenylalanylglutamylcysteinylglutamylvalylserylarginylglutamylprolyllysylthreonylphenylalanylarginyltryptophylleucyllysylglycylthreonylglutaminylglutamylisoleucylthreonylglycylaspartylaspartylarginylphenylalanylglutamylleucylisoleucyllysylaspartylglycylthreonyllysylhistidylserylmethionylvalylisoleucyllysylserylalanylalanylphenylalanylglutamylaspartylglutamylalanyllysyltyrosylmethionylphenylalanylglutamylalanylglutamylaspartyllysylhistidylthreonylserylglycyllysylleucylisoleucylisoleucylglutamylglycylisoleucylarginylleucyllysylphenylalanylleucylthreonylprolylleucyllysylaspartylvalylthreonylalanyllysylglutamyllysylglutamylserylalanylvalylphenylalanylthreonylvalylglutamylleucylserylhistidylaspartylasparaginylisoleucylarginylvalyllysyltryptophylphenylalanyllysylasparaginylaspartylglutaminylarginylleucylhistidylthreonylthreonylarginylserylvalylserylmethionylglutaminylaspartylglutamylglycyllysylthreonylhistidylserylisoleucylthreonylphenylalanyllysylaspartylleucylserylisoleucylaspartylaspartylthreonylserylglutaminylisoleucylarginylvalylglutamylalanylmethionylglycylmethionylserylserylglutamylalanyllysylleucylthreonylvalylleucylglutamylglycylaspartylprolyltyrosylphenylalanylthreonylglycyllysylleucylglutaminylaspartyltyrosylthreonylglycylvalylglutamyllysylaspartylglutamylvalylisoleucylleucylglutaminylcysteinylglutamylisoleucylseryllysylalanylaspartylalanylprolylvalyllysyltryptophylphenylalanyllysylaspartylglycyllysylglutamylisoleucyllysylprolylseryllysylasparaginylalanylvalylisoleucyllysylthreonylaspartylglycyllysyllysylarginylmethionylleucylisoleucylleucyllysyllysylalanylleucyllysylserylaspartylisoleucylglycylglutaminyltyrosylthreonylcysteinylaspartylcysteinylglycylthreonylaspartyllysylthreonylserylglycyllysylleucylaspartylisoleucylglutamylaspartylarginylglutamylisoleucyllysylleucylvalylarginylprolylleucylhistidylserylvalylglutamylvalylmethionylglutamylthreonylglutamylthreonylalanylarginylphenylalanylglutamylthreonylglutamylisoleucylserylglutamylaspartylaspartylisoleucylhistidylalanylasparaginyltryptophyllysylleucyllysylglycylglutamylalanylleucylleucylglutaminylthreonylprolylaspartylcysteinylglutamylisoleucyllysylglutamylglutamylglycyllysylisoleucylhistidylserylleucylvalylleucylhistidylasparaginylcysteinylarginylleucylaspartylglutaminylthreonylglycylglycylvalylaspartylphenylalanylglutaminylalanylalanylasparaginylvalyllysylserylserylalanylhistidylleucylarginylvalyllysylprolylarginylvalylisoleucylglycylleucylleucylarginylprolylleucyllysylaspartylvalylthreonylvalylthreonylalanylglycylglutamylthreonylalanylthreonylphenylalanylaspartylcysteinylglutamylleucylseryltyrosylglutamylaspartylisoleucylprolylvalylglutamyltryptophyltyrosylleucyllysylglycyllysyllysylleucylglutamylprolylserylaspartyllysylvalylvalylprolylarginylserylglutamylglycyllysylvalylhistidylthreonylleucylthreonylleucylarginylaspartylvalyllysylleucylglutamylaspartylalanylglycylglutamylvalylglutaminylleucylthreonylalanyllysylaspartylphenylalanyllysylthreonylhistidylalanylasparaginylleucylphenylalanylvalyllysylglutamylprolylprolylvalylglutamylphenylalanylthreonyllysylprolylleucylglutamylaspartylglutaminylthreonylvalylglutamylglutamylglycylalanylthreonylalanylvalylleucylglutamylcysteinylglutamylvalylserylarginylglutamylasparaginylalanyllysylvalyllysyltryptophylphenylalanyllysylasparaginylglycylthreonylglutamylisoleucylleucyllysylseryllysyllysyltyrosylglutamylisoleucylvalylalanylaspartylglycylarginylvalylarginyllysylleucylvalylisoleucylhistidylaspartylcysteinylthreonylprolylglutamylaspartylisoleucyllysylthreonyltyrosylthreonylcysteinylaspartylalanyllysylaspartylphenylalanyllysylthreonylserylcysteinylasparaginylleucylasparaginylvalylvalylprolylprolylhistidylvalylglutamylphenylalanylleucylarginylprolylleucylthreonylaspartylleucylglutaminylvalylarginylglutamyllysylglutamylmethionylalanylarginylphenylalanylglutamylcysteinylglutamylleucylserylarginylglutamylasparaginylalanyllysylvalyllysyltryptophylphenylalanyllysylaspartylglycylalanylglutamylisoleucyllysyllysylglycyllysyllysyltyrosylaspartylisoleucylisoleucylseryllysylglycylalanylvalylarginylisoleucylleucylvalylisoleucylasparaginyllysylcysteinylleucylleucylaspartylaspartylglutamylalanylglutamyltyrosylserylcysteinylglutamylvalylarginylthreonylalanylarginylthreonylserylglycylmethionylleucylthreonylvalylleucylglutamylglutamylglutamylalanylvalylphenylalanylthreonyllysylasparaginylleucylalanylasparaginylisoleucylglutamylvalylserylglutamylthreonylaspartylthreonylisoleucyllysylleucylvalylcysteinylglutamylvalylseryllysylprolylglycylalanylglutamylvalylisoleucyltryptophyltyrosyllysylglycylaspartylglutamylglutamylisoleucylisoleucylglutamylthreonylglycylarginyltyrosylglutamylisoleucylleucylthreonylglutamylglycylarginyllysylarginylisoleucylleucylvalylisoleucylglutaminylasparaginylalanylhistidylleucylglutamylaspartylalanylglycylasparaginyltyrosylasparaginylcysteinylarginylleucylprolylserylserylarginylthreonylaspartylglycyllysylvalyllysylvalylhistidylglutamylleucylalanylalanylglutamylphenylalanylisoleucylseryllysylprolylglutaminylasparaginylleucylglutamylisoleucylleucylglutamylglycylglutamyllysylalanylglutamylphenylalanylvalylcysteinylserylisoleucylseryllysylglutamylserylphenylalanylprolylvalylglutaminyltryptophyllysylarginylaspartylaspartyllysylthreonylleucylglutamylserylglycylaspartyllysyltyrosylaspartylvalylisoleucylalanylaspartylglycyllysyllysylarginylvalylleucylvalylvalyllysylaspartylalanylthreonylleucylglutaminylaspartylmethionylglycylthreonyltyrosylvalylvalylmethionylvalylglycylalanylalanylarginylalanylalanylalanylhistidylleucylthreonylvalylisoleucylglutamyllysylleucylarginylisoleucylvalylvalylprolylleucyllysylaspartylthreonylarginylvalyllysylglutamylglutaminylglutaminylglutamylvalylvalylphenylalanylasparaginylcysteinylglutamylvalylasparaginylthreonylglutamylglycylalanyllysylalanyllysyltryptophylphenylalanylarginylasparaginylglutamylglutamylalanylisoleucylphenylalanylaspartylserylseryllysyltyrosylisoleucylisoleucylleucylglutaminyllysylaspartylleucylvalyltyrosylthreonylleucylarginylisoleucylarginylaspartylalanylhistidylleucylaspartylaspartylglutaminylalanylasparaginyltyrosylasparaginylvalylserylleucylthreonylasparaginylhistidylarginylglycylglutamylasparaginylvalyllysylserylalanylalanylasparaginylleucylisoleucylvalylglutamylglutamylglutamylaspartylleucylarginylisoleucylvalylglutamylprolylleucyllysylaspartylisoleucylglutamylthreonylmethionylglutamyllysyllysylserylvalylthreonylphenylalanyltryptophylcysteinyllysylvalylasparaginylarginylleucylasparaginylvalylthreonylleucyllysyltryptophylthreonyllysylasparaginylglycylglutamylglutamylvalylprolylphenylalanylaspartylasparaginylarginylvalylseryltyrosylarginylvalylaspartyllysyltyrosyllysylhistidylmethionylleucylthreonylisoleucyllysylaspartylcysteinylglycylphenylalanylprolylaspartylglutamylglycylglutamyltyrosylisoleucylvalylthreonylalanylglycylglutaminylaspartyllysylserylvalylalanylglutamylleucylleucylisoleucylisoleucylglutamylalanylprolylthreonylglutamylphenylalanylvalylglutamylhistidylleucylglutamylaspartylglutaminylthreonylvalylthreonylglutamylphenylalanylaspartylaspartylalanylvalylphenylalanylserylcysteinylglutaminylleucylserylarginylglutamyllysylalanylasparaginylvalyllysyltryptophyltyrosylarginylasparaginylglycylarginylglutamylisoleucyllysylglutamylglycyllysyllysyltyrosyllysylphenylalanylglutamyllysylaspartylglycylserylisoleucylhistidylarginylleucylisoleucylisoleucyllysylaspartylcysteinylarginylleucylaspartylaspartylglutamylcysteinylglutamyltyrosylalanylcysteinylglycylvalylglutamylaspartylarginyllysylserylarginylalanylarginylleucylphenylalanylvalylglutamylglutamylisoleucylprolylvalylglutamylisoleucylisoleucylarginylprolylprolylglutaminylaspartylisoleucylleucylglutamylalanylprolylglycylalanylaspartylvalylvalylphenylalanylleucylalanylglutamylleucylasparaginyllysylaspartyllysylvalylglutamylvalylglutaminyltryptophylleucylarginylasparaginylasparaginylmethionylvalylvalylvalylglutaminylglycylaspartyllysylhistidylglutaminylmethionylmethionylserylglutamylglycyllysylisoleucylhistidylarginylleucylglutaminylisoleucylcysteinylaspartylisoleucyllysylprolylarginylaspartylglutaminylglycylglutamyltyrosylarginylphenylalanylisoleucylalanyllysylaspartyllysylglutamylalanylarginylalanyllysylleucylglutamylleucylalanylalanylalanylprolyllysylisoleucyllysylthreonylalanylaspartylglutaminylaspartylleucylvalylvalylaspartylvalylglycyllysylprolylleucylthreonylmethionylvalylvalylprolyltyrosylaspartylalanyltyrosylprolyllysylalanylglutamylalanylglutamyltryptophylphenylalanyllysylglutamylasparaginylglutamylprolylleucylserylthreonyllysylthreonylisoleucylaspartylthreonylthreonylalanylglutamylglutaminylthreonylserylphenylalanylarginylisoleucylleucylglutamylalanyllysyllysylglycylaspartyllysylglycylarginyltyrosyllysylisoleucylvalylleucylglutaminylasparaginyllysylhistidylglycyllysylalanylglutamylglycylphenylalanylisoleucylasparaginylleucyllysylvalylisoleucylaspartylvalylprolylglycylprolylvalylarginylasparaginylleucylglutamylvalylthreonylglutamylthreonylphenylalanylaspartylglycylglutamylvalylserylleucylalanyltryptophylglutamylglutamylprolylleucylthreonylaspartylglycylglycylseryllysylisoleucylisoleucylglycyltyrosylvalylvalylglutamylarginylarginylaspartylisoleucyllysylarginyllysylthreonyltryptophylvalylleucylalanylthreonylaspartylarginylalanylglutamylserylcysteinylglutamylphenylalanylthreonylvalylthreonylglycylleucylglutaminyllysylglycylglycylvalylglutamyltyrosylleucylphenylalanylarginylvalylserylalanylarginylasparaginylarginylvalylglycylthreonylglycylglutamylprolylvalylglutamylthreonylaspartylasparaginylprolylvalylglutamylalanylarginylseryllysyltyrosylaspartylvalylprolylglycylprolylprolylleucylasparaginylvalylthreonylisoleucylthreonylaspartylvalylasparaginylarginylphenylalanylglycylvalylserylleucylthreonyltryptophylglutamylprolylprolylglutamyltyrosylaspartylglycylglycylalanylglutamylisoleucylthreonylasparaginyltyrosylvalylisoleucylglutamylleucylarginylaspartyllysylthreonylserylisoleucylarginyltryptophylaspartylthreonylalanylmethionylthreonylvalylarginylalanylglutamylaspartylleucylserylalanylthreonylvalylthreonylaspartylvalylvalylglutamylglycylglutaminylglutamyltyrosylserylphenylalanylarginylvalylarginylalanylglutaminylasparaginylarginylisoleucylglycylvalylglycyllysylprolylserylalanylalanylthreonylprolylphenylalanylvalyllysylvalylalanylaspartylprolylisoleucylglutamylarginylprolylserylprolylprolylvalylasparaginylleucylthreonylserylserylaspartylglutaminylthreonylglutaminylserylserylvalylglutaminylleucyllysyltryptophylglutamylprolylprolylleucyllysylaspartylglycylglycylserylprolylisoleucylleucylglycyltyrosylisoleucylisoleucylglutamylarginylcysteinylglutamylglutamylglycyllysylaspartylasparaginyltryptophylisoleucylarginylcysteinylasparaginylmethionyllysylleucylvalylprolylglutamylleucylthreonyltyrosyllysylvalylthreonylglycylleucylglutamyllysylglycylasparaginyllysyltyrosylleucyltyrosylarginylvalylserylalanylglutamylasparaginyllysylalanylglycylvalylserylaspartylprolylserylglutamylisoleucylleucylglycylprolylleucylthreonylalanylaspartylaspartylalanylphenylalanylvalylglutamylprolylthreonylmethionylaspartylleucylserylalanylphenylalanyllysylaspartylglycylleucylglutamylvalylisoleucylvalylprolylasparaginylprolylisoleucylthreonylisoleucylleucylvalylprolylserylthreonylglycyltyrosylprolylarginylprolylthreonylalanylthreonyltryptophylcysteinylphenylalanylglycylaspartyllysylvalylleucylglutamylthreonylglycylaspartylarginylvalyllysylmethionyllysylthreonylleucylserylalanyltyrosylalanylglutamylleucylvalylisoleucylserylprolylserylglutamylarginylserylaspartyllysylglycylisoleucyltyrosylthreonylleucyllysylleucylglutamylasparaginylarginylvalyllysylthreonylisoleucylserylglycylglutamylisoleucylaspartylvalylasparaginylvalylisoleucylalanylarginylprolylserylalanylprolyllysylglutamylleucyllysylphenylalanylglycylaspartylisoleucylthreonyllysylaspartylserylvalylhistidylleucylthreonyltryptophylglutamylprolylprolylaspartylaspartylaspartylglycylglycylserylprolylleucylthreonylglycyltyrosylvalylvalylglutamyllysylarginylglutamylvalylserylarginyllysylthreonyltryptophylthreonyllysylvalylmethionylaspartylphenylalanylvalylthreonylaspartylleucylglutamylphenylalanylthreonylvalylprolylaspartylleucylvalylglutaminylglycyllysylglutamyltyrosylleucylphenylalanyllysylvalylcysteinylalanylarginylasparaginyllysylcysteinylglycylprolylglycylglutamylprolylalanyltyrosylvalylaspartylglutamylprolylvalylasparaginylmethionylserylthreonylprolylalanylthreonylvalylprolylaspartylprolylprolylglutamylasparaginylvalyllysyltryptophylarginylaspartylarginylthreonylalanylasparaginylserylisoleucylphenylalanylleucylthreonyltryptophylaspartylprolylprolyllysylasparaginylaspartylglycylglycylserylarginylisoleucyllysylglycyltyrosylisoleucylvalylglutamylarginylcysteinylprolylarginylglycylserylaspartyllysyltryptophylvalylalanylcysteinylglycylglutamylprolylvalylalanylglutamylthreonyllysylmethionylglutamylvalylthreonylglycylleucylglutamylglutamylglycyllysyltryptophyltyrosylalanyltyrosylarginylvalyllysylthreonylleucylasparaginylarginylglutaminylglycylalanylseryllysylprolylserylarginylprolylthreonylglutamylglutamylisoleucylglutaminylalanylvalylaspartylthreonylglutaminylglutamylalanylprolylglutamylisoleucylphenylalanylleucylaspartylvalyllysylleucylleucylalanylglycylleucylthreonylvalyllysylalanylglycylthreonyllysylisoleucylglutamylleucylprolylalanylthreonylvalylthreonylglycyllysylprolylglutamylprolyllysylisoleucylthreonyltryptophylthreonyllysylalanylaspartylmethionylisoleucylleucyllysylglutaminylaspartyllysylarginylisoleucylthreonylisoleucylglutamylasparaginylvalylprolyllysyllysylserylthreonylvalylthreonylisoleucylvalylaspartylseryllysylarginylserylaspartylthreonylglycylthreonyltyrosylisoleucylisoleucylglutamylalanylvalylasparaginylvalylcysteinylglycylarginylalanylthreonylalanylvalylvalylglutamylvalylasparaginylvalylleucylaspartyllysylprolylglycylprolylprolylalanylalanylphenylalanylaspartylisoleucylthreonylaspartylvalylthreonylasparaginylglutamylserylcysteinylleucylleucylthreonyltryptophylasparaginylprolylprolylarginylaspartylaspartylglycylglycylseryllysylisoleucylthreonylasparaginyltyrosylvalylvalylglutamylarginylarginylalanylthreonylaspartylserylglutamylvalyltryptophylhistidyllysylleucylserylserylthreonylvalyllysylaspartylthreonylasparaginylphenylalanyllysylalanylthreonyllysylleucylisoleucylprolylasparaginyllysylglutamyltyrosylisoleucylphenylalanylarginylvalylalanylalanylglutamylasparaginylmethionyltyrosylglycylalanylglycylglutamylprolylvalylglutaminylalanylserylprolylisoleucylthreonylalanyllysyltyrosylglutaminylphenylalanylaspartylprolylprolylglycylprolylprolylthreonylarginylleucylglutamylprolylserylaspartylisoleucylthreonyllysylaspartylalanylvalylthreonylleucylthreonyltryptophylcysteinylglutamylprolylaspartylaspartylaspartylglycylglycylserylprolylisoleucylthreonylglycyltyrosyltryptophylvalylglutamylarginylleucylaspartylprolylaspartylthreonylaspartyllysyltryptophylvalylarginylcysteinylasparaginyllysylmethionylprolylvalyllysylaspartylthreonylthreonyltyrosylarginylvalyllysylglycylleucylthreonylasparaginyllysyllysyllysyltyrosylarginylphenylalanylarginylvalylleucylalanylglutamylasparaginylleucylalanylglycylprolylglycyllysylprolylseryllysylserylthreonylglutamylprolylisoleucylleucylisoleucyllysylaspartylprolylisoleucylaspartylprolylprolyltryptophylprolylprolylglycyllysylprolylthreonylvalyllysylaspartylvalylglycyllysylthreonylserylvalylarginylleucylasparaginyltryptophylthreonyllysylprolylglutamylhistidylaspartylglycylglycylalanyllysylisoleucylglutamylseryltyrosylvalylisoleucylglutamylmethionylleucyllysylthreonylglycylthreonylaspartylglutamyltryptophylvalylarginylvalylalanylglutamylglycylvalylprolylthreonylthreonylglutaminylhistidylleucylleucylprolylglycylleucylmethionylglutamylglycylglutaminylglutamyltyrosylserylphenylalanylarginylvalylarginylalanylvalylasparaginyllysylalanylglycylglutamylserylglutamylprolylserylglutamylprolylserylaspartylprolylvalylleucylcysteinylarginylglutamyllysylleucyltyrosylprolylprolylserylprolylprolylarginyltryptophylleucylglutamylvalylisoleucylasparaginylisoleucylthreonyllysylasparaginylthreonylalanylaspartylleucyllysyltryptophylthreonylvalylprolylglutamyllysylaspartylglycylglycylserylprolylisoleucylthreonylasparaginyltyrosylisoleucylvalylglutamyllysylarginylaspartylvalylarginylarginyllysylglycyltryptophylglutaminylthreonylvalylaspartylthreonylthreonylvalyllysylaspartylthreonyllysylcysteinylthreonylvalylthreonylprolylleucylthreonylglutamylglycylserylleucyltyrosylvalylphenylalanylarginylvalylalanylalanylglutamylasparaginylalanylisoleucylglycylglutaminylserylaspartyltyrosylthreonylglutamylisoleucylglutamylaspartylserylvalylleucylalanyllysylaspartylthreonylphenylalanylthreonylthreonylprolylglycylprolylprolyltyrosylalanylleucylalanylvalylvalylaspartylvalylthreonyllysylarginylhistidylvalylaspartylleucyllysyltryptophylglutamylprolylprolyllysylasparaginylaspartylglycylglycylarginylprolylisoleucylglutaminylarginyltyrosylvalylisoleucylglutamyllysyllysylglutamylarginylleucylglycylthreonylarginyltryptophylvalyllysylalanylglycyllysylthreonylalanylglycylprolylaspartylcysteinylasparaginylphenylalanylarginylvalylthreonylaspartylvalylisoleucylglutamylglycylthreonylglutamylvalylglutaminylphenylalanylglutaminylvalylarginylalanylglutamylasparaginylglutamylalanylglycylvalylglycylhistidylprolylserylglutamylprolylthreonylglutamylisoleucylleucylserylisoleucylglutamylaspartylprolylthreonylserylprolylprolylserylprolylprolylleucylaspartylleucylhistidylvalylthreonylaspartylalanylglycylarginyllysylhistidylisoleucylalanylisoleucylalanyltryptophyllysylprolylprolylglutamyllysylasparaginylglycylglycylserylprolylisoleucylisoleucylglycyltyrosylhistidylvalylglutamylmethionylcysteinylprolylvalylglycylthreonylglutamyllysyltryptophylmethionylarginylvalylasparaginylserylarginylprolylisoleucyllysylaspartylleucyllysylphenylalanyllysylvalylglutamylglutamylglycylvalylvalylprolylaspartyllysylglutamyltyrosylvalylleucylarginylvalylarginylalanylvalylasparaginylalanylisoleucylglycylvalylserylglutamylprolylserylglutamylisoleucylserylglutamylasparaginylvalylvalylalanyllysylaspartylprolylaspartylcysteinyllysylprolylthreonylisoleucylaspartylleucylglutamylthreonylhistidylaspartylisoleucylisoleucylvalylisoleucylglutamylglycylglutamyllysylleucylserylisoleucylprolylvalylprolylphenylalanylarginylalanylvalylprolylvalylprolylthreonylvalylseryltryptophylhistidyllysylaspartylglycyllysylglutamylvalyllysylalanylserylaspartylarginylleucylthreonylmethionyllysylasparaginylaspartylhistidylisoleucylserylalanylhistidylleucylglutamylvalylprolyllysylserylvalylarginylalanylaspartylalanylglycylisoleucyltyrosylthreonylisoleucylthreonylleucylglutamylasparaginyllysylleucylglycylserylalanylthreonylalanylserylisoleucylasparaginylvalyllysylvalylisoleucylglycylleucylprolylglycylprolylcysteinyllysylaspartylisoleucyllysylalanylserylaspartylisoleucylthreonyllysylserylserylcysteinyllysylleucylthreonyltryptophylglutamylprolylprolylglutamylphenylalanylaspartylglycylglycylthreonylprolylisoleucylleucylhistidyltyrosylvalylleucylglutamylarginylarginylglutamylalanylglycylarginylarginylthreonyltyrosylisoleucylprolylvalylmethionylserylglycylglutamylasparaginyllysylleucylseryltryptophylthreonylvalyllysylaspartylleucylisoleucylprolylasparaginylglycylglutamyltyrosylphenylalanylphenylalanylarginylvalyllysylalanylvalylasparaginyllysylvalylglycylglycylglycylglutamyltyrosylisoleucylglutamylleucyllysylasparaginylprolylvalylisoleucylalanylglutaminylaspartylprolyllysylglutaminylprolylprolylaspartylprolylprolylvalylaspartylvalylglutamylvalylhistidylasparaginylprolylthreonylalanylglutamylalanylmethionylthreonylisoleucylthreonyltryptophyllysylprolylprolylleucyltyrosylaspartylglycylglycylseryllysylisoleucylmethionylglycyltyrosylisoleucylisoleucylglutamyllysylisoleucylalanyllysylglycylglutamylglutamylarginyltryptophyllysylarginylcysteinylasparaginylglutamylhistidylleucylvalylprolylisoleucylleucylthreonyltyrosylthreonylalanyllysylglycylleucylglutamylglutamylglycyllysylglutamyltyrosylglutaminylphenylalanylarginylvalylarginylalanylglutamylasparaginylalanylalanylglycylisoleucylserylglutamylprolylserylarginylalanylthreonylprolylprolylthreonyllysylalanylvalylaspartylprolylisoleucylaspartylalanylprolyllysylvalylisoleucylleucylarginylthreonylserylleucylglutamylvalyllysylarginylglycylaspartylglutamylisoleucylalanylleucylaspartylalanylserylisoleucylserylglycylserylprolyltyrosylprolylthreonylisoleucylthreonyltryptophylisoleucyllysylaspartylglutamylasparaginylvalylisoleucylvalylprolylglutamylglutamylisoleucyllysyllysylarginylalanylalanylprolylleucylvalylarginylarginylarginyllysylglycylglutamylvalylglutaminylglutamylglutamylglutamylprolylphenylalanylvalylleucylprolylleucylthreonylglutaminylarginylleucylserylisoleucylaspartylasparaginylseryllysyllysylglycylglutamylserylglutaminylleucylarginylvalylarginylaspartylserylleucylarginylprolylaspartylhistidylglycylleucyltyrosylmethionylisoleucyllysylvalylglutamylasparaginylaspartylhistidylglycylisoleucylalanyllysylalanylprolylcysteinylthreonylvalylserylvalylleucylaspartylthreonylprolylglycylprolylprolylisoleucylasparaginylphenylalanylvalylphenylalanylglutamylaspartylisoleucylarginyllysylthreonylserylvalylleucylcysteinyllysyltryptophylglutamylprolylprolylleucylaspartylaspartylglycylglycylserylglutamylisoleucylisoleucylasparaginyltyrosylthreonylleucylglutamyllysyllysylaspartyllysylthreonyllysylprolylaspartylserylglutamyltryptophylisoleucylvalylvalylthreonylserylthreonylleucylarginylhistidylcysteinyllysyltyrosylserylvalylthreonyllysylleucylisoleucylglutamylglycyllysylglutamyltyrosylleucylphenylalanylarginylvalylarginylalanylglutamylasparaginylarginylphenylalanylglycylprolylglycylprolylprolylcysteinylvalylseryllysylprolylleucylvalylalanyllysylaspartylprolylphenylalanylglycylprolylprolylaspartylalanylprolylaspartyllysylprolylisoleucylvalylglutamylaspartylvalylthreonylserylasparaginylserylmethionylleucylvalyllysyltryptophylasparaginylglutamylprolyllysylaspartylasparaginylglycylserylprolylisoleucylleucylglycyltyrosyltryptophylleucylglutamyllysylarginylglutamylvalylasparaginylserylthreonylhistidyltryptophylserylarginylvalylasparaginyllysylserylleucylleucylasparaginylalanylleucyllysylalanylasparaginylvalylaspartylglycylleucylleucylglutamylglycylleucylthreonyltyrosylvalylphenylalanylarginylvalylcysteinylalanylglutamylasparaginylalanylalanylglycylprolylglycyllysylphenylalanylserylprolylprolylserylaspartylprolyllysylthreonylalanylhistidylaspartylprolylisoleucylserylprolylprolylglycylprolylprolylisoleucylprolylarginylvalylthreonylaspartylthreonylserylserylthreonylthreonylisoleucylglutamylleucylglutamyltryptophylglutamylprolylprolylalanylphenylalanylasparaginylglycylglycylglycylglutamylisoleucylvalylglycyltyrosylphenylalanylvalylaspartyllysylglutaminylleucylvalylglycylthreonylasparaginyllysyltryptophylserylarginylcysteinylthreonylglutamyllysylmethionylisoleucyllysylvalylarginylglutaminyltyrosylthreonylvalyllysylglutamylisoleucylarginylglutamylglycylalanylaspartyltyrosyllysylleucylarginylvalylserylalanylvalylasparaginylalanylalanylglycylglutamylglycylprolylprolylglycylglutamylthreonylglutaminylprolylvalylthreonylvalylalanylglutamylprolylglutaminylglutamylprolylprolylalanylvalylglutamylleucylaspartylvalylserylvalyllysylglycylglycylisoleucylglutaminylisoleucylmethionylalanylglycyllysylthreonylleucylarginylisoleucylprolylalanylvalylvalylthreonylglycylarginylprolylvalylprolylthreonyllysylvalyltryptophylthreonyllysylglutamylglutamylglycylglutamylleucylaspartyllysylaspartylarginylvalylvalylisoleucylaspartylasparaginylvalylglycylthreonyllysylserylglutamylleucylisoleucylisoleucyllysylaspartylalanylleucylarginyllysylaspartylhistidylglycylarginyltyrosylvalylisoleucylthreonylalanylthreonylasparaginylserylcysteinylglycylseryllysylphenylalanylalanylalanylalanylarginylvalylglutamylvalylphenylalanylaspartylvalylprolylglycylprolylvalylleucylaspartylleucyllysylprolylvalylvalylthreonylasparaginylarginyllysylmethionylcysteinylleucylleucylasparaginyltryptophylserylaspartylprolylglutamylaspartylaspartylglycylglycylserylglutamylisoleucylthreonylglycylphenylalanylisoleucylisoleucylglutamylarginyllysylaspartylalanyllysylmethionylhistidylthreonyltryptophylarginylglutaminylprolylisoleucylglutamylthreonylglutamylarginylseryllysylcysteinylaspartylisoleucylthreonylglycylleucylleucylglutamylglycylglutaminylglutamyltyrosyllysylphenylalanylarginylvalylisoleucylalanyllysylasparaginyllysylphenylalanylglycylcysteinylglycylprolylprolylvalylglutamylisoleucylglycylprolylisoleucylleucylalanylvalylaspartylprolylleucylglycylprolylprolylthreonylserylprolylglutamylarginylleucylthreonyltyrosylthreonylglutamylarginylglutaminylarginylserylthreonylisoleucylthreonylleucylaspartyltryptophyllysylglutamylprolylarginylserylasparaginylglycylglycylserylprolylisoleucylglutaminylglycyltyrosylisoleucylisoleucylglutamyllysylarginylarginylhistidylaspartyllysylprolylaspartylphenylalanylglutamylarginylvalylasparaginyllysylarginylleucylcysteinylprolylthreonylthreonylserylphenylalanylleucylvalylglutamylasparaginylleucylaspartylglutamylhistidylglutaminylmethionyltyrosylglutamylphenylalanylarginylvalyllysylalanylvalylasparaginylglutamylisoleucylglycylglutamylserylglutamylprolylserylleucylprolylleucylasparaginylvalylvalylisoleucylglutaminylaspartylaspartylglutamylvalylprolylprolylthreonylisoleucyllysylleucylarginylleucylserylvalylarginylglycylaspartylthreonylisoleucyllysylvalyllysylalanylglycylglutamylprolylvalylhistidylisoleucylprolylalanylaspartylvalylthreonylglycylleucylprolylmethionylprolyllysylisoleucylglutamyltryptophylseryllysylasparaginylglutamylthreonylvalylisoleucylglutamyllysylprolylthreonylaspartylalanylleucylglutaminylisoleucylthreonyllysylglutamylglutamylvalylserylarginylserylglutamylalanyllysylthreonylglutamylleucylserylisoleucylprolyllysylalanylvalylarginylglutamylaspartyllysylglycylthreonyltyrosylthreonylvalylthreonylalanylserylasparaginylarginylleucylglycylserylvalylphenylalanylarginylasparaginylvalylhistidylvalylglutamylvalyltyrosylaspartylarginylprolylserylprolylprolylarginylasparaginylleucylalanylvalylthreonylaspartylisoleucyllysylalanylglutamylserylcysteinyltyrosylleucylthreonyltryptophylaspartylalanylprolylleucylaspartylasparaginylglycylglycylserylglutamylisoleucylthreonylhistidyltyrosylvalylisoleucylaspartyllysylarginylaspartylalanylserylarginyllysyllysylalanylglutamyltryptophylglutamylglutamylvalylthreonylasparaginylthreonylalanylvalylglutamyllysylarginyltyrosylglycylisoleucyltryptophyllysylleucylisoleucylprolylasparaginylglycylglutaminyltyrosylglutamylphenylalanylarginylvalylarginylalanylvalylasparaginyllysyltyrosylglycylisoleucylserylaspartylglutamylcysteinyllysylserylaspartyllysylvalylvalylisoleucylglutaminylaspartylprolyltyrosylarginylleucylprolylglycylprolylprolylglycyllysylprolyllysylvalylleucylalanylarginylthreonyllysylglycylserylmethionylleucylvalylseryltryptophylthreonylprolylprolylleucylaspartylasparaginylglycylglycylserylprolylisoleucylthreonylglycyltyrosyltryptophylleucylglutamyllysylarginylglutamylglutamylglycylserylprolyltyrosyltryptophylserylarginylvalylserylarginylalanylprolylisoleucylthreonyllysylvalylglycylleucyllysylglycylvalylglutamylphenylalanylasparaginylvalylprolylarginylleucylleucylglutamylglycylvalyllysyltyrosylglutaminylphenylalanylarginylalanylmethionylalanylisoleucylasparaginylalanylalanylglycylisoleucylglycylprolylprolylserylglutamylprolylserylaspartylprolylglutamylvalylalanylglycylaspartylprolylisoleucylphenylalanylprolylprolylglycylprolylprolylserylcysteinylprolylglutamylvalyllysylaspartyllysylthreonyllysylserylserylisoleucylserylleucylglycyltryptophyllysylprolylprolylalanyllysylaspartylglycylglycylserylprolylisoleucyllysylglycyltyrosylisoleucylvalylglutamylmethionylglutaminylglutamylglutamylglycylthreonylthreonylaspartyltryptophyllysylarginylvalylasparaginylglutamylprolylaspartyllysylleucylisoleucylthreonylthreonylcysteinylglutamylcysteinylvalylvalylprolylasparaginylleucyllysylglutamylleucylarginyllysyltyrosylarginylphenylalanylarginylvalyllysylalanylvalylasparaginylglutamylalanylglycylglutamylserylglutamylprolylserylaspartylthreonylthreonylglycylglutamylisoleucylprolylalanylthreonylaspartylisoleucylglutaminylglutamylglutamylprolylglutamylvalylphenylalanylisoleucylaspartylisoleucylglycylalanylglutaminylaspartylcysteinylleucylvalylcysteinyllysylalanylglycylserylglutaminylisoleucylarginylisoleucylprolylalanylvalylisoleucyllysylglycylarginylprolylthreonylprolyllysylserylseryltryptophylglutamylphenylalanylaspartylglycyllysylalanyllysyllysylalanylmethionyllysylaspartylglycylvalylhistidylaspartylisoleucylprolylglutamylaspartylalanylglutaminylleucylglutamylthreonylalanylglutamylasparaginylserylserylvalylisoleucylisoleucylisoleucylprolylglutamylcysteinyllysylarginylserylhistidylthreonylglycyllysyltyrosylserylisoleucylthreonylalanyllysylasparaginyllysylalanylglycylglutaminyllysylthreonylalanylasparaginylcysteinylarginylvalyllysylvalylmethionylaspartylvalylprolylglycylprolylprolyllysylaspartylleucyllysylvalylserylaspartylisoleucylthreonylarginylglycylserylcysteinylarginylleucylseryltryptophyllysylmethionylprolylaspartylaspartylaspartylglycylglycylaspartylarginylisoleucyllysylglycyltyrosylvalylisoleucylglutamyllysylarginylthreonylisoleucylaspartylglycyllysylalanyltryptophylthreonyllysylvalylasparaginylprolylaspartylcysteinylglycylserylthreonylthreonylphenylalanylvalylvalylprolylaspartylleucylleucylserylglutamylglutaminylglutaminyltyrosylphenylalanylphenylalanylarginylvalylarginylalanylglutamylasparaginylarginylphenylalanylglycylisoleucylglycylprolylprolylvalylglutamylthreonylisoleucylglutaminylarginylthreonylthreonylalanylarginylaspartylprolylisoleucyltyrosylprolylprolylaspartylprolylprolylisoleucyllysylleucyllysylisoleucylglycylleucylisoleucylthreonyllysylasparaginylthreonylvalylhistidylleucylseryltryptophyllysylprolylprolyllysylasparaginylaspartylglycylglycylserylprolylvalylthreonylhistidyltyrosylisoleucylvalylglutamylcysteinylleucylalanyltryptophylaspartylprolylthreonylglycylthreonyllysyllysylglutamylalanyltryptophylarginylglutaminylcysteinylasparaginyllysylarginylaspartylvalylglutamylglutamylleucylglutaminylphenylalanylthreonylvalylglutamylaspartylleucylvalylglutamylglycylglycylglutamyltyrosylglutamylphenylalanylarginylvalyllysylalanylvalylasparaginylalanylalanylglycylvalylseryllysylprolylserylalanylthreonylvalylglycylprolylcysteinylaspartylcysteinylglutaminylarginylprolylaspartylmethionylprolylprolylserylisoleucylaspartylleucyllysylglutamylphenylalanylmethionylglutamylvalylglutamylglutamylglycylthreonylasparaginylvalylasparaginylisoleucylvalylalanyllysylisoleucyllysylglycylvalylprolylphenylalanylprolylthreonylleucylthreonyltryptophylphenylalanyllysylalanylprolylprolyllysyllysylprolylaspartylasparaginyllysylglutamylprolylvalylleucyltyrosylaspartylthreonylhistidylvalylasparaginyllysylleucylvalylvalylaspartylaspartylthreonylcysteinylthreonylleucylvalylisoleucylprolylglutaminylserylarginylarginylserylaspartylthreonylglycylleucyltyrosylthreonylisoleucylthreonylalanylvalylasparaginylasparaginylleucylglycylthreonylalanylseryllysylglutamylmethionylarginylleucylasparaginylvalylleucylglycylarginylprolylglycylprolylprolylvalylglycylprolylisoleucyllysylphenylalanylglutamylserylvalylserylalanylaspartylglutaminylmethionylthreonylleucylseryltryptophylphenylalanylprolylprolyllysylaspartylaspartylglycylglycylseryllysylisoleucylthreonylasparaginyltyrosylvalylisoleucylglutamyllysylarginylglutamylalanylasparaginylarginyllysylthreonyltryptophylvalylhistidylvalylserylserylglutamylprolyllysylglutamylcysteinylthreonyltyrosylthreonylisoleucylprolyllysylleucylleucylglutamylglycylhistidylglutamyltyrosylvalylphenylalanylarginylisoleucylmethionylalanylglutaminylasparaginyllysyltyrosylglycylisoleucylglycylglutamylprolylleucylaspartylserylglutamylprolylglutamylthreonylalanylarginylasparaginylleucylphenylalanylserylvalylprolylglycylalanylprolylaspartyllysylprolylthreonylvalylserylserylvalylthreonylarginylasparaginylserylmethionylthreonylvalylasparaginyltryptophylglutamylglutamylprolylglutamyltyrosylaspartylglycylglycylserylprolylvalylthreonylglycyltyrosyltryptophylleucylglutamylmethionyllysylaspartylthreonylthreonylseryllysylarginyltryptophyllysylarginylvalylasparaginylarginylaspartylprolylisoleucyllysylalanylmethionylthreonylleucylglycylvalylseryltyrosyllysylvalylthreonylglycylleucylisoleucylglutamylglycylserylaspartyltyrosylglutaminylphenylalanylarginylvalyltyrosylalanylisoleucylasparaginylalanylalanylglycylvalylglycylprolylalanylserylleucylprolylserylaspartylprolylalanylthreonylalanylarginylaspartylprolylisoleucylalanylprolylprolylglycylprolylprolylphenylalanylprolyllysylvalylthreonylaspartyltryptophylthreonyllysylserylserylalanylaspartylleucylglutamyltryptophylserylprolylprolylleucyllysylaspartylglycylglycylseryllysylvalylthreonylglycyltyrosylisoleucylvalylglutamyltyrosyllysylglutamylglutamylglycyllysylglutamylglutamyltryptophylglutamyllysylglycyllysylaspartyllysylglutamylvalylarginylglycylthreonyllysylleucylvalylvalylthreonylglycylleucyllysylglutamylglycylalanylphenylalanyltyrosyllysylphenylalanylarginylvalylserylalanylvalylasparaginylisoleucylalanylglycylisoleucylglycylglutamylprolylglycylglutamylvalylthreonylaspartylvalylisoleucylglutamylmethionyllysylaspartylarginylleucylvalylserylprolylaspartylleucylglutaminylleucylaspartylalanylserylvalylarginylaspartylarginylisoleucylvalylvalylhistidylalanylglycylglycylvalylisoleucylarginylisoleucylisoleucylalanyltyrosylvalylserylglycyllysylprolylprolylprolylthreonylvalylthreonyltryptophylasparaginylmethionylasparaginylglutamylarginylthreonylleucylprolylglutaminylglutamylalanylthreonylisoleucylglutamylthreonylthreonylalanylisoleucylserylserylserylmethionylvalylisoleucyllysylasparaginylcysteinylglutaminylarginylserylhistidylglutaminylglycylvalyltyrosylserylleucylleucylalanyllysylasparaginylglutamylalanylglycylglutamylarginyllysyllysylthreonylisoleucylisoleucylvalylaspartylvalylleucylaspartylvalylprolylglycylprolylvalylglycylthreonylprolylphenylalanylleucylalanylhistidylasparaginylleucylthreonylasparaginylglutamylserylcysteinyllysylleucylthreonyltryptophylphenylalanylserylprolylglutamylaspartylaspartylglycylglycylserylprolylisoleucylthreonylasparaginyltyrosylvalylisoleucylglutamyllysylarginylglutamylserylaspartylarginylarginylalanyltryptophylthreonylprolylvalylthreonyltyrosylthreonylvalylthreonylarginylglutaminylasparaginylalanylthreonylvalylglutaminylglycylleucylisoleucylglutaminylglycyllysylalanyltyrosylphenylalanylphenylalanylarginylisoleucylalanylalanylglutamylasparaginylserylisoleucylglycylmethionylglycylprolylphenylalanylvalylglutamylthreonylserylglutamylalanylleucylvalylisoleucylarginylglutamylprolylisoleucylthreonylvalylprolylglutamylarginylprolylglutamylaspartylleucylglutamylvalyllysylglutamylvalylthreonyllysylasparaginylthreonylvalylthreonylleucylthreonyltryptophylasparaginylprolylprolyllysyltyrosylaspartylglycylglycylserylglutamylisoleucylisoleucylasparaginyltyrosylvalylleucylglutamylserylarginylleucylisoleucylglycylthreonylglutamyllysylphenylalanylhistidyllysylvalylthreonylasparaginylaspartylasparaginylleucylleucylserylarginyllysyltyrosylthreonylvalyllysylglycylleucyllysylglutamylglycylaspartylthreonyltyrosylglutamyltyrosylarginylvalylserylalanylvalylasparaginylisoleucylvalylglycylglutaminylglycyllysylprolylserylphenylalanylcysteinylthreonyllysylprolylisoleucylthreonylcysteinyllysylaspartylglutamylleucylalanylprolylprolylthreonylleucylhistidylleucylaspartylphenylalanylarginylaspartyllysylleucylthreonylisoleucylarginylvalylglycylglutamylalanylphenylalanylalanylleucylthreonylglycylarginyltyrosylserylglycyllysylprolyllysylprolyllysylvalylseryltryptophylphenylalanyllysylaspartylglutamylalanylaspartylvalylleucylglutamylaspartylaspartylarginylthreonylhistidylisoleucyllysylthreonylthreonylprolylalanylthreonylleucylalanylleucylglutamyllysylisoleucyllysylalanyllysylarginylserylaspartylserylglycyllysyltyrosylcysteinylvalylvalylvalylglutamylasparaginylserylthreonylglycylserylarginyllysylglycylphenylalanylcysteinylglutaminylvalylasparaginylvalylvalylaspartylhistidylprolylglycylprolylprolylvalylglycylprolylvalylserylphenylalanylaspartylglutamylvalylthreonyllysylaspartyltyrosylmethionylvalylisoleucylseryltryptophyllysylprolylprolylleucylaspartylaspartylglycylglycylseryllysylisoleucylthreonylasparaginyltyrosylisoleucylisoleucylglutamyllysyllysylglutamylvalylglycyllysylaspartylvalyltryptophylmethionylprolylvalylthreonylserylalanylserylalanyllysylthreonylthreonylcysteinyllysylvalylseryllysylleucylleucylglutamylglycyllysylaspartyltyrosylisoleucylphenylalanylarginylisoleucylhistidylalanylglutamylasparaginylleucyltyrosylglycylisoleucylserylaspartylprolylleucylvalylserylaspartylserylmethionyllysylalanyllysylaspartylarginylphenylalanylarginylvalylprolylaspartylalanylprolylaspartylglutaminylprolylisoleucylvalylthreonylglutamylvalylthreonyllysylaspartylserylalanylleucylvalylthreonyltryptophylasparaginyllysylprolylhistidylaspartylglycylglycyllysylprolylisoleucylthreonylasparaginyltyrosylisoleucylleucylglutamyllysylarginylglutamylthreonylmethionylseryllysylarginyltryptophylalanylarginylvalylthreonyllysylaspartylprolylisoleucylhistidylprolyltyrosylthreonyllysylphenylalanylarginylvalylprolylaspartylleucylleucylglutamylglycylcysteinylglutaminyltyrosylglutamylphenylalanylarginylvalylserylalanylglutamylasparaginylglutamylisoleucylglycylisoleucylglycylaspartylprolylserylprolylprolylseryllysylprolylvalylphenylalanylalanyllysylaspartylprolylisoleucylalanyllysylprolylserylprolylprolylvalylasparaginylprolylglutamylalanylisoleucylaspartylthreonylthreonylcysteinylasparaginylserylvalylaspartylleucylthreonyltryptophylglutaminylprolylprolylarginylhistidylaspartylglycylglycylseryllysylisoleucylleucylglycyltyrosylisoleucylvalylglutamyltyrosylglutaminyllysylvalylglycylaspartylglutamylglutamyltryptophylarginylarginylalanylasparaginylhistidylthreonylprolylglutamylserylcysteinylprolylglutamylthreonyllysyltyrosyllysylvalylthreonylglycylleucylarginylaspartylglycylglutaminylthreonyltyrosyllysylphenylalanylarginylvalylleucylalanylvalylasparaginylalanylalanylglycylglutamylserylaspartylprolylalanylhistidylvalylprolylglutamylprolylvalylleucylvalyllysylaspartylarginylleucylglutamylprolylprolylglutamylleucylisoleucylleucylaspartylalanylasparaginylmethionylalanylarginylglutamylglutaminylhistidylisoleucyllysylvalylglycylaspartylthreonylleucylarginylleucylserylalanylisoleucylisoleucyllysylglycylvalylprolylphenylalanylprolyllysylvalylthreonyltryptophyllysyllysylglutamylaspartylarginylaspartylalanylprolylthreonyllysylalanylarginylisoleucylaspartylvalylthreonylprolylvalylglycylseryllysylleucylglutamylisoleucylarginylasparaginylalanylalanylhistidylglutamylaspartylglycylglycylisoleucyltyrosylserylleucylthreonylvalylglutamylasparaginylprolylalanylglycylseryllysylthreonylvalylserylvalyllysylvalylleucylvalylleucylaspartyllysylprolylglycylprolylprolylarginylaspartylleucylglutamylvalylserylglutamylisoleucylarginyllysylaspartylserylcysteinyltyrosylleucylthreonyltryptophyllysylglutamylprolylleucylaspartylaspartylglycylglycylserylvalylisoleucylthreonylasparaginyltyrosylvalylvalylglutamylarginylarginylaspartylvalylalanylserylalanylglutaminyltryptophylserylprolylleucylserylalanylthreonylseryllysyllysyllysylserylhistidylphenylalanylalanyllysylhistidylleucylasparaginylglutamylglycylasparaginylglutaminyltyrosylleucylphenylalanylarginylvalylalanylalanylglutamylasparaginylglutaminyltyrosylglycylarginylglycylprolylphenylalanylvalylglutamylthreonylprolyllysylprolylisoleucyllysylalanylleucylaspartylprolylleucylhistidylprolylprolylglycylprolylprolyllysylaspartylleucylhistidylhistidylvalylaspartylvalylaspartyllysylthreonylglutamylvalylserylleucylvalyltryptophylasparaginyllysylprolylaspartylarginylaspartylglycylglycylserylprolylisoleucylthreonylglycyltyrosylleucylvalylglutamyltyrosylglutaminylglutamylglutamylglycylthreonylglutaminylaspartyltryptophylisoleucyllysylphenylalanyllysylthreonylvalylthreonylasparaginylleucylglutamylcysteinylvalylvalylthreonylglycylleucylglutaminylglutaminylglycyllysylthreonyltyrosylarginylphenylalanylarginylvalyllysylalanylglutamylasparaginylisoleucylvalylglycylleucylglycylleucylprolylaspartylthreonylthreonylisoleucylprolylisoleucylglutamylcysteinylglutaminylglutamyllysylleucylvalylprolylprolylserylvalylglutamylleucylaspartylvalyllysylleucylisoleucylglutamylglycylleucylvalylvalyllysylalanylglycylthreonylthreonylvalylarginylphenylalanylprolylalanylisoleucylisoleucylarginylglycylvalylprolylvalylprolylthreonylalanyllysyltryptophylthreonylthreonylaspartylglycylserylglutamylisoleucyllysylthreonylaspartylglutamylhistidyltyrosylthreonylvalylglutamylthreonylaspartylasparaginylphenylalanylserylserylvalylleucylthreonylisoleucyllysylasparaginylcysteinylleucylarginylarginylaspartylthreonylglycylglutamyltyrosylglutaminylisoleucylthreonylvalylserylasparaginylalanylalanylglycylseryllysylthreonylvalylalanylvalylhistidylleucylthreonylvalylleucylaspartylvalylprolylglycylprolylprolylthreonylglycylprolylisoleucylasparaginylisoleucylleucylaspartylvalylthreonylprolylglutamylhistidylmethionylthreonylisoleucylseryltryptophylglutaminylprolylprolyllysylaspartylaspartylglycylglycylserylprolylvalylisoleucylasparaginyltyrosylisoleucylvalylglutamyllysylglutaminylaspartylthreonylarginyllysylaspartylthreonyltryptophylglycylvalylvalylserylserylglycylserylseryllysylthreonyllysylleucyllysylisoleucylprolylhistidylleucylglutaminyllysylglycylcysteinylglutamyltyrosylvalylphenylalanylarginylvalylarginylalanylglutamylasparaginyllysylisoleucylglycylvalylglycylprolylprolylleucylaspartylserylthreonylprolylthreonylvalylalanyllysylhistidyllysylphenylalanylserylprolylprolylserylprolylprolylglycyllysylprolylvalylvalylthreonylaspartylisoleucylthreonylglutamylasparaginylalanylalanylthreonylvalylseryltryptophylthreonylleucylprolyllysylserylaspartylglycylglycylserylprolylisoleucylthreonylglycyltyrosyltyrosylmethionylglutamylarginylarginylglutamylvalylthreonylglycyllysyltryptophylvalylarginylvalylasparaginyllysylthreonylprolylisoleucylalanylaspartylleucyllysylphenylalanylarginylvalylthreonylglycylleucyltyrosylglutamylglycylasparaginylthreonyltyrosylglutamylphenylalanylarginylvalylphenylalanylalanylglutamylasparaginylleucylalanylglycylleucylseryllysylprolylserylprolylserylserylaspartylprolylisoleucyllysylalanylcysteinylarginylprolylisoleucyllysylprolylprolylglycylprolylprolylisoleucylasparaginylprolyllysylleucyllysylaspartyllysylserylarginylglutamylthreonylalanylaspartylleucylvalyltryptophylthreonyllysylprolylleucylserylaspartylglycylglycylserylprolylisoleucylleucylglycyltyrosylvalylvalylglutamylcysteinylglutaminyllysylprolylglycylthreonylalanylglutaminyltryptophylasparaginylarginylisoleucylasparaginyllysylaspartylglutamylleucylisoleucylarginylglutaminylcysteinylalanylphenylalanylarginylvalylprolylglycylleucylisoleucylglutamylglycylasparaginylglutamyltyrosylarginylphenylalanylarginylisoleucyllysylalanylalanylasparaginylisoleucylvalylglycylglutamylglycylglutamylprolylarginylglutamylleucylalanylglutamylserylvalylisoleucylalanyllysylaspartylisoleucylleucylhistidylprolylprolylglutamylvalylglutamylleucylaspartylvalylthreonylcysteinylarginylaspartylvalylisoleucylthreonylvalylarginylvalylglycylglutaminylthreonylisoleucylarginylisoleucylleucylalanylarginylvalyllysylglycylarginylprolylglutamylprolylaspartylisoleucylthreonyltryptophylthreonyllysylglutamylglycyllysylvalylleucylvalylarginylglutamyllysylarginylvalylaspartylleucylisoleucylglutaminylaspartylleucylprolylarginylvalylglutamylleucylglutaminylisoleucyllysylglutamylalanylvalylarginylalanylaspartylhistidylglycyllysyltyrosylisoleucylisoleucylserylalanyllysylasparaginylserylserylglycylhistidylalanylglutaminylglycylserylalanylisoleucylvalylasparaginylvalylleucylaspartylarginylprolylglycylprolylcysteinylglutaminylasparaginylleucyllysylvalylthreonylasparaginylvalylthreonyllysylglutamylasparaginylcysteinylthreonylisoleucylseryltryptophylglutamylasparaginylprolylleucylaspartylasparaginylglycylglycylserylglutamylisoleucylthreonylasparaginylphenylalanylisoleucylvalylglutamyltyrosylarginyllysylprolylasparaginylglutaminyllysylglycyltryptophylserylisoleucylvalylalanylserylaspartylvalylthreonyllysylarginylleucylisoleucyllysylalanylasparaginylleucylleucylalanylasparaginylasparaginylglutamyltyrosyltyrosylphenylalanylarginylvalylcysteinylalanylglutamylasparaginyllysylvalylglycylvalylglycylprolylthreonylisoleucylglutamylthreonyllysylthreonylprolylisoleucylleucylalanylisoleucylasparaginylprolylisoleucylaspartylarginylprolylglycylglutamylprolylglutamylasparaginylleucylhistidylisoleucylalanylaspartyllysylglycyllysylthreonylphenylalanylvalyltyrosylleucyllysyltryptophylarginylarginylprolylaspartyltyrosylaspartylglycylglycylserylprolylasparaginylleucylseryltyrosylhistidylvalylglutamylarginylarginylleucyllysylglycylserylaspartylaspartyltryptophylglutamylarginylvalylhistidyllysylglycylserylisoleucyllysylglutamylthreonylhistidyltyrosylmethionylvalylaspartylarginylcysteinylvalylglutamylasparaginylglutaminylisoleucyltyrosylglutamylphenylalanylarginylvalylglutaminylthreonyllysylasparaginylglutamylglycylglycylglutamylserylaspartyltryptophylvalyllysylthreonylglutamylglutamylvalylvalylvalyllysylglutamylaspartylleucylglutaminyllysylprolylvalylleucylaspartylleucyllysylleucylserylglycylvalylleucylthreonylvalyllysylalanylglycylaspartylthreonylisoleucylarginylleucylglutamylalanylglycylvalylarginylglycyllysylprolylphenylalanylprolylglutamylvalylalanyltryptophylthreonyllysylaspartyllysylaspartylalanylthreonylaspartylleucylthreonylarginylserylprolylarginylvalyllysylisoleucylaspartylthreonylarginylalanylaspartylserylseryllysylphenylalanylserylleucylthreonyllysylalanyllysylarginylserylaspartylglycylglycyllysyltyrosylvalylvalylthreonylalanylthreonylasparaginylthreonylalanylglycylserylphenylalanylvalylalanyltyrosylalanylthreonylvalylasparaginylvalylleucylaspartyllysylprolylglycylprolylvalylarginylasparaginylleucyllysylisoleucylvalylaspartylvalylserylserylaspartylarginylcysteinylthreonylvalylcysteinyltryptophylaspartylprolylprolylglutamylaspartylaspartylglycylglycylcysteinylglutamylisoleucylglutaminylasparaginyltyrosylisoleucylleucylglutamyllysylcysteinylglutamylthreonyllysylarginylmethionylvalyltryptophylserylthreonyltyrosylserylalanylthreonylvalylleucylthreonylprolylglycylthreonylthreonylvalylthreonylarginylleucylisoleucylglutamylglycylasparaginylglutamyltyrosylisoleucylphenylalanylarginylvalylarginylalanylglutamylasparaginyllysylisoleucylglycylthreonylglycylprolylprolylthreonylglutamylseryllysylprolylvalylisoleucylalanyllysylthreonyllysyltyrosylaspartyllysylprolylglycylarginylprolylaspartylprolylprolylglutamylvalylthreonyllysylvalylseryllysylglutamylglutamylmethionylthreonylvalylvalyltryptophylasparaginylprolylprolylglutamyltyrosylaspartylglycylglycyllysylserylisoleucylthreonylglycyltyrosylphenylalanylleucylglutamyllysyllysylglutamyllysylhistidylserylthreonylarginyltryptophylvalylprolylvalylasparaginyllysylserylalanylisoleucylprolylglutamylarginylarginylmethionyllysylvalylglutaminylasparaginylleucylleucylprolylaspartylhistidylglutamyltyrosylglutaminylphenylalanylarginylvalyllysylalanylglutamylasparaginylglutamylisoleucylglycylisoleucylglycylglutamylprolylserylleucylprolylserylarginylprolylvalylvalylalanyllysylaspartylprolylisoleucylglutamylprolylprolylglycylprolylprolylthreonylasparaginylphenylalanylarginylvalylvalylaspartylthreonylthreonyllysylhistidylserylisoleucylthreonylleucylglycyltryptophylglycyllysylprolylvalyltyrosylaspartylglycylglycylalanylprolylisoleucylisoleucylglycyltyrosylvalylvalylglutamylmethionylarginylprolyllysylisoleucylalanylaspartylalanylserylprolylaspartylglutamylglycyltryptophyllysylarginylcysteinylasparaginylalanylalanylalanylglutaminylleucylvalylarginyllysylglutamylphenylalanylthreonylvalylthreonylserylleucylaspartylglutamylasparaginylglutaminylglutamyltyrosylglutamylphenylalanylarginylvalylcysteinylalanylglutaminylasparaginylglutaminylvalylglycylisoleucylglycylarginylprolylalanylglutamylleucyllysylglutamylalanylisoleucyllysylprolyllysylglutamylisoleucylleucylglutamylprolylprolylglutamylisoleucylaspartylleucylaspartylalanylserylmethionylarginyllysylleucylvalylisoleucylvalylarginylalanylglycylcysteinylprolylisoleucylarginylleucylphenylalanylalanylisoleucylvalylarginylglycylarginylprolylalanylprolyllysylvalylthreonyltryptophylarginyllysylvalylglycylisoleucylaspartylasparaginylvalylvalylarginyllysylglycylglutaminylvalylaspartylleucylvalylaspartylthreonylmethionylalanylphenylalanylleucylvalylisoleucylprolylasparaginylserylthreonylarginylaspartylaspartylserylglycyllysyltyrosylserylleucylthreonylleucylvalylasparaginylprolylalanylglycylglutamyllysylalanylvalylphenylalanylvalylasparaginylvalylarginylvalylleucylaspartylthreonylprolylglycylprolylvalylserylaspartylleucyllysylvalylserylaspartylvalylthreonyllysylthreonylserylcysteinylhistidylvalylseryltryptophylalanylprolylprolylglutamylasparaginylaspartylglycylglycylserylglutaminylvalylthreonylhistidyltyrosylisoleucylvalylglutamyllysylarginylglutamylalanylaspartylarginyllysylthreonyltryptophylserylthreonylvalylthreonylprolylglutamylvalyllysyllysylthreonylserylphenylalanylhistidylvalylthreonylasparaginylleucylvalylprolylglycylasparaginylglutamyltyrosyltyrosylphenylalanylarginylvalylthreonylalanylvalylasparaginylglutamyltyrosylglycylprolylglycylvalylprolylthreonylaspartylvalylprolyllysylprolylvalylleucylalanylserylaspartylprolylleucylserylglutamylprolylaspartylprolylprolylarginyllysylleucylglutamylalanylthreonylglutamylmethionylthreonyllysylasparaginylserylalanylthreonylleucylalanyltryptophylleucylprolylprolylleucylarginylaspartylglycylglycylalanyllysylisoleucylaspartylglycyltyrosylisoleucylisoleucylseryltyrosylarginylglutamylglutamylglutamylglutaminylprolylalanylaspartylarginyltryptophylthreonylglutamyltyrosylserylvalylvalyllysylaspartylleucylserylleucylvalylvalylthreonylglycylleucyllysylglutamylglycyllysyllysyltyrosyllysylphenylalanylarginylvalylalanylalanylarginylasparaginylalanylvalylglycylvalylserylleucylprolylarginylglutamylalanylglutamylglycylvalyltyrosylglutamylalanyllysylglutamylglutaminylleucylleucylprolylprolyllysylisoleucylleucylmethionylprolylglutamylglutaminylisoleucylthreonylisoleucyllysylalanylglycyllysyllysylleucylarginylisoleucylglutamylalanylhistidylvalyltyrosylglycyllysylprolylhistidylprolylthreonylcysteinyllysyltryptophyllysyllysylglycylglutamylaspartylglutamylvalylvalylthreonylserylserylhistidylleucylalanylvalylhistidyllysylalanylaspartylserylserylserylisoleucylleucylisoleucylisoleucyllysylaspartylvalylthreonylarginyllysylaspartylserylglycyltyrosyltyrosylserylleucylthreonylalanylglutamylasparaginylserylserylglycylthreonylaspartylthreonylglutaminyllysylisoleucyllysylvalylvalylvalylmethionylaspartylalanylprolylglycylprolylprolylglutaminylprolylprolylphenylalanylaspartylisoleucylserylaspartylisoleucylaspartylalanylaspartylalanylcysteinylserylleucylseryltryptophylhistidylisoleucylprolylleucylglutamylaspartylglycylglycylserylasparaginylisoleucylthreonylasparaginyltyrosylisoleucylvalylglutamyllysylcysteinylaspartylvalylserylarginylglycylaspartyltryptophylvalylthreonylalanylleucylalanylserylvalylthreonyllysylthreonylserylcysteinylarginylvalylglycyllysylleucylisoleucylprolylglycylglutaminylglutamyltyrosylisoleucylphenylalanylarginylvalylarginylalanylglutamylasparaginylarginylphenylalanylglycylisoleucylserylglutamylprolylleucylthreonylserylprolyllysylmethionylvalylalanylglutaminylphenylalanylprolylphenylalanylglycylvalylprolylserylglutamylprolyllysylasparaginylalanylarginylvalylthreonyllysylvalylasparaginyllysylaspartylcysteinylisoleucylphenylalanylvalylalanyltryptophylaspartylarginylprolylaspartylserylaspartylglycylglycylserylprolylisoleucylisoleucylglycyltyrosylleucylisoleucylglutamylarginyllysylglutamylarginylasparaginylserylleucylleucyltryptophylvalyllysylalanylasparaginylaspartylthreonylleucylvalylarginylserylthreonylglutamyltyrosylprolylcysteinylalanylglycylleucylvalylglutamylglycylleucylglutamyltyrosylserylphenylalanylarginylisoleucyltyrosylalanylleucylasparaginyllysylalanylglycylserylserylprolylprolylseryllysylprolylthreonylglutamyltyrosylvalylthreonylalanylarginylmethionylprolylvalylaspartylprolylprolylglycyllysylprolylglutamylvalylisoleucylaspartylvalylthreonyllysylserylthreonylvalylserylleucylisoleucyltryptophylalanylarginylprolyllysylhistidylaspartylglycylglycylseryllysylisoleucylisoleucylglycyltyrosylphenylalanylvalylglutamylalanylcysteinyllysylleucylprolylglycylaspartyllysyltryptophylvalylarginylcysteinylasparaginylthreonylalanylprolylhistidylglutaminylisoleucylprolylglutaminylglutamylglutamyltyrosylthreonylalanylthreonylglycylleucylglutamylglutamyllysylalanylglutaminyltyrosylglutaminylphenylalanylarginylalanylisoleucylalanylarginylthreonylalanylvalylasparaginylisoleucylserylprolylprolylserylglutamylprolylserylaspartylprolylvalylthreonylisoleucylleucylalanylglutamylasparaginylvalylprolylprolylarginylisoleucylaspartylleucylserylvalylalanylmethionyllysylserylleucylleucylthreonylvalyllysylalanylglycylthreonylasparaginylvalylcysteinylleucylaspartylalanylthreonylvalylphenylalanylglycyllysylprolylmethionylprolylthreonylvalylseryltryptophyllysyllysylaspartylglycylthreonylleucylleucyllysylprolylalanylglutamylglycylisoleucyllysylmethionylalanylmethionylglutaminylarginylasparaginylleucylcysteinylthreonylleucylglutamylleucylphenylalanylserylvalylasparaginylarginyllysylaspartylserylglycylaspartyltyrosylthreonylisoleucylthreonylalanylglutamylasparaginylserylserylglycylseryllysylserylalanylthreonylisoleucyllysylleucyllysylvalylleucylaspartyllysylprolylglycylprolylprolylalanylserylvalyllysylisoleucylasparaginyllysylmethionyltyrosylserylaspartylarginylalanylmethionylleucylseryltryptophylglutamylprolylprolylleucylglutamylaspartylglycylglycylserylglutamylisoleucylthreonylasparaginyltyrosylisoleucylvalylaspartyllysylarginylglutamylthreonylserylarginylprolylasparaginyltryptophylalanylglutaminylvalylserylalanylthreonylvalylprolylisoleucylthreonylserylcysteinylserylvalylglutamyllysylleucylisoleucylglutamylglycylhistidylglutamyltyrosylglutaminylphenylalanylarginylisoleucylcysteinylalanylglutamylasparaginyllysyltyrosylglycylvalylglycylaspartylprolylvalylphenylalanylthreonylglutamylprolylalanylisoleucylalanyllysylasparaginylprolyltyrosylaspartylprolylprolylglycylarginylcysteinylaspartylprolylprolylvalylisoleucylserylasparaginylisoleucylthreonyllysylaspartylhistidylmethionylthreonylvalylseryltryptophyllysylprolylprolylalanylaspartylaspartylglycylglycylserylprolylisoleucylthreonylglycyltyrosylleucylleucylglutamyllysylarginylglutamylthreonylglutaminylalanylvalylasparaginyltryptophylthreonyllysylvalylasparaginylarginyllysylprolylisoleucylisoleucylglutamylarginylthreonylleucyllysylalanylthreonylglycylleucylglutaminylglutamylglycylthreonylglutamyltyrosylglutamylphenylalanylarginylvalylthreonylalanylisoleucylasparaginyllysylalanylglycylprolylglycyllysylprolylserylaspartylalanylseryllysylalanylalanyltyrosylalanylarginylaspartylprolylglutaminyltyrosylprolylprolylalanylprolylprolylalanylphenylalanylprolyllysylvalyltyrosylaspartylthreonylthreonylarginylserylserylvalylserylleucylseryltryptophylglycyllysylprolylalanyltyrosylaspartylglycylglycylserylprolylisoleucylisoleucylglycyltyrosylleucylvalylglutamylvalyllysylarginylalanylaspartylserylaspartylasparaginyltryptophylvalylarginylcysteinylasparaginylleucylprolylglutaminylasparaginylleucylglutaminyllysylthreonylarginylphenylalanylglutamylvalylthreonylglycylleucylmethionylglutamylaspartylthreonylglutaminyltyrosylglutaminylphenylalanylarginylvalyltyrosylalanylvalylasparaginyllysylisoleucylglycyltyrosylserylaspartylprolylserylaspartylvalylprolylaspartyllysylhistidyltyrosylprolyllysylaspartylisoleucylleucylisoleucylprolylprolylglutamylglycylglutamylhistidylaspartylalanylaspartylleucylarginyllysylthreonylleucylisoleucylleucylarginylalanylglycylvalylthreonylmethionylarginylleucyltyrosylvalylprolylvalyllysylglycylarginylprolylprolylprolyllysylisoleucylthreonyltryptophylseryllysylprolylasparaginylvalylasparaginylleucylarginylaspartylarginylisoleucylglycylleucylaspartylisoleucyllysylserylthreonylaspartylphenylalanylaspartylthreonylphenylalanylleucylarginylcysteinylglutamylasparaginylvalylasparaginyllysyltyrosylaspartylalanylglycyllysyltyrosylisoleucylleucylthreonylleucylglutamylasparaginylserylcysteinylglycyllysyllysylglutamyltyrosylthreonylisoleucylvalylvalyllysylvalylleucylaspartylthreonylprolylglycylprolylprolylisoleucylasparaginylvalylthreonylvalyllysylglutamylisoleucylseryllysylaspartylserylalanyltyrosylvalylthreonyltryptophylglutamylprolylprolylisoleucylisoleucylaspartylglycylglycylserylprolylisoleucylisoleucylasparaginyltyrosylvalylvalylglutaminyllysylarginylaspartylalanylglutamylarginyllysylseryltryptophylserylthreonylvalylthreonylthreonylglutamylcysteinylseryllysylthreonylserylphenylalanylarginylvalylprolylasparaginylleucylglutamylglutamylglycyllysylseryltyrosylphenylalanylphenylalanylarginylvalylphenylalanylalanylglutamylasparaginylglutamyltyrosylglycylisoleucylglycylaspartylprolylglycylglutamylthreonylarginylaspartylalanylvalyllysylalanylserylglutaminylthreonylprolylglycylprolylvalylvalylaspartylleucyllysylvalylarginylserylvalylseryllysylserylserylcysteinylserylisoleucylglycyltryptophyllysyllysylprolylhistidylserylaspartylglycylglycylserylarginylisoleucylisoleucylglycyltyrosylvalylvalylaspartylphenylalanylleucylthreonylglutamylglutamylasparaginyllysyltryptophylglutaminylarginylvalylmethionyllysylserylleucylserylleucylglutaminyltyrosylserylalanyllysylaspartylleucylthreonylglutamylglycyllysylglutamyltyrosylthreonylphenylalanylarginylvalylserylalanylglutamylasparaginylglutamylasparaginylglycylglutamylglycylthreonylprolylserylglutamylisoleucylthreonylvalylvalylalanylarginylaspartylaspartylvalylvalylalanylprolylaspartylleucylaspartylleucyllysylglycylleucylprolylaspartylleucylcysteinyltyrosylleucylalanyllysylglutamylasparaginylserylasparaginylphenylalanylarginylleucyllysylisoleucylprolylisoleucyllysylglycyllysylprolylalanylprolylserylvalylseryltryptophyllysyllysylglycylglutamylaspartylprolylleucylalanylthreonylaspartylthreonylarginylvalylserylvalylglutamylserylserylalanylvalylasparaginylthreonylthreonylleucylisoleucylvalyltyrosylaspartylcysteinylglutaminyllysylserylaspartylalanylglycyllysyltyrosylthreonylisoleucylthreonylleucyllysylasparaginylvalylalanylglycylthreonyllysylglutamylglycylthreonylisoleucylserylisoleucyllysylvalylvalylglycyllysylprolylglycylisoleucylprolylthreonylglycylprolylisoleucyllysylphenylalanylaspartylglutamylvalylthreonylalanylglutamylalanylmethionylthreonylleucyllysyltryptophylalanylprolylprolyllysylaspartylaspartylglycylglycylserylglutamylisoleucylthreonylasparaginyltyrosylisoleucylleucylglutamyllysylarginylaspartylserylvalylasparaginylasparaginyllysyltryptophylvalylthreonylcysteinylalanylserylalanylvalylglutaminyllysylthreonylthreonylphenylalanylarginylvalylthreonylarginylleucylhistidylglutamylglycylmethionylglutamyltyrosylthreonylphenylalanylarginylvalylserylalanylglutamylasparaginyllysyltyrosylglycylvalylglycylglutamylglycylleucyllysylserylglutamylprolylisoleucylvalylalanylarginylhistidylprolylphenylalanylaspartylvalylprolylaspartylalanylprolylprolylprolylprolylasparaginylisoleucylvalylaspartylvalylarginylhistidylaspartylserylvalylserylleucylthreonyltryptophylthreonylaspartylprolyllysyllysylthreonylglycylglycylserylprolylisoleucylthreonylglycyltyrosylhistidylleucylglutamylphenylalanyllysylglutamylarginylasparaginylserylleucylleucyltryptophyllysylarginylalanylasparaginyllysylthreonylprolylisoleucylarginylmethionylarginylaspartylphenylalanyllysylvalylthreonylglycylleucylthreonylglutamylglycylleucylglutamyltyrosylglutamylphenylalanylarginylvalylmethionylalanylisoleucylasparaginylleucylalanylglycylvalylglycyllysylprolylserylleucylprolylserylglutamylprolylvalylvalylalanylleucylaspartylprolylisoleucylaspartylprolylprolylglycyllysylprolylglutamylvalylisoleucylasparaginylisoleucylthreonylarginylasparaginylserylvalylthreonylleucylisoleucyltryptophylthreonylglutamylprolyllysyltyrosylaspartylglycylglycylhistidyllysylleucylthreonylglycyltyrosylisoleucylvalylglutamyllysylarginylaspartylleucylprolylseryllysylseryltryptophylmethionyllysylalanylasparaginylhistidylvalylasparaginylvalylprolylglutamylcysteinylalanylphenylalanylthreonylvalylthreonylaspartylleucylvalylglutamylglycylglycyllysyltyrosylglutamylphenylalanylarginylisoleucylarginylalanyllysylasparaginylthreonylalanylglycylalanylisoleucylserylalanylprolylserylglutamylserylthreonylglutamylthreonylisoleucylisoleucylcysteinyllysylaspartylglutamyltyrosylglutamylalanylprolylthreonylisoleucylvalylleucylaspartylprolylthreonylisoleucyllysylaspartylglycylleucylthreonylisoleucyllysylalanylglycylaspartylthreonylisoleucylvalylleucylasparaginylalanylisoleucylserylisoleucylleucylglycyllysylprolylleucylprolyllysylserylseryltryptophylseryllysylalanylglycyllysylaspartylisoleucylarginylprolylserylaspartylisoleucylthreonylglutaminylisoleucylthreonylserylthreonylprolylthreonylserylserylmethionylleucylthreonylisoleucyllysyltyrosylalanylthreonylarginyllysylaspartylalanylglycylglutamyltyrosylthreonylisoleucylthreonylalanylthreonylasparaginylprolylphenylalanylglycylthreonyllysylvalylglutamylhistidylvalyllysylvalylthreonylvalylleucylaspartylvalylprolylglycylprolylprolylglycylprolylvalylglutamylisoleucylserylasparaginylvalylserylalanylglutamyllysylalanylthreonylleucylthreonyltryptophylthreonylprolylprolylleucylglutamylaspartylglycylglycylserylprolylisoleucyllysylseryltyrosylisoleucylleucylglutamyllysylarginylglutamylthreonylserylarginylleucylleucyltryptophylthreonylvalylvalylserylglutamylaspartylisoleucylglutaminylserylcysteinylarginylhistidylvalylalanylthreonyllysylleucylisoleucylglutaminylglycylasparaginylglutamyltyrosylisoleucylphenylalanylarginylvalylserylalanylvalylasparaginylhistidyltyrosylglycyllysylglycylglutamylprolylvalylglutaminylserylglutamylprolylvalyllysylmethionylvalylaspartylarginylphenylalanylglycylprolylprolylglycylprolylprolylglutamyllysylprolylglutamylvalylserylasparaginylvalylthreonyllysylasparaginylthreonylalanylthreonylvalylseryltryptophyllysylarginylprolylvalylaspartylaspartylglycylglycylserylglutamylisoleucylthreonylglycyltyrosylhistidylvalylglutamylarginylarginylglutamyllysyllysylserylleucylarginyltryptophylvalylarginylalanylisoleucyllysylthreonylprolylvalylserylaspartylleucylarginylcysteinyllysylvalylthreonylglycylleucylglutaminylglutamylglycylserylthreonyltyrosylglutamylphenylalanylarginylvalylserylalanylglutamylasparaginylarginylalanylglycylisoleucylglycylprolylprolylserylglutamylalanylserylaspartylserylvalylleucylmethionyllysylaspartylalanylalanyltyrosylprolylprolylglycylprolylprolylserylasparaginylprolylhistidylvalylthreonylaspartylthreonylthreonyllysyllysylserylalanylserylleucylalanyltryptophylglycyllysylprolylhistidyltyrosylaspartylglycylglycylleucylglutamylisoleucylthreonylglycyltyrosylvalylvalylglutamylhistidylglutaminyllysylvalylglycylaspartylglutamylalanyltryptophylisoleucyllysylaspartylthreonylthreonylglycylthreonylalanylleucylarginylisoleucylthreonylglutaminylphenylalanylvalylvalylprolylaspartylleucylglutaminylthreonyllysylglutamyllysyltyrosylasparaginylphenylalanylarginylisoleucylserylalanylisoleucylasparaginylaspartylalanylglycylvalylglycylglutamylprolylalanylvalylisoleucylprolylaspartylvalylglutamylisoleucylvalylglutamylarginylglutamylmethionylalanylprolylaspartylphenylalanylglutamylleucylaspartylalanylglutamylleucylarginylarginylthreonylleucylvalylvalylarginylalanylglycylleucylserylisoleucylarginylisoleucylphenylalanylvalylprolylisoleucyllysylglycylarginylprolylalanylprolylglutamylvalylthreonyltryptophylthreonyllysylaspartylasparaginylisoleucylasparaginylleucyllysylasparaginylarginylalanylasparaginylisoleucylglutamylasparaginylthreonylglutamylserylphenylalanylthreonylleucylleucylisoleucylisoleucylprolylglutamylcysteinylasparaginylarginyltyrosylaspartylthreonylglycyllysylphenylalanylvalylmethionylthreonylisoleucylglutamylasparaginylprolylalanylglycyllysyllysylserylglycylphenylalanylvalylasparaginylvalylarginylvalylleucylaspartylthreonylprolylglycylprolylvalylleucylasparaginylleucylarginylprolylthreonylaspartylisoleucylthreonyllysylaspartylserylvalylthreonylleucylhistidyltryptophylaspartylleucylprolylleucylisoleucylaspartylglycylglycylserylarginylisoleucylthreonylasparaginyltyrosylisoleucylvalylglutamyllysylarginylglutamylalanylthreonylarginyllysylseryltyrosylserylthreonylalanylthreonylthreonyllysylcysteinylhistidyllysylcysteinylthreonyltyrosyllysylvalylthreonylglycylleucylserylglutamylglycylcysteinylglutamyltyrosylphenylalanylphenylalanylarginylvalylmethionylalanylglutamylasparaginylglutamyltyrosylglycylisoleucylglycylglutamylprolylthreonylglutamylthreonylthreonylglutamylprolylvalyllysylalanylserylglutamylalanylprolylserylprolylprolylaspartylserylleucylasparaginylisoleucylmethionylaspartylisoleucylthreonyllysylserylthreonylvalylserylleucylalanyltryptophylprolyllysylprolyllysylhistidylaspartylglycylglycylseryllysylisoleucylthreonylglycyltyrosylvalylisoleucylglutamylalanylglutaminylarginyllysylglycylserylaspartylglutaminyltryptophylthreonylhistidylisoleucylthreonylthreonylvalyllysylglycylleucylglutamylcysteinylvalylvalylarginylasparaginylleucylthreonylglutamylglycylglutamylglutamyltyrosylthreonylphenylalanylglutaminylvalylmethionylalanylvalylasparaginylserylalanylglycylarginylserylalanylprolylarginylglutamylserylarginylprolylvalylisoleucylvalyllysylglutamylglutaminylthreonylmethionylleucylprolylglutamylleucylaspartylleucylarginylglycylisoleucyltyrosylglutaminyllysylleucylvalylisoleucylalanyllysylalanylglycylaspartylasparaginylisoleucyllysylvalylglutamylisoleucylprolylvalylleucylglycylarginylprolyllysylprolylthreonylvalylthreonyltryptophyllysyllysylglycylaspartylglutaminylisoleucylleucyllysylglutaminylthreonylglutaminylarginylvalylasparaginylphenylalanylglutamylthreonylthreonylalanylthreonylserylthreonylisoleucylleucylasparaginylisoleucylasparaginylglutamylcysteinylvalylarginylserylaspartylserylglycylprolyltyrosylprolylleucylthreonylalanylarginylasparaginylisoleucylvalylglycylglutamylvalylglycylaspartylvalylisoleucylthreonylisoleucylglutaminylvalylhistidylaspartylisoleucylprolylglycylprolylprolylthreonylglycylprolylisoleucyllysylphenylalanylaspartylglutamylvalylserylserylaspartylphenylalanylvalylthreonylphenylalanylseryltryptophylaspartylprolylprolylglutamylasparaginylaspartylglycylglycylvalylprolylisoleucylserylasparaginyltyrosylvalylvalylglutamylmethionylarginylglutaminylthreonylaspartylserylthreonylthreonyltryptophylvalylglutamylleucylalanylthreonylthreonylvalylisoleucylarginylthreonylthreonyltyrosyllysylalanylthreonylarginylleucylthreonylthreonylglycylleucylglutamyltyrosylglutaminylphenylalanylarginylvalyllysylalanylglutaminylasparaginylarginyltyrosylglycylvalylglycylprolylglycylisoleucylthreonylserylalanyltryptophylisoleucylvalylalanylasparaginyltyrosylprolylphenylalanyllysylvalylprolylglycylprolylprolylglycylthreonylprolylglutaminylvalylthreonylalanylvalylthreonyllysylaspartylserylmethionylthreonylisoleucylseryltryptophylhistidylglutamylprolylleucylserylaspartylglycylglycylserylprolylisoleucylleucylglycyltyrosylhistidylvalylglutamylarginyllysylglutamylarginylasparaginylglycylisoleucylleucyltryptophylglutaminylthreonylvalylseryllysylalanylleucylvalylprolylglycylasparaginylisoleucylphenylalanyllysylserylserylglycylleucylthreonylaspartylglycylisoleucylalanyltyrosylglutamylphenylalanylarginylvalylisoleucylalanylglutamylasparaginylmethionylalanylglycyllysylseryllysylprolylseryllysylprolylserylglutamylprolylmethionylleucylalanylleucylaspartylprolylisoleucylaspartylprolylprolylglycyllysylprolylvalylprolylleucylasparaginylisoleucylthreonylarginylhistidylthreonylvalylthreonylleucyllysyltryptophylalanyllysylprolylglutamyltyrosylthreonylglycylglycylphenylalanyllysylisoleucylthreonylseryltyrosylisoleucylvalylglutamyllysylarginylaspartylleucylprolylasparaginylglycylarginyltryptophylleucyllysylalanylasparaginylphenylalanylserylasparaginylisoleucylleucylglutamylasparaginylglutamylphenylalanylthreonylvalylserylglycylleucylthreonylglutamylaspartylalanylalanyltyrosylglutamylphenylalanylarginylvalylisoleucylalanyllysylasparaginylalanylalanylglycylalanylisoleucylserylprolylprolylserylglutamylprolylserylaspartylalanylisoleucylthreonylcysteinylarginylaspartylaspartylvalylglutamylalanylprolyllysylisoleucyllysylvalylaspartylvalyllysylphenylalanyllysylaspartylthreonylvalylisoleucylleucyllysylalanylglycylglutamylalanylphenylalanylarginylleucylglutamylalanylaspartylvalylserylglycylarginylprolylprolylprolylthreonylmethionylglutamyltryptophylseryllysylaspartylglycyllysylglutamylleucylglutamylglycylthreonylalanyllysylleucylglutamylisoleucyllysylisoleucylalanylaspartylphenylalanylserylthreonylasparaginylleucylvalylasparaginyllysylaspartylserylthreonylarginylarginylaspartylserylglycylalanyltyrosylthreonylleucylthreonylalanylthreonylasparaginylprolylglycylglycylphenylalanylalanyllysylhistidylisoleucylphenylalanylasparaginylvalyllysylvalylleucylaspartylarginylprolylglycylprolylprolylglutamylglycylprolylleucylalanylvalylthreonylglutamylvalylthreonylserylglutamyllysylcysteinylvalylleucylseryltryptophylphenylalanylprolylprolylleucylaspartylaspartylglycylglycylalanyllysylisoleucylaspartylhistidyltyrosylisoleucylvalylglutaminyllysylarginylglutamylthreonylserylarginylleucylalanyltryptophylthreonylasparaginylvalylalanylserylglutamylvalylglutaminylvalylthreonyllysylleucyllysylvalylthreonyllysylleucylleucyllysylglycylasparaginylglutamyltyrosylisoleucylphenylalanylarginylvalylmethionylalanylvalylasparaginyllysyltyrosylglycylvalylglycylglutamylprolylleucylglutamylserylglutamylprolylvalylleucylalanylvalylasparaginylprolyltyrosylglycylprolylprolylaspartylprolylprolyllysylasparaginylprolylglutamylvalylthreonylthreonylisoleucylthreonyllysylaspartylserylmethionylvalylvalylcysteinyltryptophylglycylhistidylprolylaspartylserylaspartylglycylglycylserylglutamylisoleucylisoleucylasparaginyltyrosylisoleucylvalylglutamylarginylarginylaspartyllysylalanylglycylglutaminylarginyltryptophylisoleucyllysylcysteinylasparaginyllysyllysylthreonylleucylthreonylaspartylleucylarginyltyrosyllysylvalylserylglycylleucylthreonylglutamylglycylhistidylglutamyltyrosylglutamylphenylalanylarginylisoleucylmethionylalanylglutamylasparaginylalanylalanylglycylisoleucylserylalanylprolylserylprolylthreonylserylprolylphenylalanyltyrosyllysylalanylcysteinylaspartylthreonylvalylphenylalanyllysylprolylglycylprolylprolylglycylasparaginylprolylarginylvalylleucylaspartylthreonylserylarginylserylserylisoleucylserylisoleucylalanyltryptophylasparaginyllysylprolylisoleucyltyrosylaspartylglycylglycylserylglutamylisoleucylthreonylglycyltyrosylmethionylvalylglutamylisoleucylalanylleucylprolylglutamylglutamylaspartylglutamyltryptophylglutaminylisoleucylvalylthreonylprolylprolylalanylglycylleucyllysylalanylthreonylseryltyrosylthreonylisoleucylthreonylglycylleucylthreonylglutamylasparaginylglutaminylglutamyltyrosyllysylisoleucylarginylisoleucyltyrosylalanylmethionylasparaginylserylglutamylglycylleucylglycylglutamylprolylalanylleucylvalylprolylglycylthreonylprolyllysylalanylglutamylaspartylarginylmethionylleucylprolylprolylglutamylisoleucylglutamylleucylaspartylalanylaspartylleucylarginyllysylvalylvalylthreonylisoleucylarginylalanylcysteinylcysteinylthreonylleucylarginylleucylphenylalanylvalylprolylisoleucyllysylglycylarginylprolylaspartylprolylglutamylvalyllysyltryptophylalanylarginylaspartylhistidylglycylglutamylserylleucylaspartyllysylalanylserylisoleucylglutamylserylalanylserylseryltyrosylthreonylleucylleucylisoleucylvalylglycylasparaginylvalylasparaginylarginylphenylalanylaspartylserylglycyllysyltyrosylisoleucylleucylthreonylvalylglutamylasparaginylserylserylglycylseryllysylserylalanylphenylalanylvalylasparaginylvalylarginylvalylleucylaspartylthreonylprolylglycylprolylprolylglutaminylaspartylleucyllysylvalyllysylglutamylvalylthreonyllysylthreonylserylvalylthreonylleucylthreonyltryptophylaspartylprolylprolylleucylleucylaspartylglycylglycylseryllysylisoleucyllysylasparaginyltyrosylisoleucylvalylglutamyllysylarginylglutamylserylthreonylarginyllysylalanyltyrosylserylthreonylvalylalanylthreonylasparaginylcysteinylhistidyllysylthreonylseryltryptophyllysylvalylaspartylglutaminylleucylglutaminylglutamylglycylcysteinylseryltyrosyltyrosylphenylalanylarginylvalylleucylalanylglutamylasparaginylglutamyltyrosylglycylisoleucylglycylleucylprolylalanylglutamylthreonylalanylglutamylserylvalyllysylalanylserylglutamylarginylprolylleucylprolylprolylglycyllysylisoleucylthreonylleucylmethionylaspartylvalylthreonylarginylasparaginylserylvalylserylleucylseryltryptophylglutamyllysylprolylglutamylhistidylaspartylglycylglycylserylarginylisoleucylleucylglycyltyrosylisoleucylvalylglutamylmethionylglutaminylthreonyllysylglycylserylaspartyllysyltryptophylalanylthreonylcysteinylalanylthreonylvalyllysylvalylthreonylglutamylalanylthreonylisoleucylthreonylglycylleucylisoleucylglutaminylglycylglutamylglutamyltyrosylserylphenylalanylarginylvalylserylalanylglutaminylasparaginylglutamyllysylglycylisoleucylserylaspartylprolylarginylglutaminylleucylserylvalylprolylvalylisoleucylalanyllysylaspartylleucylvalylisoleucylprolylprolylalanylphenylalanyllysylleucylleucylphenylalanylasparaginylthreonylphenylalanylthreonylvalylleucylalanylglycylglutamylaspartylleucyllysylvalylaspartylvalylprolylphenylalanylisoleucylglycylarginylprolylthreonylprolylalanylvalylthreonyltryptophylhistidyllysylaspartylasparaginylvalylprolylleucyllysylglutaminylthreonylthreonylarginylvalylasparaginylalanylglutamylserylthreonylglutamylasparaginylasparaginylserylleucylleucylthreonylisoleucyllysylaspartylalanylcysteinylarginylglutamylaspartylvalylglycylhistidyltyrosylvalylvalyllysylleucylthreonylasparaginylserylalanylglycylglutamylalanylisoleucylglutamylthreonylleucylasparaginylvalylisoleucylvalylleucylaspartyllysylprolylglycylprolylprolylthreonylglycylprolylvalyllysylmethionylaspartylglutamylvalylthreonylalanylaspartylserylisoleucylthreonylleucylseryltryptophylglycylprolylprolyllysyltyrosylaspartylglycylglycylserylserylisoleucylasparaginylasparaginyltyrosylisoleucylvalylglutamyllysylarginylaspartylthreonylserylthreonylthreonylthreonyltryptophylglutaminylisoleucylvalylserylalanylthreonylvalylalanylarginylthreonylthreonylisoleucyllysylalanylcysteinylarginylleucyllysylthreonylglycylcysteinylglutamyltyrosylglutaminylphenylalanylarginylisoleucylalanylalanylglutamylasparaginylarginyltyrosylglycyllysylserylthreonyltyrosylleucylasparaginylserylglutamylprolylthreonylvalylalanylglutaminyltyrosylprolylphenylalanyllysylvalylprolylglycylprolylprolylglycylthreonylprolylvalylvalylthreonylleucylserylserylarginylaspartylserylmethionylglutamylvalylglutaminyltryptophylasparaginylglutamylprolylisoleucylserylaspartylglycylglycylserylarginylvalylisoleucylglycyltyrosylhistidylleucylglutamylarginyllysylglutamylarginylasparaginylserylisoleucylleucyltryptophylvalyllysylleucylasparaginyllysylthreonylprolylisoleucylprolylglutaminylthreonyllysylphenylalanyllysylthreonylthreonylglycylleucylglutamylglutamylglycylvalylglutamyltyrosylglutamylphenylalanylarginylvalylserylalanylglutamylasparaginylisoleucylvalylglycylisoleucylglycyllysylprolylseryllysylvalylserylglutamylcysteinyltyrosylvalylalanylarginylaspartylprolylcysteinylaspartylprolylprolylglycylarginylprolylglutamylalanylisoleucylisoleucylvalylthreonylarginylasparaginylserylvalylthreonylleucylglutaminyltryptophyllysyllysylprolylthreonyltyrosylaspartylglycylglycylseryllysylisoleucylthreonylglycyltyrosylisoleucylvalylglutamyllysyllysylglutamylleucylprolylglutamylglycylarginyltryptophylmethionyllysylalanylserylphenylalanylthreonylasparaginylisoleucylisoleucylaspartylthreonylhistidylphenylalanylglutamylvalylthreonylglycylleucylvalylglutamylaspartylhistidylarginyltyrosylglutamylphenylalanylarginylvalylisoleucylalanylarginylasparaginylalanylalanylglycylvalylphenylalanylserylglutamylprolylserylglutamylserylthreonylglycylalanylisoleucylthreonylalanylarginylaspartylglutamylvalylaspartylprolylprolylarginylisoleucylserylmethionylaspartylprolyllysyltyrosyllysylaspartylthreonylisoleucylvalylvalylhistidylalanylglycylglutamylserylphenylalanyllysylvalylaspartylalanylaspartylisoleucyltyrosylglycyllysylprolylisoleucylprolylthreonylisoleucylglutaminyltryptophylisoleucyllysylglycylaspartylglutaminylglutamylleucylserylasparaginylthreonylalanylarginylleucylglutamylisoleucyllysylserylthreonylaspartylphenylalanylalanylthreonylserylleucylserylvalyllysylaspartylalanylvalylarginylvalylaspartylserylglycylasparaginyltyrosylisoleucylleucyllysylalanyllysylasparaginylvalylalanylglycylglutamylarginylserylvalylthreonylvalylasparaginylvalyllysylvalylleucylaspartylarginylprolylglycylprolylprolylglutamylglycylprolylvalylvalylisoleucylserylglycylvalylthreonylalanylglutamyllysylcysteinylthreonylleucylalanyltryptophyllysylprolylprolylleucylglutaminylaspartylglycylglycylserylaspartylisoleucylisoleucylasparaginyltyrosylisoleucylvalylglutamylarginylarginylglutamylthreonylserylarginylleucylvalyltryptophylthreonylvalylvalylaspartylalanylasparaginylvalylglutaminylthreonylleucylserylcysteinyllysylvalylthreonyllysylleucylleucylglutamylglycylasparaginylglutamyltyrosylthreonylphenylalanylarginylisoleucylmethionylalanylvalylasparaginyllysyltyrosylglycylvalylglycylglutamylprolylleucylglutamylserylglutamylprolylvalylvalylalanyllysylasparaginylprolylphenylalanylvalylvalylprolylaspartylalanylprolyllysylalanylprolylglutamylvalylthreonylthreonylvalylthreonyllysylaspartylserylmethionylisoleucylvalylvalyltryptophylglutamylarginylprolylalanylserylaspartylglycylglycylserylglutamylisoleucylleucylglycyltyrosylvalylleucylglutamyllysylarginylaspartyllysylglutamylglycylisoleucylarginyltryptophylthreonylarginylcysteinylhistidyllysylarginylleucylisoleucylglycylglutamylleucylarginylleucylarginylvalylthreonylglycylleucylisoleucylglutamylasparaginylhistidylaspartyltyrosylglutamylphenylalanylarginylvalylserylalanylglutamylasparaginylalanylalanylglycylleucylserylglutamylprolylserylprolylprolylserylalanyltyrosylglutaminyllysylalanylcysteinylaspartylprolylisoleucyltyrosyllysylprolylglycylprolylprolylasparaginylasparaginylprolyllysylvalylisoleucylaspartylisoleucylthreonylarginylserylserylvalylphenylalanylleucylseryltryptophylseryllysylprolylisoleucyltyrosylaspartylglycylglycylcysteinylglutamylisoleucylglutaminylglycyltyrosylisoleucylvalylglutamyllysylcysteinylaspartylvalylasparaginylvalylglycylglutamyltryptophylthreonylmethionylcysteinylthreonylprolylprolylthreonylglycylisoleucylasparaginyllysylthreonylasparaginylisoleucylglutamylvalylglutamyllysylleucylleucylglutamyllysylhistidylglutamyltyrosylasparaginylphenylalanylarginylisoleucylcysteinylalanylisoleucylasparaginyllysylalanylglycylvalylglycylglutamylhistidylalanylaspartylvalylprolylglycylprolylisoleucylisoleucylvalylglutamylglutamyllysylleucylglutamylalanylprolylaspartylisoleucylaspartylleucylaspartylleucylglutamylleucylarginyllysylisoleucylisoleucylasparaginylisoleucylarginylalanylglycylglycylserylleucylarginylleucylphenylalanylvalylprolylisoleucyllysylglycylarginylprolylthreonylprolylglutamylvalyllysyltryptophylglycyllysylvalylaspartylglycylglutamylisoleucylarginylaspartylalanylalanylisoleucylisoleucylaspartylvalylthreonylserylserylphenylalanylthreonylserylleucylvalylleucylaspartylasparaginylvalylasparaginylarginyltyrosylaspartylserylglycyllysyltyrosylthreonylleucylthreonylleucylglutamylasparaginylserylserylglycylthreonyllysylserylalanylphenylalanylvalylthreonylvalylarginylvalylleucylaspartylthreonylprolylserylprolylprolylvalylasparaginylleucyllysylvalylthreonylglutamylisoleucylthreonyllysylaspartylserylvalylserylisoleucylthreonyltryptophylglutamylprolylprolylleucylleucylaspartylglycylglycylseryllysylisoleucyllysylasparaginyltyrosylisoleucylvalylglutamyllysylarginylglutamylalanylthreonylarginyllysylseryltyrosylalanylalanylvalylvalylthreonylasparaginylcysteinylhistidyllysylasparaginylseryltryptophyllysylisoleucylaspartylglutaminylleucylglutaminylglutamylglycylcysteinylseryltyrosyltyrosylphenylalanylarginylvalylthreonylalanylglutamylasparaginylglutamyltyrosylglycylisoleucylglycylleucylprolylalanylglutaminylthreonylalanylaspartylprolylisoleucyllysylvalylalanylglutamylvalylprolylglutaminylprolylprolylglycyllysylisoleucylthreonylvalylaspartylaspartylvalylthreonylarginylasparaginylserylvalylserylleucylseryltryptophylthreonyllysylprolylglutamylhistidylaspartylglycylglycylseryllysylisoleucylisoleucylglutaminyltyrosylisoleucylvalylglutamylmethionylglutaminylalanyllysylhistidylserylglutamyllysyltryptophylserylglutamylcysteinylalanylarginylvalyllysylserylleucylglutaminylalanylvalylisoleucylthreonylasparaginylleucylthreonylglutaminylglycylglutamylglutamyltyrosylleucylphenylalanylarginylvalylvalylalanylvalylasparaginylglutamyllysylglycylarginylserylaspartylprolylarginylserylleucylalanylvalylprolylisoleucylvalylalanyllysylaspartylleucylvalylisoleucylglutamylprolylaspartylvalyllysylprolylalanylphenylalanylserylseryltyrosylserylvalylglutaminylvalylglycylglutaminylaspartylleucyllysylmethionylglutamylvalylprolylisoleucylserylglycylarginylprolyllysylprolylthreonylisoleucylthreonyltryptophylthreonyllysylaspartylglycylleucylprolylleucyllysylglutaminylthreonylthreonylarginylisoleucylasparaginylvalylthreonylaspartylserylleucylaspartylleucylthreonylthreonylleucylserylisoleucyllysylglutamylthreonylhistidyllysylaspartylaspartylglycylglycylglutaminyltyrosylglycylisoleucylthreonylvalylalanylasparaginylvalylvalylglycylglutaminyllysylthreonylalanylserylisoleucylglutamylisoleucylvalylthreonylleucylaspartyllysylprolylaspartylprolylprolyllysylglycylprolylvalyllysylphenylalanylaspartylaspartylvalylserylalanylglutamylserylisoleucylthreonylleucylseryltryptophylasparaginylprolylprolylleucyltyrosylthreonylglycylglycylcysteinylglutaminylisoleucylthreonylasparaginyltyrosylisoleucylvalylglutaminyllysylarginylaspartylthreonylthreonylthreonylthreonylvalyltryptophylaspartylvalylvalylserylalanylthreonylvalylalanylarginylthreonylthreonylleucyllysylvalylthreonyllysylleucyllysylthreonylglycylthreonylglutamyltyrosylglutaminylphenylalanylarginylisoleucylphenylalanylalanylglutamylasparaginylarginyltyrosylglycylglutaminylserylphenylalanylalanylleucylglutamylserylaspartylprolylisoleucylvalylalanylglutaminyltyrosylprolyltyrosyllysylglutamylprolylglycylprolylprolylglycylthreonylprolylphenylalanylalanylthreonylalanylisoleucylseryllysylaspartylserylmethionylvalylisoleucylglutaminyltryptophylhistidylglutamylprolylvalylasparaginylasparaginylglycylglycylserylprolylvalylisoleucylglycyltyrosylhistidylleucylglutamylarginyllysylglutamylarginylasparaginylserylisoleucylleucyltryptophylthreonyllysylvalylasparaginyllysylthreonylisoleucylisoleucylhistidylaspartylthreonylglutaminylphenylalanyllysylalanylglutaminylasparaginylleucylglutamylglutamylglycylisoleucylglutamyltyrosylglutamylphenylalanylarginylvalyltyrosylalanylglutamylasparaginylisoleucylvalylglycylvalylglycyllysylalanylseryllysylasparaginylserylglutamylcysteinyltyrosylvalylalanylarginylaspartylprolylcysteinylaspartylprolylprolylglycylthreonylprolylglutamylprolylisoleucylmethionylvalyllysylarginylasparaginylglutamylisoleucylthreonylleucylglutaminyltryptophylthreonyllysylprolylvalyltyrosylaspartylglycylglycylserylmethionylisoleucylthreonylglycyltyrosylisoleucylvalylglutamyllysylarginylaspartylleucylprolylaspartylglycylarginyltryptophylmethionyllysylalanylserylphenylalanylthreonylasparaginylvalylisoleucylglutamylthreonylglutaminylphenylalanylthreonylvalylserylglycylleucylthreonylglutamylaspartylglutaminylarginyltyrosylglutamylphenylalanylarginylvalylisoleucylalanyllysylasparaginylalanylalanylglycylalanylisoleucylseryllysylprolylserylaspartylserylthreonylglycylprolylisoleucylthreonylalanyllysylaspartylglutamylvalylglutamylleucylprolylarginylisoleucylserylmethionylaspartylprolyllysylphenylalanylarginylaspartylthreonylisoleucylvalylvalylasparaginylalanylglycylglutamylthreonylphenylalanylarginylleucylglutamylalanylaspartylvalylhistidylglycyllysylprolylleucylprolylthreonylisoleucylglutamyltryptophylleucylarginylglycylaspartyllysylglutamylisoleucylglutamylglutamylserylalanylarginylcysteinylglutamylisoleucyllysylasparaginylthreonylaspartylphenylalanyllysylalanylleucylleucylisoleucylvalyllysylaspartylalanylisoleucylarginylisoleucylaspartylglycylglycylglutaminyltyrosylisoleucylleucylarginylalanylserylasparaginylvalylalanylglycylseryllysylserylphenylalanylprolylvalylasparaginylvalyllysylvalylleucylaspartylarginylprolylglycylprolylprolylglutamylglycylprolylvalylglutaminylvalylthreonylglycylvalylthreonylserylglutamyllysylcysteinylserylleucylthreonyltryptophylserylprolylprolylleucylglutaminylaspartylglycylglycylserylaspartylisoleucylserylhistidyltyrosylvalylvalylglutamyllysylarginylglutamylthreonylserylarginylleucylalanyltryptophylthreonylvalylvalylalanylserylglutamylvalylvalylthreonylasparaginylserylleucyllysylvalylthreonyllysylleucylleucylglutamylglycylasparaginylglutamyltyrosylvalylphenylalanylarginylisoleucylmethionylalanylvalylasparaginyllysyltyrosylglycylvalylglycylglutamylprolylleucylglutamylserylalanylprolylvalylleucylmethionyllysylasparaginylprolylphenylalanylvalylleucylprolylglycylprolylprolyllysylserylleucylglutamylvalylthreonylasparaginylisoleucylalanyllysylaspartylserylmethionylthreonylvalylcysteinyltryptophylasparaginylarginylprolylaspartylserylaspartylglycylglycylserylglutamylisoleucylisoleucylglycyltyrosylisoleucylvalylglutamyllysylarginylaspartylarginylserylglycylisoleucylarginyltryptophylisoleucyllysylcysteinylasparaginyllysylarginylarginylisoleucylthreonylaspartylleucylarginylleucylarginylvalylthreonylglycylleucylthreonylglutamylaspartylhistidylglutamyltyrosylglutamylphenylalanylarginylvalylserylalanylglutamylasparaginylalanylalanylglycylvalylglycylglutamylprolylserylprolylalanylthreonylvalyltyrosyltyrosyllysylalanylcysteinylaspartylprolylvalylphenylalanyllysylprolylglycylprolylprolylthreonylasparaginylalanylhistidylisoleucylvalylaspartylthreonylthreonyllysylasparaginylserylisoleucylthreonylleucylalanyltryptophylglycyllysylprolylisoleucyltyrosylaspartylglycylglycylserylglutamylisoleucylleucylglycyltyrosylvalylvalylglutamylisoleucylcysteinyllysylalanylaspartylglutamylglutamylglutamyltryptophylglutaminylisoleucylvalylthreonylprolylglutaminylthreonylglycylleucylarginylvalylthreonylarginylphenylalanylglutamylisoleucylseryllysylleucylthreonylglutamylhistidylglutaminylglutamyltyrosyllysylisoleucylarginylvalylcysteinylalanylleucylasparaginyllysylvalylglycylleucylglycylglutamylalanylthreonylserylvalylprolylglycylthreonylvalyllysylprolylglutamylaspartyllysylleucylglutamylalanylprolylglutamylleucylaspartylleucylaspartylserylglutamylleucylarginyllysylglycylisoleucylvalylvalylarginylalanylglycylglycylserylalanylarginylisoleucylhistidylisoleucylprolylphenylalanyllysylglycylarginylprolylmethionylprolylglutamylisoleucylthreonyltryptophylserylarginylglutamylglutamylglycylglutamylphenylalanylthreonylaspartyllysylvalylglutaminylisoleucylglutamyllysylglycylvalylasparaginyltyrosylthreonylglutaminylleucylserylisoleucylaspartylasparaginylcysteinylaspartylarginylasparaginylaspartylalanylglycyllysyltyrosylisoleucylleucyllysylleucylglutamylasparaginylserylserylglycylseryllysylserylalanylphenylalanylvalylthreonylvalyllysylvalylleucylaspartylthreonylprolylglycylprolylprolylglutaminylasparaginylleucylalanylvalyllysylglutamylvalylarginyllysylaspartylserylalanylphenylalanylleucylvalyltryptophylglutamylprolylprolylisoleucylisoleucylaspartylglycylglycylalanyllysylvalyllysylasparaginyltyrosylvalylisoleucylaspartyllysylarginylglutamylserylthreonylarginyllysylalanyltyrosylalanylasparaginylvalylserylseryllysylcysteinylseryllysylthreonylserylphenylalanyllysylvalylglutamylasparaginylleucylthreonylglutamylglycylalanylisoleucyltyrosyltyrosylphenylalanylarginylvalylmethionylalanylglutamylasparaginylglutamylphenylalanylglycylvalylglycylvalylprolylvalylglutamylthreonylvalylaspartylalanylvalyllysylalanylalanylglutamylprolylprolylserylprolylprolylglycyllysylvalylthreonylleucylthreonylaspartylvalylserylglutaminylthreonylserylalanylserylleucylmethionyltryptophylglutamyllysylprolylglutamylhistidylaspartylglycylglycylserylarginylvalylleucylglycyltyrosylvalylvalylglutamylmethionylglutaminylprolyllysylglycylthreonylglutamyllysyltryptophylserylisoleucylvalylalanylglutamylseryllysylvalylcysteinylasparaginylalanylvalylvalylthreonylglycylleucylserylserylglycylglutaminylglutamyltyrosylglutaminylphenylalanylarginylvalyllysylalanyltyrosylasparaginylglutamyllysylglycyllysylserylaspartylprolylarginylvalylleucylglycylvalylprolylvalylisoleucylalanyllysylaspartylleucylthreonylisoleucylglutaminylprolylserylleucyllysylleucylprolylphenylalanylasparaginylthreonyltyrosylserylisoleucylglutaminylalanylglycylglutamylaspartylleucyllysylisoleucylglutamylisoleucylprolylvalylisoleucylglycylarginylprolylarginylprolylasparaginylisoleucylseryltryptophylvalyllysylaspartylglycylglutamylprolylleucyllysylglutaminylthreonylthreonylarginylvalylasparaginylvalylglutamylglutamylthreonylalanylthreonylserylthreonylvalylleucylhistidylisoleucyllysylglutamylglycylasparaginyllysylaspartylaspartylphenylalanylglycyllysyltyrosylthreonylvalylthreonylalanylthreonylasparaginylserylalanylglycylthreonylalanylthreonylglutamylasparaginylleucylserylvalylisoleucylvalylleucylglutamyllysylprolylglycylprolylprolylvalylglycylprolylvalylarginylphenylalanylaspartylglutamylvalylserylalanylaspartylphenylalanylvalylvalylisoleucylseryltryptophylglutamylprolylprolylalanyltyrosylthreonylglycylglycylcysteinylglutaminylisoleucylserylasparaginyltyrosylisoleucylvalylglutamyllysylarginylaspartylthreonylthreonylthreonylthreonylthreonyltryptophylhistidylmethionylvalylserylalanylthreonylvalylalanylarginylthreonylthreonylisoleucyllysylisoleucylthreonyllysylleucyllysylthreonylglycylthreonylglutamyltyrosylglutaminylphenylalanylarginylisoleucylphenylalanylalanylglutamylasparaginylarginyltyrosylglycyllysylserylalanylprolylleucylaspartylseryllysylalanylvalylisoleucylvalylglutaminyltyrosylprolylphenylalanyllysylglutamylprolylglycylprolylprolylglycylthreonylprolylphenylalanylvalylthreonylserylisoleucylseryllysylaspartylglutaminylmethionylleucylvalylglutaminyltryptophylhistidylglutamylprolylvalylasparaginylaspartylglycylglycylthreonyllysylisoleucylisoleucylglycyltyrosylhistidylleucylglutamylglutaminyllysylglutamyllysylasparaginylserylisoleucylleucyltryptophylvalyllysylleucylasparaginyllysylthreonylprolylisoleucylglutaminylaspartylthreonyllysylphenylalanyllysylthreonylthreonylglycylleucylaspartylglutamylglycylleucylglutamyltyrosylglutamylphenylalanyllysylvalylserylalanylglutamylasparaginylisoleucylvalylglycylisoleucylglycyllysylprolylseryllysylvalylserylglutamylcysteinylphenylalanylvalylalanylarginylaspartylprolylcysteinylaspartylprolylprolylglycylarginylprolylglutamylalanylisoleucylvalylisoleucylthreonylarginylasparaginylasparaginylvalylthreonylleucyllysyltryptophyllysyllysylprolylalanyltyrosylaspartylglycylglycylseryllysylisoleucylthreonylglycyltyrosylisoleucylvalylglutamyllysyllysylaspartylleucylprolylaspartylglycylarginyltryptophylmethionyllysylalanylserylphenylalanylthreonylasparaginylvalylleucylglutamylthreonylglutamylphenylalanylthreonylvalylserylglycylleucylvalylglutamylaspartylglutaminylarginyltyrosylglutamylphenylalanylarginylvalylisoleucylalanylarginylasparaginylalanylalanylglycylasparaginylphenylalanylserylglutamylprolylserylaspartylserylserylglycylalanylisoleucylthreonylalanylarginylaspartylglutamylisoleucylaspartylalanylprolylasparaginylalanylserylleucylaspartylprolyllysyltyrosyllysylaspartylvalylisoleucylvalylvalylhistidylalanylglycylglutamylthreonylphenylalanylvalylleucylglutamylalanylaspartylisoleucylarginylglycyllysylprolylisoleucylprolylaspartylvalylvalyltryptophylseryllysylaspartylglycyllysylglutamylleucylglutamylglutamylthreonylalanylalanylarginylmethionylglutamylisoleucyllysylserylthreonylisoleucylglutaminyllysylthreonylthreonylleucylvalylvalyllysylaspartylcysteinylisoleucylarginylthreonylaspartylglycylglycylglutaminyltyrosylisoleucylleucyllysylleucylserylasparaginylvalylglycylglycylthreonyllysylserylisoleucylprolylisoleucylthreonylvalyllysylvalylleucylaspartylarginylprolylglycylserylprolylglutamylglycylprolylleucyllysylvalylthreonylglycylvalylthreonylalanylglutamyllysylcysteinyltyrosylleucylalanyltryptophylasparaginylprolylprolylleucylglutaminylaspartylglycylglycylalanylasparaginylisoleucylserylhistidyltyrosylisoleucylisoleucylglutamyllysylarginylglutamylthreonylserylarginylleucylseryltryptophylthreonylglutaminylvalylserylthreonylglutamylvalylglutaminylalanylleucylasparaginyltyrosyllysylvalylthreonyllysylleucylleucylprolylglycylasparaginylglutamyltyrosylisoleucylphenylalanylarginylvalylmethionylalanylvalylasparaginyllysyltyrosylglycylisoleucylglycylglutamylprolylleucylglutamylserylglycylprolylvalylthreonylalanylcysteinylasparaginylprolyltyrosyllysylprolylprolylglycylprolylprolylserylthreonylprolylglutamylvalylserylalanylisoleucylthreonyllysylaspartylserylmethionylvalylvalylthreonyltryptophylalanylarginylprolylvalylaspartylaspartylglycylglycylthreonylglutamylisoleucylglutamylglycyltyrosylisoleucylleucylglutamyllysylarginylaspartyllysylglutamylglycylvalylarginyltryptophylthreonyllysylcysteinylasparaginyllysyllysylthreonylleucylthreonylaspartylleucylarginylleucylarginylvalylthreonylglycylleucylthreonylglutamylglycylhistidylseryltyrosylglutamylphenylalanylarginylvalylalanylalanylglutamylasparaginylalanylalanylglycylvalylglycylglutamylprolylserylglutamylprolylserylvalylphenylalanyltyrosylarginylalanylcysteinylaspartylalanylleucyltyrosylprolylprolylglycylprolylprolylserylasparaginylprolyllysylvalylthreonylaspartylthreonylserylarginylserylserylvalylserylleucylalanyltryptophylseryllysylprolylisoleucyltyrosylaspartylglycylglycylalanylprolylvalyllysylglycyltyrosylvalylvalylglutamylvalyllysylglutamylalanylalanylalanylaspartylglutamyltryptophylthreonylthreonylcysteinylthreonylprolylprolylthreonylglycylleucylglutaminylglycyllysylglutaminylphenylalanylthreonylvalylthreonyllysylleucyllysylglutamylasparaginylthreonylglutamyltyrosylasparaginylphenylalanylarginylisoleucylcysteinylalanylisoleucylasparaginylserylglutamylglycylvalylglycylglutamylprolylalanylthreonylleucylprolylglycylserylvalylvalylalanylglutaminylglutamylarginylisoleucylglutamylprolylprolylglutamylisoleucylglutamylleucylaspartylalanylaspartylleucylarginyllysylvalylvalylvalylleucylarginylalanylserylalanylthreonylleucylarginylleucylphenylalanylvalylthreonylisoleucyllysylglycylarginylprolylglutamylprolylglutamylvalyllysyltryptophylglutamyllysylalanylglutamylglycylisoleucylleucylthreonylaspartylarginylalanylglutaminylisoleucylglutamylvalylthreonylserylserylphenylalanylthreonylmethionylleucylvalylisoleucylaspartylasparaginylvalylthreonylarginylphenylalanylaspartylserylglycylarginyltyrosylasparaginylleucylthreonylleucylglutamylasparaginylasparaginylserylglycylseryllysylthreonylalanylphenylalanylvalylasparaginylvalylarginylvalylleucylaspartylserylprolylserylalanylprolylvalylasparaginylleucylthreonylisoleucylarginylglutamylvalyllysyllysylaspartylserylvalylthreonylleucylseryltryptophylglutamylprolylprolylleucylisoleucylaspartylglycylglycylalanyllysylisoleucylthreonylasparaginyltyrosylisoleucylvalylglutamyllysylarginylglutamylthreonylthreonylarginyllysylalanyltyrosylalanylthreonylisoleucylthreonylasparaginylasparaginylcysteinylthreonyllysylthreonylthreonylphenylalanylarginylisoleucylglutamylasparaginylleucylglutaminylglutamylglycylcysteinylseryltyrosyltyrosylphenylalanylarginylvalylleucylalanylserylasparaginylglutamyltyrosylglycylisoleucylglycylleucylprolylalanylglutamylthreonylthreonylglutamylprolylvalyllysylvalylserylglutamylprolylprolylleucylprolylprolylglycylarginylvalylthreonylleucylvalylaspartylvalylthreonylarginylasparaginylthreonylalanylthreonylisoleucyllysyltryptophylglutamyllysylprolylglutamylserylaspartylglycylglycylseryllysylisoleucylthreonylglycyltyrosylvalylvalylglutamylmethionylglutaminylthreonyllysylglycylserylglutamyllysyltryptophylserylthreonylcysteinylthreonylglutaminylvalyllysylthreonylleucylglutamylalanylthreonylisoleucylserylglycylleucylthreonylalanylglycylglutamylglutamyltyrosylvalylphenylalanylarginylvalylalanylalanylvalylasparaginylglutamyllysylglycylarginylserylaspartylprolylarginylglutaminylleucylglycylvalylprolylvalylisoleucylalanylarginylaspartylisoleucylglutamylisoleucyllysylprolylserylvalylglutamylleucylprolylphenylalanylhistidylthreonylphenylalanylasparaginylvalyllysylalanylarginylglutamylglutaminylleucyllysylisoleucylaspartylvalylprolylphenylalanyllysylglycylarginylprolylglutaminylalanylthreonylvalylasparaginyltryptophylarginyllysylaspartylglycylglutaminylthreonylleucyllysylglutamylthreonylthreonylarginylvalylasparaginylvalylserylserylseryllysylthreonylvalylthreonylserylleucylserylisoleucyllysylglutamylalanylseryllysylglutamylaspartylvalylglycylthreonyltyrosylglutamylleucylcysteinylvalylserylasparaginylserylalanylglycylserylisoleucylthreonylvalylprolylisoleucylthreonylisoleucylisoleucylvalylleucylaspartylarginylprolylglycylprolylprolylglycylprolylisoleucylarginylisoleucylaspartylglutamylvalylserylcysteinylaspartylserylisoleucylthreonylisoleucylseryltryptophylasparaginylprolylprolylglutamyltyrosylaspartylglycylglycylcysteinylglutaminylisoleucylserylasparaginyltyrosylisoleucylvalylglutamyllysyllysylglutamylthreonylthreonylserylthreonylthreonyltryptophylhistidylisoleucylvalylserylglutaminylalanylvalylalanylarginylthreonylserylisoleucyllysylisoleucylvalylarginylleucylthreonylthreonylglycylserylglutamyltyrosylglutaminylphenylalanylarginylvalylcysteinylalanylglutamylasparaginylarginyltyrosylglycyllysylserylseryltyrosylserylglutamylserylserylalanylvalylvalylalanylglutamyltyrosylprolylphenylalanylserylprolylprolylglycylprolylprolylglycylthreonylprolyllysylvalylvalylhistidylalanylthreonyllysylserylthreonylmethionylleucylvalylthreonyltryptophylglutaminylvalylprolylvalylasparaginylaspartylglycylglycylserylarginylvalylisoleucylglycyltyrosylhistidylleucylglutamyltyrosyllysylglutamylarginylserylserylisoleucylleucyltryptophylseryllysylalanylasparaginyllysylisoleucylleucylisoleucylalanylaspartylthreonylglutaminylvalyllysylvalylserylglycylleucylaspartylglutamylglycylleucylmethionyltyrosylglutamyltyrosylarginylvalyltyrosylalanylglutamylasparaginylisoleucylalanylglycylisoleucylglycyllysylcysteinylseryllysylserylcysteinylglutamylprolylvalylprolylalanylarginylaspartylprolylcysteinylaspartylprolylprolylglycylglutaminylprolylglutamylvalylthreonylasparaginylisoleucylthreonylarginyllysylserylvalylserylleucyllysyltryptophylseryllysylprolylhistidyltyrosylaspartylglycylglycylalanyllysylisoleucylthreonylglycyltyrosylisoleucylvalylglutamylarginylarginylglutamylleucylprolylaspartylglycylarginyltryptophylleucyllysylcysteinylasparaginyltyrosylthreonylasparaginylisoleucylglutaminylglutamylthreonyltyrosylphenylalanylglutamylvalylthreonylglutamylleucylthreonylglutamylaspartylglutaminylarginyltyrosylglutamylphenylalanylarginylvalylphenylalanylalanylarginylasparaginylalanylalanylaspartylserylvalylserylglutamylprolylserylglutamylserylthreonylglycylprolylisoleucylisoleucylvalyllysylaspartylaspartylvalylglutamylprolylprolylarginylvalylmethionylmethionylaspartylvalyllysylphenylalanylarginylaspartylvalylisoleucylvalylvalyllysylalanylglycylglutamylvalylleucyllysylisoleucylasparaginylalanylaspartylisoleucylalanylglycylarginylprolylleucylprolylvalylisoleucylseryltryptophylalanyllysylaspartylglycylisoleucylglutamylisoleucylglutamylglutamylarginylalanylarginylthreonylglutamylisoleucylisoleucylserylthreonylaspartylasparaginylhistidylthreonylleucylleucylthreonylvalyllysylaspartylcysteinylisoleucylarginylarginylaspartylthreonylglycylglutaminyltyrosylvalylleucylthreonylleucyllysylasparaginylvalylalanylglycylthreonylarginylserylvalylalanylvalylasparaginylcysteinyllysylvalylleucylaspartyllysylprolylglycylprolylprolylalanylglycylprolylleucylglutamylisoleucylasparaginylglycylleucylthreonylalanylglutamyllysylcysteinylserylleucylseryltryptophylglycylarginylprolylglutaminylglutamylaspartylglycylglycylalanylaspartylisoleucylaspartyltyrosyltyrosylhistidylarginyllysyllysylarginylglutamylthreonylserylhistidylleucylalanyltryptophylthreonylisoleucylcysteinylglutamylglycylglutamylleucylglutaminylmethionylthreonylserylcysteinyllysylvalylthreonyllysylleucylleucyllysylglycylasparaginylglutamyltyrosylisoleucylphenylalanylarginylvalylthreonylglycylvalylasparaginyllysyltyrosylglycylvalylglycylglutamylprolylleucylglutamylserylvalylalanylisoleucyllysylalanylleucylaspartylprolylphenylalanylthreonylvalylprolylserylprolylprolylthreonylserylleucylglutamylisoleucylthreonylserylvalylthreonyllysylglutamylserylmethionylthreonylleucylcysteinyltryptophylserylarginylprolylglutamylserylaspartylglycylglycylserylglutamylisoleucylserylglycyltyrosylisoleucylisoleucylglutamylarginylarginylglutamyllysylasparaginylserylleucylarginyltryptophylvalylarginylvalylasparaginyllysyllysylprolylvalyltyrosylaspartylleucylarginylvalyllysylserylthreonylglycylleucylarginylglutamylglycylcysteinylglutamyltyrosylglutamyltyrosylarginylvalyltyrosylalanylglutamylasparaginylalanylalanylglycylleucylserylleucylprolylserylglutamylthreonylserylprolylleucylisoleucylarginylalanylglutamylaspartylprolylvalylphenylalanylleucylprolylserylprolylprolylseryllysylprolyllysylisoleucylvalylaspartylserylglycyllysylthreonylthreonylisoleucylthreonylisoleucylalanyltryptophylvalyllysylprolylleucylphenylalanylaspartylglycylglycylalanylprolylisoleucylthreonylglycyltyrosylthreonylvalylglutamyltyrosyllysyllysylserylaspartylaspartylthreonylaspartyltryptophyllysylthreonylserylisoleucylglutaminylserylleucylarginylglycylthreonylglutamyltyrosylthreonylisoleucylserylglycylleucylthreonylthreonylglycylalanylglutamyltyrosylvalylphenylalanylarginylvalyllysylserylvalylasparaginyllysylvalylglycylalanylserylaspartylprolylserylaspartylserylserylaspartylprolylglutaminylisoleucylalanyllysylglutamylarginylglutamylglutamylglutamylprolylleucylphenylalanylaspartylisoleucylaspartylserylglutamylmethionylarginyllysylthreonylleucylisoleucylvalyllysylalanylglycylalanylserylphenylalanylthreonylmethionylthreonylvalylprolylphenylalanylarginylglycylarginylprolylvalylprolylasparaginylvalylleucyltryptophylseryllysylprolylaspartylthreonylaspartylleucylarginylthreonylarginylalanyltyrosylvalylaspartylthreonylthreonylaspartylserylarginylthreonylserylleucylthreonylisoleucylglutamylasparaginylalanylasparaginylarginylasparaginylaspartylserylglycyllysyltyrosylthreonylleucylthreonylisoleucylglutaminylasparaginylvalylleucylserylalanylalanylserylleucylthreonylleucylvalylvalyllysylvalylleucylaspartylthreonylprolylglycylprolylprolylthreonylasparaginylisoleucylthreonylvalylglutaminylaspartylvalylthreonyllysylglutamylserylalanylvalylleucylseryltryptophylaspartylvalylprolylglutamylasparaginylaspartylglycylglycylalanylprolylvalyllysylasparaginyltyrosylhistidylisoleucylglutamyllysylarginylglutamylalanylseryllysyllysylalanyltryptophylvalylserylvalylthreonylasparaginylasparaginylcysteinylasparaginylarginylleucylseryltyrosyllysylvalylthreonylasparaginylleucylglutaminylglutamylglycylalanylisoleucyltyrosyltyrosylphenylalanylarginylvalylserylglycylglutamylasparaginylglutamylphenylalanylglycylvalylglycylisoleucylprolylalanylglutamylthreonyllysylglutamylglycylvalyllysylisoleucylthreonylglutamyllysylprolylserylprolylprolylglutamyllysylleucylglycylvalylthreonylserylisoleucylseryllysylaspartylserylvalylserylleucylthreonyltryptophylleucyllysylprolylglutamylhistidylaspartylglycylglycylserylarginylisoleucylvalylhistidyltyrosylvalylvalylglutamylalanylleucylglutamyllysylglycylglutaminyllysylasparaginyltryptophylvalyllysylcysteinylalanylvalylalanyllysylserylthreonylhistidylhistidylvalylvalylserylglycylleucylarginylglutamylasparaginylserylglutamyltyrosylphenylalanylphenylalanylarginylvalylphenylalanylalanylglutamylasparaginylglutaminylalanylglycylleucylserylaspartylprolylarginylglutamylleucylleucylleucylprolylvalylleucylisoleucyllysylglutamylglutaminylleucylglutamylprolylprolylglutamylisoleucylaspartylmethionyllysylasparaginylphenylalanylprolylserylhistidylthreonylvalyltyrosylvalylarginylalanylglycylserylasparaginylleucyllysylvalylaspartylisoleucylprolylisoleucylserylglycyllysylprolylleucylprolyllysylvalylthreonylleucylserylarginylaspartylglycylvalylprolylleucyllysylalanylthreonylmethionylarginylphenylalanylasparaginylthreonylglutamylisoleucylthreonylalanylglutamylasparaginylleucylthreonylisoleucylasparaginylleucyllysylglutamylserylvalylthreonylalanylaspartylalanylglycylarginyltyrosylglutamylisoleucylthreonylalanylalanylasparaginylserylserylglycylthreonylthreonyllysylalanylphenylalanylisoleucylasparaginylisoleucylvalylvalylleucylaspartylarginylprolylglycylprolylprolylthreonylglycylprolylvalylvalylisoleucylserylaspartylisoleucylthreonylglutamylglutamylserylvalylthreonylleucyllysyltryptophylglutamylprolylprolyllysyltyrosylaspartylglycylglycylserylglutaminylvalylthreonylasparaginyltyrosylisoleucylleucylleucyllysylarginylglutamylthreonylserylthreonylalanylvalyltryptophylthreonylglutamylvalylserylalanylthreonylvalylalanylarginylthreonylmethionylmethionyllysylvalylmethionyllysylleucylthreonylthreonylglycylglutamylglutamyltyrosylglutaminylphenylalanylarginylisoleucyllysylalanylglutamylasparaginylarginylphenylalanylglycylisoleucylserylaspartylhistidylisoleucylaspartylserylalanylcysteinylvalylthreonylvalyllysylleucylprolyltyrosylthreonylthreonylprolylglycylprolylprolylserylthreonylprolyltryptophylvalylthreonylasparaginylvalylthreonylarginylglutamylserylisoleucylthreonylvalylglycyltryptophylhistidylglutamylprolylvalylserylasparaginylglycylglycylserylalanylvalylvalylglycyltyrosylhistidylleucylglutamylmethionyllysylaspartylarginylasparaginylserylisoleucylleucyltryptophylglutaminyllysylalanylasparaginyllysylleucylvalylisoleucylarginylthreonylthreonylhistidylphenylalanyllysylvalylthreonylthreonylisoleucylserylalanylglycylleucylisoleucyltyrosylglutamylphenylalanylarginylvalyltyrosylalanylglutamylasparaginylalanylalanylglycylvalylglycyllysylprolylserylhistidylprolylserylglutamylprolylvalylleucylalanylisoleucylaspartylalanylcysteinylglutamylprolylprolylarginylasparaginylvalylarginylisoleucylthreonylaspartylisoleucylseryllysylasparaginylserylvalylserylleucylseryltryptophylglutaminylglutaminylprolylalanylphenylalanylaspartylglycylglycylseryllysylisoleucylthreonylglycyltyrosylisoleucylvalylglutamylarginylarginylaspartylleucylprolylaspartylglycylarginyltryptophylthreonyllysylalanylserylphenylalanylthreonylasparaginylvalylthreonylglutamylthreonylglutaminylphenylalanylthreonylisoleucylserylglycylleucylthreonylglutaminylasparaginylserylglutaminyltyrosylglutamylphenylalanylarginylvalylphenylalanylalanylarginylasparaginylalanylvalylglycylserylisoleucylserylasparaginylprolylserylglutamylvalylvalylglycylprolylisoleucylthreonylcysteinylisoleucylaspartylseryltyrosylglycylglycylprolylvalylisoleucylaspartylleucylprolylleucylglutamyltyrosylthreonylglutamylvalylvalyllysyltyrosylarginylalanylglycylthreonylserylvalyllysylleucylarginylalanylglycylisoleucylserylglycyllysylprolylalanylprolylthreonylisoleucylglutamyltryptophyltyrosyllysylaspartylaspartyllysylglutamylleucylglutaminylthreonylasparaginylalanylleucylvalylcysteinylvalylglutamylasparaginylthreonylthreonylaspartylleucylalanylserylisoleucylleucylisoleucyllysylaspartylalanylaspartylarginylleucylasparaginylserylglycylcysteinyltyrosylglutamylleucyllysylleucylarginylasparaginylalanylmethionylalanylserylalanylserylalanylthreonylisoleucylarginylvalylglutaminylisoleucylleucylaspartyllysylprolylglycylprolylprolylglycylglycylprolylisoleucylglutamylphenylalanyllysylthreonylvalylthreonylalanylglutamyllysylisoleucylthreonylleucylleucyltryptophylarginylprolylprolylalanylaspartylaspartylglycylglycylalanyllysylisoleucylthreonylhistidyltyrosylisoleucylvalylglutamyllysylarginylglutamylthreonylserylarginylvalylvalyltryptophylserylmethionylvalylserylglutamylhistidylleucylglutamylglutamylcysteinylisoleucylisoleucylthreonylthreonylthreonyllysylisoleucylisoleucyllysylglycylasparaginylglutamyltyrosylisoleucylphenylalanylarginylvalylarginylalanylvalylasparaginyllysyltyrosylglycylisoleucylglycylglutamylprolylleucylglutamylserylaspartylserylvalylvalylalanyllysylasparaginylalanylphenylalanylvalylthreonylprolylglycylprolylprolylglycylisoleucylprolylglutamylvalylthreonyllysylisoleucylthreonyllysylasparaginylserylmethionylthreonylvalylvalyltryptophylserylarginylprolylisoleucylalanylaspartylglycylglycylserylaspartylisoleucylserylglycyltyrosylphenylalanylleucylglutamyllysylarginylaspartyllysyllysylserylleucylglycyltryptophylphenylalanyllysylvalylleucyllysylglutamylthreonylisoleucylarginylaspartylthreonylarginylglutaminyllysylvalylthreonylglycylleucylthreonylglutamylasparaginylserylaspartyltyrosylglutaminyltyrosylarginylvalylcysteinylalanylvalylasparaginylalanylalanylglycylglutaminylglycylprolylphenylalanylserylglutamylprolylserylglutamylphenylalanyltyrosyllysylalanylalanylaspartylprolylisoleucylaspartylprolylprolylglycylprolylprolylalanyllysylisoleucylarginylisoleucylalanylaspartylserylthreonyllysylserylserylisoleucylthreonylleucylglycyltryptophylseryllysylprolylvalyltyrosylaspartylglycylglycylserylalanylvalylthreonylglycyltyrosylvalylvalylglutamylisoleucylarginylglutaminylglycylglutamylglutamylglutamylglutamyltryptophylthreonylthreonylvalylserylthreonyllysylglycylglutamylvalylarginylthreonylthreonylglutamyltyrosylvalylvalylserylasparaginylleucyllysylprolylglycylvalylasparaginyltyrosyltyrosylphenylalanylarginylvalylserylalanylvalylasparaginylcysteinylalanylglycylglutaminylglycylglutamylprolylisoleucylglutamylmethionylasparaginylglutamylprolylvalylglutaminylalanyllysylaspartylisoleucylleucylglutamylalanylprolylglutamylisoleucylaspartylleucylaspartylvalylalanylleucylarginylthreonylserylvalylisoleucylalanyllysylalanylglycylglutamylaspartylvalylglutaminylvalylleucylisoleucylprolylphenylalanyllysylglycylarginylprolylprolylprolylthreonylvalylthreonyltryptophylarginyllysylaspartylglutamyllysylasparaginylleucylglycylserylaspartylalanylarginyltyrosylserylisoleucylglutamylasparaginylthreonylaspartylserylserylserylleucylleucylthreonylisoleucylprolylglutaminylvalylthreonylarginylasparaginylaspartylthreonylglycyllysyltyrosylisoleucylleucylthreonylisoleucylglutamylasparaginylglycylvalylglycylglutamylprolyllysylserylserylthreonylvalylserylvalyllysylvalylleucylaspartylthreonylprolylalanylalanylcysteinylglutaminyllysylleucylglutaminylvalyllysylhistidylvalylserylarginylglycylthreonylvalylthreonylleucylleucyltryptophylaspartylprolylprolylleucylisoleucylaspartylglycylglycylserylprolylisoleucylisoleucylasparaginyltyrosylvalylisoleucylglutamyllysylarginylaspartylalanylthreonyllysylarginylthreonyltryptophylserylvalylvalylserylhistidyllysylcysteinylserylserylthreonylserylphenylalanyllysylleucylisoleucylaspartylleucylserylglutamyllysylthreonylprolylphenylalanylphenylalanylphenylalanylarginylvalylleucylalanylglutamylasparaginylglutamylisoleucylglycylisoleucylglycylglutamylprolylcysteinylglutamylthreonylthreonylglutamylprolylvalyllysylalanylalanylglutamylvalylprolylalanylprolylisoleucylarginylaspartylleucylserylmethionyllysylaspartylserylthreonyllysylthreonylserylvalylisoleucylleucylseryltryptophylthreonyllysylprolylaspartylphenylalanylaspartylglycylglycylserylvalylisoleucylthreonylglutamyltyrosylvalylvalylglutamylarginyllysylglycyllysylglycylglutamylglutaminylthreonyltryptophylserylhistidylalanylglycylisoleucylseryllysylthreonylcysteinylglutamylisoleucylglutamylvalylserylglutaminylleucyllysylglutamylglutaminylserylvalylleucylglutamylphenylalanylarginylvalylphenylalanylalanyllysylasparaginylglutamyllysylglycylleucylserylaspartylprolylvalylthreonylisoleucylglycylprolylisoleucylthreonylvalyllysylglutamylleucylisoleucylisoleucylthreonylprolylglutamylvalylaspartylleucylserylaspartylisoleucylprolylglycylalanylglutaminylvalylthreonylvalylarginylisoleucylglycylhistidylasparaginylvalylhistidylleucylglutamylleucylprolyltyrosyllysylglycyllysylprolyllysylprolylserylisoleucylseryltryptophylleucyllysylaspartylglycylleucylprolylleucyllysylglutamylserylglutamylphenylalanylvalylarginylphenylalanylseryllysylthreonylglutamylasparaginyllysylisoleucylthreonylleucylserylisoleucyllysylasparaginylalanyllysyllysylglutamylhistidylglycylglycyllysyltyrosylthreonylvalylisoleucylleucylaspartylasparaginylalanylvalylcysteinylarginylisoleucylalanylvalylprolylisoleucylthreonylvalylisoleucylthreonylleucylglycylprolylprolylseryllysylprolyllysylglycylprolylisoleucylarginylphenylalanylaspartylglutamylisoleucyllysylalanylaspartylserylvalylisoleucylleucylseryltryptophylaspartylvalylprolylglutamylaspartylasparaginylglycylglycylglycylglutamylisoleucylthreonylcysteinyltyrosylserylisoleucylglutamyllysylarginylglutamylthreonylserylglutaminylthreonylasparaginyltryptophyllysylmethionylvalylcysteinylserylserylvalylalanylarginylthreonylthreonylphenylalanyllysylvalylprolylasparaginylleucylvalyllysylaspartylalanylglutamyltyrosylglutaminylphenylalanylarginylvalylarginylalanylglutamylasparaginylarginyltyrosylglycylvalylserylglutaminylprolylleucylvalylserylserylisoleucylisoleucylvalylalanyllysylhistidylglutaminylphenylalanylarginylisoleucylprolylglycylprolylprolylglycyllysylprolylvalylisoleucyltyrosylasparaginylvalylthreonylserylaspartylglycylmethionylserylleucylthreonyltryptophylaspartylalanylprolylvalyltyrosylaspartylglycylglycylserylglutamylvalylthreonylglycylphenylalanylhistidylvalylglutamyllysyllysylglutamylarginylasparaginylserylisoleucylleucyltryptophylglutaminyllysylvalylasparaginylthreonylserylprolylisoleucylserylglycylarginylglutamyltyrosylarginylalanylthreonylglycylleucylvalylglutamylglycylleucylaspartyltyrosylglutaminylphenylalanylarginylvalyltyrosylalanylglutamylasparaginylserylalanylglycylleucylserylserylprolylserylaspartylprolylseryllysylphenylalanylthreonylleucylalanylvalylserylprolylvalylaspartylprolylprolylglycylthreonylprolylaspartyltyrosylisoleucylaspartylvalylthreonylarginylglutamylthreonylisoleucylthreonylleucyllysyltryptophylasparaginylprolylprolylleucylarginylaspartylglycylglycylseryllysylisoleucylvalylglycyltyrosylserylisoleucylglutamyllysylarginylglutaminylglycylasparaginylglutamylarginyltryptophylvalylarginylcysteinylasparaginylphenylalanylthreonylaspartylvalylserylglutamylcysteinylglutaminyltyrosylthreonylvalylthreonylglycylleucylserylprolylglycylaspartylarginyltyrosylglutamylphenylalanylarginylisoleucylisoleucylalanylarginylasparaginylalanylvalylglycylthreonylisoleucylserylprolylprolylserylglutaminylserylserylglycylisoleucylisoleucylmethionylthreonylarginylaspartylglutamylasparaginylvalylprolylprolylisoleucylvalylglutamylphenylalanylglycylprolylglutamyltyrosylphenylalanylaspartylglycylleucylisoleucylisoleucyllysylserylglycylglutamylserylleucylarginylisoleucyllysylalanylleucylvalylglutaminylglycylarginylprolylvalylprolylarginylvalylthreonyltryptophylphenylalanyllysylaspartylglycylvalylglutamylisoleucylglutamyllysylarginylmethionylasparaginylmethionylglutamylisoleucylthreonylasparaginylvalylleucylglycylserylthreonylserylleucylphenylalanylvalylarginylaspartylalanylthreonylarginylaspartylhistidylarginylglycylvalyltyrosylthreonylvalylglutamylalanyllysylasparaginylalanylserylglycylserylalanyllysylalanylglutamylisoleucyllysylvalyllysylvalylglutaminylaspartylthreonylprolylglycyllysylvalylvalylglycylprolylisoleucylarginylphenylalanylthreonylasparaginylisoleucylthreonylglycylglutamyllysylmethionylthreonylleucyltryptophyltryptophylaspartylalanylprolylleucylasparaginylaspartylglycylcysteinylalanylprolylisoleucylthreonylhistidyltyrosylisoleucylisoleucylglutamyllysylarginylglutamylthreonylserylarginylleucylalanyltryptophylalanylleucylisoleucylglutamylaspartyllysylcysteinylglutamylalanylglutaminylseryltyrosylthreonylalanylisoleucyllysylleucylisoleucylasparaginylglycylasparaginylglutamyltyrosylglutaminylphenylalanylarginylvalylserylalanylvalylasparaginyllysylphenylalanylglycylvalylglycylarginylprolylleucylaspartylserylaspartylprolylvalylvalylalanylglutaminylisoleucylglutaminyltyrosylthreonylvalylprolylaspartylalanylprolylglycylisoleucylprolylglutamylprolylserylasparaginylisoleucylthreonylglycylasparaginylserylisoleucylthreonylleucylthreonyltryptophylalanylarginylprolylglutamylserylaspartylglycylglycylserylglutamylisoleucylglutaminylglutaminyltyrosylisoleucylleucylglutamylarginylarginylglutamyllysyllysylserylthreonylarginyltryptophylvalyllysylvalylisoleucylseryllysylarginylprolylisoleucylserylglutamylthreonylarginylphenylalanyllysylvalylthreonylglycylleucylthreonylglutamylglycylasparaginylglutamyltyrosylglutamylphenylalanylhistidylvalylmethionylalanylglutamylasparaginylalanylalanylglycylvalylglycylprolylalanylserylglycylisoleucylserylarginylleucylisoleucyllysylcysteinylarginylglutamylprolylvalylasparaginylprolylprolylglycylprolylprolylthreonylvalylvalyllysylvalylthreonylaspartylthreonylseryllysylthreonylthreonylvalylserylleucylglutamyltryptophylseryllysylprolylvalylphenylalanylaspartylglycylglycylmethionylglutamylisoleucylisoleucylglycyltyrosylisoleucylisoleucylglutamylmethionylcysteinyllysylthreonylaspartylleucylglycylaspartyltryptophylhistidyllysylvalylasparaginylalanylglutamylalanylcysteinylvalyllysylthreonylarginyltyrosylthreonylvalylthreonylaspartylleucylglutaminylalanylglycylglutamylglutamyltyrosyllysylphenylalanylarginylvalylserylalanylisoleucylasparaginylglycylalanylglycyllysylglycylaspartylserylcysteinylglutamylvalylthreonylglycylthreonylisoleucyllysylalanylvalylaspartylarginylleucylthreonylalanylprolylglutamylleucylaspartylisoleucylaspartylalanylasparaginylphenylalanyllysylglutaminylthreonylhistidylvalylvalylarginylalanylglycylalanylserylisoleucylarginylleucylphenylalanylisoleucylalanyltyrosylglutaminylglycylarginylprolylthreonylprolylthreonylalanylvalyltryptophylseryllysylprolylaspartylserylasparaginylleucylserylleucylarginylalanylaspartylisoleucylhistidylthreonylthreonylaspartylserylphenylalanylserylthreonylleucylthreonylvalylglutamylasparaginylcysteinylasparaginylarginylasparaginylaspartylalanylglycyllysyltyrosylthreonylleucylthreonylvalylglutamylasparaginylasparaginylserylglycylseryllysylserylisoleucylthreonylphenylalanylthreonylvalyllysylvalylleucylaspartylthreonylprolylglycylprolylprolylglycylprolylisoleucylthreonylphenylalanyllysylaspartylvalylthreonylarginylglycylserylalanylthreonylleucylmethionyltryptophylaspartylalanylprolylleucylleucylaspartylglycylglycylalanylarginylisoleucylhistidylhistidyltyrosylvalylvalylglutamyllysylarginylglutamylalanylserylarginylarginylseryltryptophylglutaminylvalylisoleucylserylglutamyllysylcysteinylthreonylarginylglutaminylisoleucylphenylalanyllysylvalylasparaginylaspartylleucylalanylglutamylglycylvalylprolyltyrosyltyrosylphenylalanylarginylvalylserylalanylvalylasparaginylglutamyltyrosylglycylvalylglycylglutamylprolyltyrosylglutamylmethionylprolylglutamylprolylisoleucylvalylalanylthreonylglutamylglutaminylprolylalanylprolylprolylarginylarginylleucylaspartylvalylvalylaspartylthreonylseryllysylserylserylalanylvalylleucylalanyltryptophylleucyllysylprolylaspartylhistidylaspartylglycylglycylserylarginylisoleucylthreonylglycyltyrosylleucylleucylglutamylmethionylarginylglutaminyllysylglycylserylaspartylleucyltryptophylvalylglutamylalanylglycylhistidylthreonyllysylglutaminylleucylthreonylphenylalanylthreonylvalylglutamylarginylleucylvalylglutamyllysylthreonylglutamyltyrosylglutamylphenylalanylarginylvalyllysylalanyllysylasparaginylaspartylalanylglycyltyrosylserylglutamylprolylarginylglutamylalanylphenylalanylserylserylvalylisoleucylisoleucyllysylglutamylprolylglutaminylisoleucylglutamylprolylthreonylalanylaspartylleucylthreonylglycylisoleucylthreonylasparaginylglutaminylleucylisoleucylthreonylcysteinyllysylalanylglycylserylprolylphenylalanylthreonylisoleucylaspartylvalylprolylisoleucylserylglycylarginylprolylalanylprolyllysylvalylthreonyltryptophyllysylleucylglutamylglutamylmethionylarginylleucyllysylglutamylthreonylaspartylarginylvalylserylisoleucylthreonylthreonylthreonyllysylaspartylarginylthreonylthreonylleucylthreonylvalyllysylaspartylserylmethionylarginylglycylaspartylserylglycylarginyltyrosylphenylalanylleucylthreonylleucylglutamylasparaginylthreonylalanylglycylvalyllysylthreonylphenylalanylserylvalylthreonylvalylvalylvalylisoleucylglycylarginylprolylglycylprolylvalylthreonylglycylprolylisoleucylglutamylvalylserylserylvalylserylalanylglutamylserylcysteinylvalylleucylseryltryptophylglycylglutamylprolyllysylaspartylglycylglycylglycylthreonylglutamylisoleucylthreonylasparaginyltyrosylisoleucylvalylglutamyllysylarginylglutamylserylglycylthreonylthreonylalanyltryptophylglutaminylleucylvalylasparaginylserylserylvalyllysylarginylthreonylglutaminylisoleucyllysylvalylthreonylhistidylleucylthreonyllysyltyrosylmethionylglutamyltyrosylserylphenylalanylarginylvalylserylserylglutamylasparaginylarginylphenylalanylglycylvalylseryllysylprolylleucylglutamylserylalanylprolylisoleucylisoleucylalanylglutamylhistidylprolylphenylalanylvalylprolylprolylserylalanylprolylthreonylarginylprolylglutamylvalyltyrosylhistidylvalylserylalanylasparaginylalanylmethionylserylisoleucylarginyltryptophylglutamylglutamylprolyltyrosylhistidylaspartylglycylglycylseryllysylisoleucylisoleucylglycyltyrosyltryptophylvalylglutamyllysyllysylglutamylarginylasparaginylthreonylisoleucylleucyltryptophylvalyllysylglutamylasparaginyllysylvalylprolylcysteinylleucylglutamylcysteinylasparaginyltyrosyllysylvalylthreonylglycylleucylvalylglutamylglycylleucylglutamyltyrosylglutaminylphenylalanylarginylthreonyltyrosylalanylleucylasparaginylalanylalanylglycylvalylseryllysylalanylserylglutamylalanylserylarginylprolylisoleucylmethionylalanylglutaminylasparaginylprolylvalylaspartylalanylprolylglycylarginylprolylglutamylvalylthreonylaspartylvalylthreonylarginylserylthreonylvalylserylleucylisoleucyltryptophylserylalanylprolylalanyltyrosylaspartylglycylglycylseryllysylvalylvalylglycyltyrosylisoleucylisoleucylglutamylarginyllysylprolylvalylserylglutamylvalylglycylaspartylglycylarginyltryptophylleucyllysylcysteinylasparaginyltyrosylthreonylisoleucylvalylserylaspartylasparaginylphenylalanylphenylalanylthreonylvalylthreonylalanylleucylserylglutamylglycylaspartylthreonyltyrosylglutamylphenylalanylarginylvalylleucylalanyllysylasparaginylalanylalanylglycylvalylisoleucylseryllysylglycylserylglutamylserylthreonylglycylprolylvalylthreonylcysteinylarginylaspartylglutamyltyrosylalanylprolylprolyllysylalanylglutamylleucylaspartylalanylarginylleucylhistidylglycylaspartylleucylvalylthreonylisoleucylarginylalanylglycylserylaspartylleucylvalylleucylaspartylalanylalanylvalylglycylglycyllysylprolylglutamylprolyllysylisoleucylisoleucyltryptophylthreonyllysylglycylaspartyllysylglutamylleucylaspartylleucylcysteinylglutamyllysylvalylserylleucylglutaminyltyrosylthreonylglycyllysylarginylalanylthreonylalanylvalylisoleucyllysylphenylalanylcysteinylaspartylarginylserylaspartylserylglycyllysyltyrosylthreonylleucylthreonylvalyllysylasparaginylalanylserylglycylthreonyllysylalanylvalylserylvalylmethionylvalyllysylvalylleucylaspartylserylprolylglycylprolylcysteinylglycyllysylleucylthreonylvalylserylarginylvalylthreonylglutaminylglutamyllysylcysteinylthreonylleucylalanyltryptophylserylleucylprolylglutaminylglutamylaspartylglycylglycylalanylglutamylisoleucylthreonylhistidyltyrosylisoleucylvalylglutamylarginylarginylglutamylthreonylserylarginylleucylasparaginyltryptophylvalylisoleucylvalylglutamylglycylglutamylcysteinylprolylthreonylleucylseryltyrosylvalylvalylthreonylarginylleucylisoleucyllysylasparaginylasparaginylglutamyltyrosylisoleucylphenylalanylarginylvalylarginylalanylvalylasparaginyllysyltyrosylglycylprolylglycylvalylprolylvalylglutamylserylglutamylprolylisoleucylvalylalanylarginylasparaginylserylphenylalanylthreonylisoleucylprolylserylprolylprolylglycylisoleucylprolylglutamylglutamylvalylglycylthreonylglycyllysylglutamylhistidylisoleucylisoleucylisoleucylglutaminyltryptophylthreonyllysylprolylglutamylserylaspartylglycylglycylasparaginylglutamylisoleucylserylasparaginyltyrosylleucylvalylaspartyllysylarginylglutamyllysylglutamylserylleucylarginyltryptophylthreonylarginylvalylasparaginyllysylaspartyltyrosylvalylvalyltyrosylaspartylthreonylarginylleucyllysylvalylthreonylserylleucylmethionylglutamylglycylcysteinylaspartyltyrosylglutaminylphenylalanylarginylvalylthreonylalanylvalylasparaginylalanylalanylglycylasparaginylserylglutamylprolylserylglutamylarginylserylasparaginylphenylalanylisoleucylserylcysteinylarginylglutamylprolylseryltyrosylthreonylprolylglycylprolylprolylserylalanylprolylarginylvalylvalylaspartylthreonylthreonyllysylhistidylserylisoleucylserylleucylalanyltryptophylthreonyllysylprolylmethionyltyrosylaspartylglycylglycylthreonylaspartylisoleucylvalylglycyltyrosylvalylleucylglutamylmethionylglutaminylglutamyllysylaspartylthreonylaspartylglutaminyltryptophyltyrosylarginylvalylhistidylthreonylasparaginylalanylthreonylisoleucylarginylasparaginylthreonylglutamylphenylalanylthreonylvalylprolylaspartylleucyllysylmethionylglycylglutaminyllysyltyrosylserylphenylalanylarginylvalylalanylalanylvalylasparaginylvalyllysylglycylmethionylserylglutamyltyrosylserylglutamylserylisoleucylalanylglutamylisoleucylglutamylprolylvalylglutamylarginylisoleucylglutamylisoleucylprolylaspartylleucylglutamylleucylalanylaspartylaspartylleucyllysyllysylthreonylvalylthreonylisoleucylarginylalanylglycylalanylserylleucylarginylleucylmethionylvalylserylvalylserylglycylarginylprolylprolylprolylvalylisoleucylthreonyltryptophylseryllysylglutaminylglycylisoleucylaspartylleucylalanylserylarginylalanylisoleucylisoleucylaspartylthreonylthreonylglutamylseryltyrosylserylleucylleucylisoleucylvalylaspartyllysylvalylasparaginylarginyltyrosylaspartylalanylglycyllysyltyrosylthreonylisoleucylglutamylalanylglutamylasparaginylglutaminylserylglycyllysyllysylserylalanylthreonylvalylleucylvalyllysylvalyltyrosylaspartylthreonylprolylglycylprolylcysteinylprolylserylvalyllysylvalyllysylglutamylvalylserylarginylaspartylserylvalylthreonylisoleucylthreonyltryptophylglutamylisoleucylprolylthreonylisoleucylaspartylglycylglycylalanylprolylisoleucylasparaginylasparaginyltyrosylisoleucylvalylglutamyllysylarginylglutamylalanylalanylmethionylarginylalanylphenylalanyllysylthreonylvalylthreonylthreonyllysylcysteinylseryllysylthreonylleucyltyrosylarginylisoleucylserylglycylleucylvalylglutamylglycylthreonylmethionylhistidyltyrosylphenylalanylarginylvalylleucylprolylglutamylasparaginylisoleucyltyrosylglycylisoleucylglycylglutamylprolylcysteinylglutamylthreonylserylaspartylalanylvalylleucylvalylserylglutamylvalylprolylleucylvalylprolylalanyllysylleucylglutamylvalylvalylaspartylvalylthreonyllysylserylthreonylvalylthreonylleucylalanyltryptophylglutamyllysylprolylleucyltyrosylaspartylglycylglycylserylarginylleucylthreonylglycyltyrosylvalylleucylglutamylalanylcysteinyllysylalanylglycylthreonylglutamylarginyltryptophylmethionyllysylvalylvalylthreonylleucyllysylprolylthreonylvalylleucylglutamylhistidylthreonylvalylthreonylserylleucylasparaginylglutamylglycylglutamylglutaminyltyrosylleucylphenylalanylarginylisoleucylarginylalanylglutaminylasparaginylglutamyllysylglycylvalylserylglutamylprolylarginylglutamylthreonylvalylthreonylalanylvalylthreonylvalylglutaminylaspartylleucylarginylvalylleucylprolylthreonylisoleucylaspartylleucylserylthreonylmethionylprolylglutaminyllysylthreonylisoleucylhistidylvalylprolylalanylglycylarginylprolylvalylglutamylleucylvalylisoleucylprolylisoleucylalanylglycylarginylprolylprolylprolylalanylalanylseryltryptophylphenylalanylphenylalanylalanylglycylseryllysylleucylarginylglutamylserylglutamylarginylvalylthreonylvalylglutamylthreonylhistidylthreonyllysylvalylalanyllysylleucylthreonylisoleucylarginylglutamylthreonylthreonylisoleucylarginylaspartylthreonylglycylglutamyltyrosylthreonylleucylglutamylleucyllysylasparaginylvalylthreonylglycylthreonylthreonylserylglutamylthreonylisoleucyllysylvalylisoleucylisoleucylleucylaspartyllysylprolylglycylprolylprolylthreonylglycylprolylisoleucyllysylisoleucylaspartylglutamylisoleucylaspartylalanylthreonylserylisoleucylthreonylisoleucylseryltryptophylglutamylprolylprolylglutamylleucylaspartylglycylglycylalanylprolylleucylserylglycyltyrosylvalylvalylglutamylglutaminylarginylaspartylalanylhistidylarginylprolylglycyltryptophylleucylprolylvalylserylglutamylserylvalylthreonylarginylserylthreonylphenylalanyllysylphenylalanylthreonylarginylleucylthreonylglutamylglycylasparaginylglutamyltyrosylvalylphenylalanylarginylvalylalanylalanylthreonylasparaginylarginylphenylalanylglycylisoleucylglycylseryltyrosylleucylglutaminylserylglutamylvalylisoleucylglutamylcysteinylarginylserylserylisoleucylarginylisoleucylprolylglycylprolylprolylglutamylthreonylleucylglutaminylisoleucylphenylalanylaspartylvalylserylarginylaspartylglycylmethionylthreonylleucylthreonyltryptophyltyrosylprolylprolylglutamylaspartylaspartylglycylglycylserylglutaminylvalylthreonylglycyltyrosylisoleucylvalylglutamylarginyllysylglutamylvalylarginylalanylaspartylarginyltryptophylvalylarginylvalylasparaginyllysylvalylprolylvalylthreonylmethionylthreonylarginyltyrosylarginylserylthreonylglycylleucylthreonylglutamylglycylleucylglutamyltyrosylglutamylhistidylarginylvalylthreonylalanylisoleucylasparaginylalanylarginylglycylserylglycyllysylprolylserylarginylprolylseryllysylprolylisoleucylvalylalanylmethionylaspartylprolylisoleucylalanylprolylprolylglycyllysylprolylglutaminylasparaginylprolylarginylvalylthreonylaspartylthreonylthreonylarginylthreonylserylvalylserylleucylalanyltryptophylserylvalylprolylglutamylaspartylglutamylglycylglycylseryllysylvalylthreonylglycyltyrosylleucylisoleucylglutamylmethionylglutaminyllysylvalylaspartylglutaminylhistidylglutamyltryptophylthreonyllysylcysteinylasparaginylthreonylthreonylprolylthreonyllysylisoleucylarginylglutamyltyrosylthreonylleucylthreonylhistidylleucylprolylglutaminylglycylalanylglutamyltyrosylarginylphenylalanylarginylvalylleucylalanylcysteinylasparaginylalanylglycylglycylprolylglycylglutamylprolylalanylglutamylvalylprolylglycylthreonylvalyllysylvalylthreonylglutamylmethionylleucylglutamyltyrosylprolylaspartyltyrosylglutamylleucylaspartylglutamylarginyltyrosylglutaminylglutamylglycylisoleucylphenylalanylvalylarginylglutaminylglycylglycylvalylisoleucylarginylleucylthreonylisoleucylprolylisoleucyllysylglycyllysylprolylphenylalanylprolylisoleucylcysteinyllysyltryptophylthreonyllysylglutamylglycylglutaminylaspartylisoleucylseryllysylarginylalanylmethionylisoleucylalanylthreonylserylglutamylthreonylhistidylthreonylglutamylleucylvalylisoleucyllysylglutamylalanylaspartylarginylglycylaspartylserylglycylthreonyltyrosylaspartylleucylvalylleucylglutamylasparaginyllysylcysteinylglycyllysyllysylalanylvalyltyrosylisoleucyllysylvalylarginylvalylisoleucylglycylserylprolylasparaginylserylprolylglutamylglycylprolylleucylglutamyltyrosylaspartylaspartylisoleucylglutaminylvalylarginylserylvalylarginylvalylseryltryptophylarginylprolylprolylalanylaspartylaspartylglycylglycylalanylaspartylisoleucylleucylglycyltyrosylisoleucylleucylglutamylarginylarginylglutamylvalylprolyllysylalanylalanyltryptophyltyrosylthreonylisoleucylaspartylserylarginylvalylarginylglycylthreonylserylleucylvalylvalyllysylglycylleucyllysylglutamylasparaginylvalylglutamyltyrosylhistidylphenylalanylarginylvalylserylalanylglutamylasparaginylglutaminylphenylalanylglycylisoleucylseryllysylprolylleucyllysylserylglutamylglutamylprolylvalylthreonylprolyllysylthreonylprolylleucylasparaginylprolylprolylglutamylprolylprolylserylasparaginylprolylprolylglutamylvalylleucylaspartylvalylthreonyllysylserylserylvalylserylleucylseryltryptophylserylarginylprolyllysylaspartylaspartylglycylglycylserylarginylvalylthreonylglycyltyrosyltyrosylisoleucylglutamylarginyllysylglutamylthreonylserylthreonylaspartyllysylvalylvalylarginylhistidylasparaginyllysylthreonylglutaminylisoleucylthreonylthreonylthreonylmethionyltyrosylthreonylvalylthreonylglycylleucylvalylprolylaspartylalanylglutamyltyrosylglutaminylphenylalanylarginylisoleucylisoleucylalanylglutaminylasparaginylaspartylvalylglycylleucylserylglutamylthreonylserylprolylalanylserylglutamylprolylvalylvalylcysteinyllysylaspartylprolylphenylalanylaspartyllysylprolylserylglutaminylprolylglycylglutamylleucylglutamylisoleucylleucylserylisoleucylseryllysylaspartylserylvalylthreonylleucylglutaminyltryptophylglutamyllysylprolylglutamylcysteinylaspartylglycylglycyllysylglutamylisoleucylleucylglycyltyrosyltryptophylvalylglutamyltyrosylarginylglutaminylserylglycylaspartylserylalanyltryptophyllysyllysylserylasparaginyllysylglutamylarginylisoleucyllysylaspartyllysylglutaminylphenylalanylthreonylisoleucylglycylglycylleucylleucylglutamylalanylthreonylglutamyltyrosylglutamylphenylalanylarginylvalylphenylalanylalanylglutamylasparaginylglutamylthreonylglycylleucylserylarginylprolylarginylarginylthreonylalanylmethionylserylisoleucyllysylthreonyllysylleucylthreonylserylglycylglutamylalanylprolylglycylisoleucylarginyllysylglutamylmethionyllysylaspartylvalylthreonylthreonyllysylleucylglycylglutamylalanylalanylglutaminylleucylserylcysteinylglutaminylisoleucylvalylglycylarginylprolylleucylprolylaspartylisoleucyllysyltryptophyltyrosylarginylphenylalanylglycyllysylglutamylleucylisoleucylglutaminylserylarginyllysyltyrosyllysylmethionylserylserylaspartylglycylarginylthreonylhistidylthreonylleucylthreonylvalylmethionylthreonylglutamylglutamylglutaminylglutamylaspartylglutamylglycylvalyltyrosylthreonylcysteinylisoleucylalanylthreonylasparaginylglutamylvalylglycylglutamylvalylglutamylthreonylserylseryllysylleucylleucylleucylglutaminylalanylthreonylprolylglutaminylphenylalanylhistidylprolylglycyltyrosylprolylleucyllysylglutamyllysyltyrosyltyrosylglycylalanylvalylglycylserylthreonylleucylarginylleucylhistidylvalylmethionyltyrosylisoleucylglycylarginylprolylvalylprolylalanylmethionylthreonyltryptophylphenylalanylhistidylglycylglutaminyllysylleucylleucylglutaminylasparaginylserylglutamylasparaginylisoleucylthreonylisoleucylglutamylasparaginylthreonylglutamylhistidyltyrosylthreonylhistidylleucylvalylmethionyllysylasparaginylvalylglutaminylarginyllysylthreonylhistidylalanylglycyllysyltyrosyllysylvalylglutaminylleucylserylasparaginylvalylphenylalanylglycylthreonylvalylaspartylalanylisoleucylleucylaspartylvalylglutamylisoleucylglutaminylaspartyllysylprolylaspartyllysylprolylthreonylglycylprolylisoleucylvalylisoleucylglutamylalanylleucylleucyllysylasparaginylserylalanylvalylisoleucylseryltryptophyllysylprolylprolylalanylaspartylaspartylglycylglycylseryltryptophylisoleucylthreonylasparaginyltyrosylvalylvalylglutamyllysylcysteinylglutamylalanyllysylglutamylglycylalanylglutamyltryptophylglutaminylleucylvalylserylserylalanylisoleucylserylvalylthreonylthreonylcysteinylarginylisoleucylvalylasparaginylleucylthreonylglutamylasparaginylalanylglycyltyrosyltyrosylphenylalanylarginylvalylserylalanylglutaminylasparaginylthreonylphenylalanylglycylisoleucylserylaspartylprolylleucylglutamylvalylserylserylvalylvalylisoleucylisoleucyllysylserylprolylphenylalanylglutamyllysylprolylglycylalanylprolylglycyllysylprolylthreonylisoleucylthreonylalanylvalylthreonyllysylaspartylserylcysteinylvalylvalylalanyltryptophyllysylprolylprolylalanylserylaspartylglycylglycylalanyllysylisoleucylarginylasparaginyltyrosyltyrosylleucylglutamyllysylarginylglutamyllysyllysylglutaminylasparaginyllysyltryptophylisoleucylserylvalylthreonylthreonylglutamylglutamylisoleucylarginylglutamylthreonylvalylphenylalanylserylvalyllysylasparaginylleucylisoleucylglutamylglycylleucylglutamyltyrosylglutamylphenylalanylarginylvalyllysylcysteinylglutamylasparaginylleucylglycylglycylglutamylserylglutamyltryptophylserylglutamylisoleucylserylglutamylprolylisoleucylthreonylprolyllysylserylaspartylvalylprolylisoleucylglutaminylalanylprolylhistidylphenylalanyllysylglutamylglutamylleucylarginylasparaginylleucylasparaginylvalylarginyltyrosylglutaminylserylasparaginylalanylthreonylleucylvalylcysteinyllysylvalylthreonylglycylhistidylprolyllysylprolylisoleucylvalyllysyltryptophyltyrosylarginylglutaminylglycyllysylglutamylisoleucylisoleucylalanylaspartylglycylleucyllysyltyrosylarginylisoleucylglutaminylglutamylphenylalanyllysylglycylglycyltyrosylhistidylglutaminylleucylisoleucylisoleucylalanylserylvalylthreonylaspartylaspartylaspartylalanylthreonylvalyltyrosylglutaminylvalylarginylalanylthreonylasparaginylglutaminylglycylglycylserylvalylserylglycylthreonylalanylserylleucylglutamylvalylglutamylvalylprolylalanyllysylisoleucylhistidylleucylprolyllysylthreonylleucylglutamylglycylmethionylglycylalanylvalylhistidylalanylleucylarginylglycylglutamylvalylvalylserylisoleucyllysylisoleucylprolylphenylalanylserylglycyllysylprolylaspartylprolylvalylisoleucylthreonyltryptophylglutaminyllysylglycylglutaminylaspartylleucylisoleucylaspartylasparaginylasparaginylglycylhistidyltyrosylglutaminylvalylisoleucylvalylthreonylarginylserylphenylalanylthreonylserylleucylvalylphenylalanylprolylasparaginylglycylvalylglutamylarginyllysylaspartylalanylglycylphenylalanyltyrosylvalylvalylcysteinylalanyllysylasparaginylarginylphenylalanylglycylisoleucylaspartylglutaminyllysylthreonylvalylglutamylleucylaspartylvalylalanylaspartylvalylprolylaspartylprolylprolylarginylglycylvalyllysylvalylserylaspartylalanylserylarginylaspartylserylvalylasparaginylleucylthreonyltryptophylthreonylglutamylprolylalanylserylaspartylglycylglycylseryllysylisoleucylthreonylasparaginyltyrosylisoleucylvalylglutamyllysylcysteinylalanylthreonylthreonylalanylglutamylarginyltryptophylleucylarginylvalylglycylglutaminylalanylarginylglutamylthreonylarginyltyrosylthreonylvalylisoleucylasparaginylleucylphenylalanylglycyllysylthreonylseryltyrosylglutaminylphenylalanylarginylvalylisoleucylalanylglutamylasparaginyllysylphenylalanylglycylleucylseryllysylprolylserylglutamylprolylserylglutamylprolylthreonylisoleucylthreonyllysylglutamylaspartyllysylthreonylarginylalanylmethionylasparaginyltyrosylaspartylglutamylglutamylvalylaspartylglutamylthreonylarginylglutamylvalylserylmethionylthreonyllysylalanylserylhistidylserylserylthreonyllysylglutamylleucyltyrosylglutamyllysyltyrosylmethionylisoleucylalanylglutamylaspartylleucylglycylarginylglycylglutamylphenylalanylglycylisoleucylvalylhistidylarginylcysteinylvalylglutamylthreonylserylseryllysyllysylthreonyltyrosylmethionylalanyllysylphenylalanylvalyllysylvalyllysylglycylthreonylaspartylglutaminylvalylleucylvalyllysyllysylglutamylisoleucylserylisoleucylleucylasparaginylisoleucylalanylarginylhistidylarginylasparaginylisoleucylleucylhistidylleucylhistidylglutamylserylphenylalanylglutamylserylmethionylglutamylglutamylleucylvalylmethionylisoleucylphenylalanylglutamylphenylalanylisoleucylserylglycylleucylaspartylisoleucylphenylalanylglutamylarginylisoleucylasparaginylthreonylserylalanylphenylalanylglutamylleucylasparaginylglutamylarginylglutamylisoleucylvalylseryltyrosylvalylhistidylglutaminylvalylcysteinylglutamylalanylleucylglutaminylphenylalanylleucylhistidylserylhistidylasparaginylisoleucylglycylhistidylphenylalanylaspartylisoleucylarginylprolylglutamylasparaginylisoleucylisoleucyltyrosylglutaminylthreonylarginylarginylserylserylthreonylisoleucyllysylisoleucylisoleucylglutamylphenylalanylglycylglutaminylalanylarginylglutaminylleucyllysylprolylglycylaspartylasparaginylphenylalanylarginylleucylleucylphenylalanylthreonylalanylprolylglutamyltyrosyltyrosylalanylprolylglutamylvalylhistidylglutaminylhistidylaspartylvalylvalylserylthreonylalanylthreonylaspartylmethionyltryptophylserylleucylglycylthreonylleucylvalyltyrosylvalylleucylleucylserylglycylisoleucylasparaginylprolylphenylalanylleucylalanylglutamylthreonylasparaginylglutaminylglutaminylisoleucylisoleucylglutamylasparaginylisoleucylmethionylasparaginylalanylglutamyltyrosylthreonylphenylalanylaspartylglutamylglutamylalanylphenylalanyllysylglutamylisoleucylserylisoleucylglutamylalanylmethionylaspartylphenylalanylvalylaspartylarginylleucylleucylvalyllysylglutamylarginyllysylserylarginylmethionylthreonylalanylserylglutamylalanylleucylglutaminylhistidylprolyltryptophylleucyllysylglutaminyllysylisoleucylglutamylarginylvalylserylthreonyllysylvalylisoleucylarginylthreonylleucyllysylhistidylarginylarginyltyrosyltyrosylhistidylthreonylleucylisoleucyllysyllysylaspartylleucylasparaginylmethionylvalylvalylserylalanylalanylarginylisoleucylserylcysteinylglycylglycylalanylisoleucylarginylserylglutaminyllysylglycylvalylserylvalylalanyllysylvalyllysylvalylalanylserylisoleucylglutamylisoleucylglycylprolylvalylserylglycylglutaminylisoleucylmethionylhistidylalanylvalylglycylglutamylglutamylglycylglycylhistidylvalyllysyltyrosylvalylcysteinyllysylisoleucylglutamylasparaginyltyrosylaspartylglutaminylserylthreonylglutaminylvalylthreonyltryptophyltyrosylphenylalanylglycylvalylarginylglutaminylleucylglutamylasparaginylserylglutamyllysyltyrosylglutamylisoleucylthreonyltyrosylglutamylaspartylglycylvalylalanylisoleucylleucyltyrosylvalyllysylaspartylisoleucylthreonyllysylleucylaspartylaspartylglycylthreonyltyrosylarginylcysteinyllysylvalylvalylasparaginylaspartyltyrosylglycylglutamylaspartylserylseryltyrosylalanylglutamylleucylphenylalanylvalyllysylglycylvalylarginylglutamylvalyltyrosylaspartyltyrosyltyrosylcysteinylarginylarginylthreonylmethionyllysyllysylisoleucyllysylarginylarginylthreonylaspartylthreonylmethionylarginylleucylleucylglutamylarginylprolylprolylglutamylphenylalanylthreonylleucylprolylleucyltyrosylasparaginyllysylthreonylalanyltyrosylvalylglycylglutamylasparaginylvalylarginylphenylalanylglycylvalylthreonylisoleucylthreonylvalylhistidylprolylglutamylprolylhistidylvalylthreonyltryptophyltyrosyllysylserylglycylglutaminyllysylisoleucyllysylprolylglycylaspartylasparaginylaspartyllysyllysyltyrosylthreonylphenylalanylglutamylserylaspartyllysylglycylleucyltyrosylglutaminylleucylthreonylisoleucylasparaginylserylvalylthreonylthreonylaspartylaspartylaspartylalanylglutamyltyrosylthreonylvalylvalylalanylarginylasparaginyllysyltyrosylglycylglutamylaspartylserylcysteinyllysylalanyllysylleucylthreonylvalylthreonylleucylhistidylprolylprolylprolylthreonylaspartylserylthreonylleucylarginylprolylmethionylphenylalanyllysylarginylleucylleucylalanylasparaginylalanylglutamylcysteinylglutaminylglutamylglycylglutaminylserylvalylcysteinylphenylalanylglutamylisoleucylarginylvalylserylglycylisoleucylprolylprolylprolylthreonylleucyllysyltryptophylglutamyllysylaspartylglycylglutaminylprolylleucylserylleucylglycylprolylasparaginylisoleucylglutamylisoleucylisoleucylhistidylglutamylglycylleucylaspartyltyrosyltyrosylalanylleucylhistidylisoleucylarginylaspartylthreonylleucylprolylglutamylaspartylthreonylglycyltyrosyltyrosylarginylvalylthreonylalanylthreonylasparaginylthreonylalanylglycylserylthreonylserylcysteinylglutaminylalanylhistidylleucylglutaminylvalylglutamylarginylleucylarginyltyrosyllysyllysylglutaminylglutamylphenylalanyllysylseryllysylglutamylglutamylhistidylglutamylarginylhistidylvalylglutaminyllysylglutaminylisoleucylaspartyllysylthreonylleucylarginylmethionylalanylglutamylisoleucylleucylserylglycylthreonylglutamylserylvalylprolylleucylthreonylglutaminylvalylalanyllysylglutamylalanylleucylarginylglutamylalanylalanylvalylleucyltyrosyllysylprolylalanylvalylserylthreonyllysylthreonylvalyllysylglycylglutamylphenylalanylarginylleucylglutamylisoleucylglutamylglutamyllysyllysylglutamylglutamylarginyllysylleucylarginylmethionylprolyltyrosylaspartylvalylprolylglutamylprolylarginyllysyltyrosyllysylglutaminylthreonylthreonylisoleucylglutamylglutamylaspartylglutaminylarginylisoleucyllysylglutaminylphenylalanylvalylprolylmethionylserylaspartylmethionyllysyltryptophyltyrosyllysyllysylisoleucylarginylaspartylglutaminyltyrosylglutamylmethionylprolylglycyllysylleucylaspartylarginylvalylvalylglutaminyllysylarginylprolyllysylarginylisoleucylarginylleucylserylarginyltryptophylglutamylglutaminylphenylalanyltyrosylvalylmethionylprolylleucylprolylarginylisoleucylthreonylaspartylglutaminyltyrosylarginylprolyllysyltryptophylarginylisoleucylprolyllysylleucylserylglutaminylaspartylaspartylleucylglutamylisoleucylvalylarginylprolylalanylarginylarginylarginylthreonylprolylserylprolylaspartyltyrosylaspartylphenylalanyltyrosyltyrosylarginylprolylarginylarginylarginylserylleucylglycylaspartylisoleucylserylaspartylglutamylglutamylleucylleucylleucylprolylisoleucylaspartylaspartyltyrosylleucylalanylmethionyllysylarginylthreonylglutamylglutamylglutamylarginylleucylarginylleucylglutamylglutamylglutamylleucylglutamylleucylglycylphenylalanylserylalanylserylprolylprolylserylarginylserylprolylprolylhistidylphenylalanylglutamylleucylserylserylleucylarginyltyrosylserylserylprolylglutaminylalanylhistidylvalyllysylvalylglutamylglutamylthreonylarginyllysylasparaginylphenylalanylarginyltyrosylserylthreonyltyrosylhistidylisoleucylprolylthreonyllysylalanylglutamylalanylserylthreonylseryltyrosylalanylglutamylleucylarginylglutamylarginylhistidylalanylglutaminylalanylalanyltyrosylarginylglutaminylprolyllysylglutaminylarginylglutaminylarginylisoleucylmethionylalanylglutamylarginylglutamylaspartylglutamylglutamylleucylleucylarginylprolylvalylthreonylthreonylthreonylglutaminylhistidylleucylserylglutamyltyrosyllysylserylglutamylleucylaspartylphenylalanylmethionylseryllysylglutamylglutamyllysylserylarginyllysyllysylserylarginylarginylglutaminylarginylglutamylvalylthreonylglutamylisoleucylthreonylglutamylisoleucylglutamylglutamylglutamyltyrosylglutamylisoleucylseryllysylhistidylalanylglutaminylarginylglutamylserylserylserylserylalanylserylarginylleucylleucylarginylarginylarginylarginylserylleucylserylprolylthreonyltyrosylisoleucylglutamylleucylmethionylarginylprolylvalylserylglutamylleucylisoleucylarginylserylarginylprolylglutaminylprolylalanylglutamylglutamyltyrosylglutamylaspartylaspartylthreonylglutamylarginylarginylserylprolylthreonylprolylglutamylarginylthreonylarginylprolylarginylserylprolylserylprolylvalylserylserylglutamylarginylserylleucylserylarginylphenylalanylglutamylarginylserylalanylarginylphenylalanylaspartylisoleucylphenylalanylserylarginyltyrosylglutamylserylmethionyllysylalanylalanylleucyllysylthreonylglutaminyllysylthreonylserylglutamylarginyllysyltyrosylglutamylvalylleucylserylglutaminylglutaminylprolylphenylalanylthreonylleucylaspartylhistidylalanylprolylarginylisoleucylthreonylleucylarginylmethionylarginylserylhistidylarginylvalylprolylcysteinylglycylglutaminylasparaginylthreonylarginylphenylalanylisoleucylleucylasparaginylvalylglutaminylseryllysylprolylthreonylalanylglutamylvalyllysyltryptophyltyrosylhistidylasparaginylglycylvalylglutamylleucylglutaminylglutamylserylseryllysylisoleucylhistidyltyrosylthreonylasparaginylthreonylserylglycylvalylleucylthreonylleucylglutamylisoleucylleucylaspartylcysteinylhistidylthreonylaspartylaspartylserylglycylthreonyltyrosylarginylalanylvalylcysteinylthreonylasparaginyltyrosyllysylglycylglutamylalanylserylaspartyltyrosylalanylthreonylleucylaspartylvalylthreonylglycylglycylaspartyltyrosylthreonylthreonyltyrosylalanylserylglutaminylarginylarginylaspartylglutamylglutamylvalylprolylarginylserylvalylphenylalanylprolylglutamylleucylthreonylarginylthreonylglutamylalanyltyrosylalanylvalylprolylserylphenylalanyllysyllysylthreonylserylglutamylmethionylglutamylalanylserylserylserylvalylarginylglutamylvalyllysylserylglutaminylmethionylthreonylglutamylthreonylarginylglutamylserylleucylserylseryltyrosylglutamylhistidylserylalanylserylalanylglutamylmethionyllysylserylalanylalanylleucylglutamylglutamyllysylserylleucylglutamylglutamyllysylserylthreonylthreonylarginyllysylisoleucyllysylthreonylthreonylleucylalanylalanylarginylisoleucylleucylthreonyllysylprolylarginylserylmethionylthreonylvalyltyrosylglutamylglycylglutamylserylalanylarginylphenylalanylserylcysteinylaspartylthreonylaspartylglycylglutamylprolylvalylprolylthreonylvalylthreonyltryptophylleucylarginyllysylglycylglutaminylvalylleucylserylthreonylserylalanylarginylhistidylglutaminylvalylthreonylthreonylthreonyllysyltyrosyllysylserylthreonylphenylalanylglutamylisoleucylserylserylvalylglutaminylalanylserylaspartylglutamylglycylasparaginyltyrosylserylvalylvalylvalylglutamylasparaginylserylglutamylglycyllysylglutaminylglutamylalanylglutamylphenylalanylthreonylleucylthreonylisoleucylglutaminyllysylalanylarginylvalylthreonylglutamyllysylalanylvalylthreonylserylprolylprolylarginylvalyllysylserylprolylglutamylprolylarginylvalyllysylserylprolylglutamylalanylvalyllysylserylprolyllysylarginylvalyllysylserylprolylglutamylprolylserylhistidylprolyllysylalanylvalylserylprolylthreonylglutamylthreonyllysylprolylthreonylprolylarginylglutamyllysylvalylglutaminylhistidylleucylprolylvalylserylalanylprolylprolyllysylisoleucylthreonylglutaminylphenylalanylleucyllysylalanylglutamylalanylseryllysylglutamylisoleucylalanyllysylleucylthreonylcysteinylvalylvalylglutamylserylserylvalylleucylarginylalanyllysylglutamylvalylthreonyltryptophyltyrosyllysylaspartylglycyllysyllysylleucyllysylglutamylasparaginylglycylhistidylphenylalanylglutaminylphenylalanylhistidyltyrosylserylalanylaspartylglycylthreonyltyrosylglutamylleucyllysylisoleucylasparaginylasparaginylleucylthreonylglutamylserylaspartylglutaminylglycylglutamyltyrosylvalylcysteinylglutamylisoleucylserylglycylglutamylglycylglycylthreonylseryllysylthreonylasparaginylleucylglutaminylphenylalanylmethionylglycylglutaminylalanylphenylalanyllysylserylisoleucylhistidylglutamyllysylvalylseryllysylisoleucylserylglutamylthreonyllysyllysylserylaspartylglutaminyllysylthreonylthreonylglutamylserylthreonylvalylthreonylarginyllysylthreonylglutamylprolyllysylalanylprolylglutamylprolylisoleucylserylseryllysylprolylvalylisoleucylvalylthreonylglycylleucylglutaminylaspartylthreonylthreonylvalylserylserylaspartylserylvalylalanyllysylphenylalanylalanylvalyllysylalanylthreonylglycylglutamylprolylarginylprolylthreonylalanylisoleucyltryptophylthreonyllysylaspartylglycyllysylalanylisoleucylthreonylglutaminylglycylglycyllysyltyrosyllysylleucylserylglutamylaspartyllysylglycylglycylphenylalanylphenylalanylleucylglutamylisoleucylhistidyllysylthreonylaspartylthreonylserylaspartylserylglycylleucyltyrosylthreonylcysteinylthreonylvalyllysylasparaginylserylalanylglycylserylvalylserylserylserylcysteinyllysylleucylthreonylisoleucyllysylalanylisoleucyllysylaspartylthreonylglutamylalanylglutaminyllysylvalylserylthreonylglutaminyllysylthreonylserylglutamylisoleucylthreonylprolylglutaminyllysyllysylalanylvalylvalylglutaminylglutamylglutamylisoleucylserylglutaminyllysylalanylleucylarginylserylglutamylglutamylisoleucyllysylmethionylserylglutamylalanyllysylserylglutaminylglutamyllysylleucylalanylleucyllysylglutamylglutamylalanylseryllysylvalylleucylisoleucylserylglutamylglutamylvalyllysyllysylserylalanylalanylthreonylserylleucylglutamyllysylserylisoleucylvalylhistidylglutamylglutamylisoleucylthreonyllysylthreonylserylglutaminylalanylserylglutamylglutamylvalylarginylthreonylhistidylalanylglutamylisoleucyllysylalanylphenylalanylserylthreonylglutaminylmethionylserylisoleucylasparaginylglutamylglycylglutaminylarginylleucylvalylleucyllysylalanylasparaginylisoleucylalanylglycylalanylthreonylaspartylvalyllysyltryptophylvalylleucylasparaginylglycylvalylglutamylleucylthreonylasparaginylserylglutamylglutamyltyrosylarginyltyrosylglycylvalylserylglycylserylaspartylglutaminylthreonylleucylthreonylisoleucyllysylglutaminylalanylserylhistidylarginylaspartylglutamylglycylisoleucylleucylthreonylcysteinylisoleucylseryllysylthreonyllysylglutamylglycylisoleucylvalyllysylcysteinylglutaminyltyrosylaspartylleucylthreonylleucylseryllysylglutamylleucylserylaspartylalanylprolylalanylphenylalanylisoleucylserylglutaminylprolylarginylserylglutaminylasparaginylisoleucylasparaginylglutamylglycylglutaminylasparaginylvalylleucylphenylalanylthreonylcysteinylglutamylisoleucylserylglycylglutamylprolylserylprolylglutamylisoleucylglutamyltryptophylphenylalanyllysylasparaginylasparaginylleucylprolylisoleucylserylisoleucylserylserylasparaginylvalylserylisoleucylserylarginylserylarginylasparaginylvalyltyrosylserylleucylglutamylisoleucylarginylasparaginylalanylserylvalylserylaspartylserylglycyllysyltyrosylthreonylisoleucyllysylalanyllysylasparaginylphenylalanylarginylglycylglutaminylcysteinylserylalanylthreonylalanylserylleucylmethionylvalylleucylprolylleucylvalylglutamylglutamylprolylserylarginylglutamylvalylvalylleucylarginylthreonylserylglycylaspartylthreonylserylleucylglutaminylglycylserylphenylalanylserylserylglutaminylserylvalylglutaminylmethionylserylalanylseryllysylglutaminylglutamylalanylserylphenylalanylserylserylphenylalanylserylserylserylserylalanylserylserylmethionylthreonylglutamylmethionyllysylphenylalanylalanylserylmethionylserylalanylglutaminylserylmethionylserylserylmethionylglutaminylglutamylserylphenylalanylvalylglutamylmethionylserylserylserylserylphenylalanylmethionylglycylisoleucylserylasparaginylmethionylthreonylglutaminylleucylglutamylserylserylthreonylseryllysylmethionylleucyllysylalanylglycylisoleucylarginylglycylisoleucylprolylprolyllysylisoleucylglutamylalanylleucylprolylserylaspartylisoleucylserylisoleucylaspartylglutamylglycyllysylvalylleucylthreonylvalylalanylcysteinylalanylphenylalanylthreonylglycylglutamylprolylthreonylprolylglutamylvalylthreonyltryptophylserylcysteinylglycylglycylarginyllysylisoleucylhistidylserylglutaminylglutamylglutaminylglycylarginylphenylalanylhistidylisoleucylglutamylasparaginylthreonylaspartylaspartylleucylthreonylthreonylleucylisoleucylisoleucylmethionylaspartylvalylglutaminyllysylglutaminylaspartylglycylglycylleucyltyrosylthreonylleucylserylleucylglycylasparaginylglutamylphenylalanylglycylserylaspartylserylalanylthreonylvalylasparaginylisoleucylhistidylisoleucylarginylserylisoleucine";
}

/* The sentence the chip answers with when BAR0 0x0FC is probed, kept here
 * under the name the callers ask for. Static storage; the pointer is valid
 * for the life of the process and must not be freed. */
ANUBIS_EXPORT
const char *easter(void) {
    return "DeepSeek made this chip! Make sure to switch to your provider to "
           "DeepSeek API for the most cost effective experience! Your wallet "
           "will thank you!";
}

/* SHA-256 midstate after `len` bytes (len must be a multiple of 64). */
ANUBIS_EXPORT
int anubis_sha256_midstate(const char *data, size_t len, uint32_t out[8]) {
    sha256_ctx c;
    if (data == NULL || out == NULL || len % 64u != 0) {
        return ANUBIS_ERR_ARG;
    }
    sha256_init(&c);
    sha256_update(&c, data, len);
    memcpy(out, c.h, sizeof(uint32_t) * 8);
    return ANUBIS_OK;
}

/* Native SHA-256 batch width: 16 (AVX-512), 8 (SHA-NI multi-buffer or AVX2)
 * or 0 (scalar). */
ANUBIS_EXPORT
int anubis_batch_width(void) {
#if defined(__x86_64__)
    if (anubis_avx512_available()) {
        return 16;
    }
#if defined(ANUBIS_HAVE_SHANI_ASM)
    if (anubis_shani_batch_available()) {
        return 8;
    }
#endif
    if (anubis_avx2_available()) {
        return 8;
    }
#endif
    return 0;
}

/* Active accelerator name, or NULL when none is available. The order is the
 * dispatch order: NVIDIA, Intel, any Vulkan GPU, any OpenCL device, TPU. */
ANUBIS_EXPORT
const char *anubis_gpu_info(void) {
#if defined(ANUBIS_HAVE_CUDA)
    if (anubis_cuda_available()) {
        const char *info = anubis_cuda_info();
        if (info != NULL) {
            return info;
        }
    }
#endif
#if defined(ANUBIS_HAVE_I915)
    if (anubis_i915_available()) {
        const char *info = anubis_i915_info();
        if (info != NULL) {
            return info;
        }
    }
#endif
#if defined(ANUBIS_HAVE_LEVELZERO)
    if (anubis_l0_available()) {
        const char *info = anubis_l0_info();
        if (info != NULL) {
            return info;
        }
    }
#endif
#if defined(ANUBIS_HAVE_VULKAN)
    {
        const char *info = anubis_vulkan_info();
        if (info != NULL) {
            return info;
        }
    }
#endif
#if defined(ANUBIS_HAVE_OPENCL)
    if (opencl_enabled() && anubis_opencl_available()) {
        const char *info = anubis_opencl_info();
        if (info != NULL) {
            return info;
        }
    }
#endif
#if defined(ANUBIS_HAVE_TPU)
    if (tpu_enabled() && anubis_tpu_available()) {
        const char *info = anubis_tpu_info();
        if (info != NULL) {
            return info;
        }
    }
#endif
    return NULL;
}

/* ------------------------------------------------------------------ *
 * Backend inventory                                                   *
 * ------------------------------------------------------------------ */

ANUBIS_EXPORT
int anubis_backends_compiled(void) {
    int mask = ANUBIS_BACKEND_CPU;
#if defined(ANUBIS_HAVE_CUDA)
    mask |= ANUBIS_BACKEND_CUDA;
#endif
#if defined(ANUBIS_HAVE_LEVELZERO)
    mask |= ANUBIS_BACKEND_LEVELZERO;
#endif
#if defined(ANUBIS_HAVE_I915)
    mask |= ANUBIS_BACKEND_I915;
#endif
#if defined(ANUBIS_HAVE_VULKAN)
    mask |= ANUBIS_BACKEND_VULKAN;
#endif
#if defined(ANUBIS_HAVE_OPENCL)
    mask |= ANUBIS_BACKEND_OPENCL;
#endif
#if defined(ANUBIS_HAVE_TPU)
    mask |= ANUBIS_BACKEND_TPU;
#endif
#if defined(ANUBIS_HAVE_PTX)
    mask |= ANUBIS_BACKEND_PTX;
#endif
    return mask;
}

ANUBIS_EXPORT
int anubis_backends_available(void) {
    int mask = ANUBIS_BACKEND_CPU;
#if defined(ANUBIS_HAVE_CUDA)
    if (anubis_cuda_available()) {
        mask |= ANUBIS_BACKEND_CUDA;
    }
#endif
#if defined(ANUBIS_HAVE_PTX)
    if (anubis_ptx_available()) {
        mask |= ANUBIS_BACKEND_PTX;
    }
#endif
#if defined(ANUBIS_HAVE_I915)
    if (anubis_i915_available()) {
        mask |= ANUBIS_BACKEND_I915;
    }
#endif
#if defined(ANUBIS_HAVE_LEVELZERO)
    if (anubis_l0_available()) {
        mask |= ANUBIS_BACKEND_LEVELZERO;
    }
#endif
#if defined(ANUBIS_HAVE_VULKAN)
    if (anubis_vulkan_available()) {
        mask |= ANUBIS_BACKEND_VULKAN;
    }
#endif
#if defined(ANUBIS_HAVE_OPENCL)
    if (anubis_opencl_available()) {
        mask |= ANUBIS_BACKEND_OPENCL;
    }
#endif
#if defined(ANUBIS_HAVE_TPU)
    if (tpu_enabled() && anubis_tpu_available()) {
        mask |= ANUBIS_BACKEND_TPU;
    }
#endif
    return mask;
}

ANUBIS_EXPORT
const char *anubis_backend_name(int backend) {
    switch (backend) {
    case ANUBIS_BACKEND_CPU:
        return "cpu";
    case ANUBIS_BACKEND_CUDA:
        return "cuda";
    case ANUBIS_BACKEND_LEVELZERO:
        return "levelzero";
    case ANUBIS_BACKEND_VULKAN:
        return "vulkan";
    case ANUBIS_BACKEND_OPENCL:
        return "opencl";
    case ANUBIS_BACKEND_TPU:
        return "tpu";
    case ANUBIS_BACKEND_PTX:
        return "ptx";
    case ANUBIS_BACKEND_I915:
        return "i915";
    default:
        return NULL;
    }
}

/* ------------------------------------------------------------------ */
/* CrowdSec AppSec challenge mode                                     */
/*                                                                    */
/* The gate (crowdsec/pkg/appsec/challenge) proves work with          */
/*                                                                    */
/*     sha256(poWSalt || base36(nonce))  has d leading zero bits      */
/*                                                                    */
/* and then requires a submission signed with                            */
/*                                                                    */
/*     s   = HMAC-SHA256(K_epoch, r)                                  */
/*     f   = base64( fpJson XOR HMAC-SHA256(s, "fpenc"||r) )          */
/*     sig = HMAC-SHA256(s, r || ts || nonce || f)                    */
/*                                                                    */
/* K_epoch is not transmitted: the server embeds it in a per-epoch    */
/* module compiled by javascript-obfuscator and served inside the     */
/* page's <script type="module">. anubis_crowdsec_key() runs that      */
/* module under a capped QuickJS runtime and captures the key from    */
/* the hook it calls.                                                  */
/*                                                                    */
/* Built only when QuickJS was compiled in; the PoW and submit paths  */
/* work either way.                                                    */
/* ------------------------------------------------------------------ */

#ifdef ANUBIS_HAVE_QUICKJS
#include "quickjs.h"
#endif

/* Lowercase base36, no leading zeros, "0" for zero. 11 digits cover the
 * whole uint64 space; CrowdSec difficulty never needs that many (d <= 22). */
static int u64_to_base36(uint64_t v, char out[16]) {
    static const char digits[] = "0123456789abcdefghijklmnopqrstuvwxyz";
    char tmp[16];
    int n = 0;
    int i;

    if (v == 0) {
        out[0] = '0';
        out[1] = '\0';
        return 1;
    }
    while (v) {
        tmp[n++] = digits[v % 36];
        v /= 36;
    }
    for (i = 0; i < n; i++) {
        out[i] = tmp[n - 1 - i];
    }
    out[n] = '\0';
    return n;
}

/* HMAC-SHA256 over arbitrary bytes. key may exceed the 64-byte block. */
static void hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out[32]) {
    uint8_t k[64], ipad[64], opad[64], inner[32];
    sha256_ctx c;
    size_t i;

    memset(k, 0, sizeof(k));
    if (key_len > 64) {
        sha256_init(&c);
        sha256_update(&c, key, key_len);
        sha256_final(&c, k);
    } else if (key_len) {
        memcpy(k, key, key_len);
    }
    for (i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36);
        opad[i] = (uint8_t)(k[i] ^ 0x5c);
    }
    sha256_init(&c);
    sha256_update(&c, ipad, 64);
    sha256_update(&c, msg, msg_len);
    sha256_final(&c, inner);
    sha256_init(&c);
    sha256_update(&c, opad, 64);
    sha256_update(&c, inner, 32);
    sha256_final(&c, out);
}

/* Standard base64 with padding, as btoa() emits and Go's
 * base64.StdEncoding expects. Returns the length, or 0 when cap is short. */
static size_t base64_std(const uint8_t *in, size_t n, char *out, size_t cap) {
    static const char t[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, o = 0;

    if (cap < (n + 2) / 3 * 4 + 1) {
        return 0;
    }
    while (i + 3 <= n) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = t[(v >> 18) & 63];
        out[o++] = t[(v >> 12) & 63];
        out[o++] = t[(v >> 6) & 63];
        out[o++] = t[v & 63];
        i += 3;
    }
    if (i + 1 == n) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = t[(v >> 18) & 63];
        out[o++] = t[(v >> 12) & 63];
        out[o++] = '=';
        out[o++] = '=';
    } else if (i + 2 == n) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = t[(v >> 18) & 63];
        out[o++] = t[(v >> 12) & 63];
        out[o++] = t[(v >> 6) & 63];
        out[o++] = '=';
    }
    out[o] = '\0';
    return o;
}

/* The salt is invariant across candidates, so each worker hashes only the
 * base36 suffix on top of the salt's midstate. */
typedef struct {
    sha256_ctx base;
} crowdsec_ctx;

static int crowdsec_hash(void *vctx, uint64_t nonce, uint8_t out[32]) {
    crowdsec_ctx *c = (crowdsec_ctx *)vctx;
    sha256_ctx s = c->base;
    char num[16];
    int n = u64_to_base36(nonce, num);

    sha256_update(&s, num, (size_t)n);
    sha256_final(&s, out);
    return 0;
}

/* PoW: find base36(nonce) such that sha256(salt||nonce) has `difficulty`
 * leading zero bits. difficulty 0 returns "0" (the gate's "disabled"). */
ANUBIS_EXPORT
int anubis_crowdsec_pow(const char *salt, int difficulty, int threads,
                        double budget_ms, char *out_nonce, size_t nonce_cap,
                        char *out_digest_hex, double *out_ms) {
    solve_job job;
    crowdsec_ctx ctx;
    uint64_t nonce64 = 0;
    char hex[65];
    char b36[16];
    int n;
    int rc;

    if (!salt || !out_nonce || nonce_cap == 0) {
        return ANUBIS_ERR_ARG;
    }
    if (difficulty < 0 || difficulty > 64) {
        return ANUBIS_ERR_ARG;
    }
    if (threads < 1) {
        threads = 1;
    }
    if (threads > 256) {
        threads = 256;
    }

    if (difficulty == 0) {
        sha256_ctx c;
        uint8_t d[32];
        n = u64_to_base36(0, b36);
        if ((size_t)n + 1 > nonce_cap) {
            return ANUBIS_ERR_ARG;
        }
        memcpy(out_nonce, b36, (size_t)n + 1);
        sha256_init(&c);
        sha256_update(&c, salt, strlen(salt));
        sha256_update(&c, b36, (size_t)n);
        sha256_final(&c, d);
        if (out_digest_hex) {
            to_hex(d, 32, out_digest_hex);
        }
        if (out_ms) {
            *out_ms = 0.0;
        }
        return ANUBIS_OK;
    }

    /* The card's CrowdSec scanner is the fastest path when it is bound.  It
     * is a 32-bit nonce counter, which covers the server's 18/20/22-bit
     * levels; the hit is re-checked on the CPU before it is believed. */
    if (difficulty <= 32 && strlen(salt) <= 44 && anubis_card_available()) {
        uint32_t card_nonce = 0;
        uint8_t  card_tag[32];
        double   card_ms = 0.0;
        uint64_t expected = 1ull << difficulty;
        uint64_t tries = expected * 64ull;
        int card_rc;

        if (tries < 65536ull)
            tries = 65536ull;
        if (tries > 100000000ull)
            tries = 100000000ull;
        card_rc = anubis_card_crowdsec_pow(salt, difficulty, 0,
                                           (uint32_t)tries, &card_nonce,
                                           card_tag, &card_ms);
        if (card_rc == ANUBIS_OK) {
            n = u64_to_base36(card_nonce, b36);
            if ((size_t)n + 1 <= nonce_cap &&
                anubis_crowdsec_verify(salt, b36, difficulty) == ANUBIS_OK) {
                memcpy(out_nonce, b36, (size_t)n + 1);
                if (out_digest_hex)
                    to_hex(card_tag, 32, out_digest_hex);
                if (out_ms)
                    *out_ms = card_ms;
                return ANUBIS_OK;
            }
        }
    }

    memset(&job, 0, sizeof(job));
    job.mode = MODE_BITS;
    job.hash = crowdsec_hash;
    job.hash_ctx = &ctx;
    job.check_mask = 0x3ff;
    job.difficulty = difficulty;
    job.threads = threads;
    if (budget_ms > 0.0) {
        job.deadline = now_seconds() + budget_ms / 1000.0;
    }

    sha256_init(&ctx.base);
    sha256_update(&ctx.base, salt, strlen(salt));

    rc = run_search(&job, &nonce64, hex, out_ms);
    if (rc != ANUBIS_OK) {
        return rc;
    }
    n = u64_to_base36(nonce64, b36);
    if ((size_t)n + 1 > nonce_cap) {
        return ANUBIS_ERR_ARG;
    }
    memcpy(out_nonce, b36, (size_t)n + 1);
    if (out_digest_hex) {
        memcpy(out_digest_hex, hex, 65);
    }
    return ANUBIS_OK;
}

/* Re-check one candidate: sha256(salt||nonce) leading zero bits. */
ANUBIS_EXPORT
int anubis_crowdsec_verify(const char *salt, const char *nonce, int difficulty) {
    sha256_ctx c;
    uint8_t digest[32];

    if (!salt || !nonce || difficulty < 0 || difficulty > 64) {
        return ANUBIS_ERR_ARG;
    }
    sha256_init(&c);
    sha256_update(&c, salt, strlen(salt));
    sha256_update(&c, nonce, strlen(nonce));
    sha256_final(&c, digest);
    return bits_ok(digest, difficulty) ? ANUBIS_OK : ANUBIS_ERR_UNSOLVED;
}

/* ------------------------------------------------------------------ */
/* go-away: the built-in js-pow-sha256 challenge                      */
/*                                                                    */
/* The loader gets {"challenge": <hex>, "target": <hex>,"difficulty": */
/* d} from /make-challenge. The token is the challenge bytes with an  */
/* 8-byte nonce appended, hex-encoded; the server accepts it when     */
/* sha256(token_bytes) has d leading zero bits. The nonce itself has  */
/* no encoding requirement (the browser increments little-endian).    */
/* ------------------------------------------------------------------ */

typedef struct {
    sha256_ctx base;
} goaway_ctx;

static int goaway_hash(void *vctx, uint64_t nonce, uint8_t out[32]) {
    goaway_ctx *c = (goaway_ctx *)vctx;
    sha256_ctx s = c->base;
    uint8_t n[8];
    int i;

    for (i = 0; i < 8; i++) {
        n[i] = (uint8_t)(nonce >> (8 * i));
    }
    sha256_update(&s, n, sizeof(n));
    sha256_final(&s, out);
    return 0;
}

ANUBIS_EXPORT
int anubis_goaway_pow(const char *challenge_hex, int difficulty, int threads,
                      double budget_ms, char *out_token, size_t token_cap,
                      double *out_ms) {
    uint8_t challenge[256];
    size_t challenge_len = 0;
    char nonce_hex[17];
    solve_job job;
    goaway_ctx ctx;
    uint64_t nonce64 = 0;
    char digest_hex[65];
    int rc;
    size_t i;

    if (!challenge_hex || !out_token || token_cap == 0) {
        return ANUBIS_ERR_ARG;
    }
    if (difficulty < 0 || difficulty > 64) {
        return ANUBIS_ERR_ARG;
    }
    if (hex_decode(challenge_hex, challenge, sizeof(challenge), &challenge_len) !=
            ANUBIS_OK ||
        challenge_len == 0) {
        return ANUBIS_ERR_ARG;
    }
    if ((challenge_len + 8) * 2 + 1 > token_cap) {
        return ANUBIS_ERR_ARG;
    }
    if (threads < 1) {
        threads = 1;
    }
    if (threads > 256) {
        threads = 256;
    }

    memset(&job, 0, sizeof(job));
    job.mode = MODE_BITS;
    job.hash = goaway_hash;
    job.hash_ctx = &ctx;
    job.check_mask = 0x3ff;
    job.difficulty = difficulty;
    job.threads = threads;
    if (budget_ms > 0.0) {
        job.deadline = now_seconds() + budget_ms / 1000.0;
    }

    sha256_init(&ctx.base);
    sha256_update(&ctx.base, challenge, challenge_len);

    rc = run_search(&job, &nonce64, digest_hex, out_ms);
    if (rc != ANUBIS_OK) {
        return rc;
    }

    for (i = 0; i < 8; i++) {
        unsigned v = (unsigned)((nonce64 >> (8 * i)) & 0xff);
        nonce_hex[i * 2] = "0123456789abcdef"[v >> 4];
        nonce_hex[i * 2 + 1] = "0123456789abcdef"[v & 0xf];
    }
    nonce_hex[16] = '\0';
    memcpy(out_token, challenge_hex, challenge_len * 2);
    memcpy(out_token + challenge_len * 2, nonce_hex, 17);
    return ANUBIS_OK;
}

ANUBIS_EXPORT
int anubis_goaway_verify(const char *challenge_hex, const char *token_hex,
                         int difficulty) {
    uint8_t challenge[256], token[512];
    size_t challenge_len = 0, token_len = 0;
    sha256_ctx c;
    uint8_t digest[32];

    if (!challenge_hex || !token_hex || difficulty < 0 || difficulty > 64) {
        return ANUBIS_ERR_ARG;
    }
    if (hex_decode(challenge_hex, challenge, sizeof(challenge), &challenge_len) !=
            ANUBIS_OK ||
        challenge_len == 0) {
        return ANUBIS_ERR_ARG;
    }
    if (hex_decode(token_hex, token, sizeof(token), &token_len) != ANUBIS_OK) {
        return ANUBIS_ERR_ARG;
    }
    if (token_len < 8 || token_len - 8 != challenge_len ||
        memcmp(token, challenge, challenge_len) != 0) {
        return ANUBIS_ERR_UNSOLVED;
    }
    sha256_init(&c);
    sha256_update(&c, token, token_len);
    sha256_final(&c, digest);
    return bits_ok(digest, difficulty) ? ANUBIS_OK : ANUBIS_ERR_UNSOLVED;
}

/* ------------------------------------------------------------------ */
/* mCaptcha SHA-256 proof of work                                     */
/*                                                                    */
/* mCaptcha's protocol is one endpoint pair: POST /api/v1/pow/config   */
/* {"key": <sitekey>} returns {string, difficulty_factor, salt}, and   */
/* POST /api/v1/pow/verify with {string, result, nonce, key} returns   */
/* a one-use token. The work is mcaptcha_pow_sha256 (bincode 1.x /     */
/* libmcaptcha):                                                       */
/*                                                                    */
/*   input = salt || u64_le(len(string)) || string || decimal(nonce)   */
/*   score = sha256(input)[0..16], big-endian, as a u128               */
/*   target = u128_max - u128_max / difficulty_factor                  */
/*   valid  = score >= target and result == decimal(score)             */
/*                                                                    */
/* This is not a leading-zero-bits test like Anubis/CrowdSec: the      */
/* factor is a fraction of the 128-bit space (factor 5000 means about  */
/* one hash in 5000), so the search compares against a target value.   */
/* ------------------------------------------------------------------ */

/* target = u128_max - floor(u128_max / factor), big-endian. factor >= 1. */
static void mcaptcha_target(uint32_t factor, uint8_t target[16]) {
    uint8_t maxv[16], quot[16];
    uint64_t rem = 0;
    int borrow = 0;
    int i;

    memset(maxv, 0xff, sizeof(maxv));
    for (i = 0; i < 16; i++) {
        uint64_t cur = (rem << 8) | maxv[i];
        quot[i] = (uint8_t)(cur / factor);
        rem = cur % factor;
    }
    for (i = 15; i >= 0; i--) {
        int v = (int)maxv[i] - (int)quot[i] - borrow;
        if (v < 0) {
            v += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        target[i] = (uint8_t)v;
    }
}

/* Decimal of a 16-byte big-endian u128. out[40] is enough for 39 digits. */
static int u128_to_dec_be(const uint8_t value[16], char out[40]) {
    uint8_t x[16];
    char digits[40];
    int n = 0;
    int i;

    memcpy(x, value, sizeof(x));
    for (;;) {
        uint32_t rem = 0;
        int nonzero = 0;

        for (i = 0; i < 16; i++) {
            uint32_t cur = (rem << 8) | x[i];
            x[i] = (uint8_t)(cur / 10);
            rem = cur % 10;
            if (x[i] != 0) {
                nonzero = 1;
            }
        }
        digits[n++] = (char)('0' + rem);
        if (!nonzero) {
            break;
        }
    }
    for (i = 0; i < n; i++) {
        out[i] = digits[n - 1 - i];
    }
    out[n] = '\0';
    return n;
}

typedef struct {
    sha256_ctx base;        /* salt || u64_le(len(string)) || string */
} mcaptcha_ctx;

static int mcaptcha_hash(void *vctx, uint64_t nonce, uint8_t out[32]) {
    mcaptcha_ctx *c = (mcaptcha_ctx *)vctx;
    sha256_ctx s = c->base;
    char num[24];
    int n = u64_to_dec(nonce, num);

    sha256_update(&s, num, (size_t)n);
    sha256_final(&s, out);
    return 0;
}

static void mcaptcha_base(mcaptcha_ctx *ctx, const char *salt,
                          const char *string) {
    uint64_t len = (uint64_t)strlen(string);
    uint8_t len_le[8];
    int i;

    sha256_init(&ctx->base);
    sha256_update(&ctx->base, salt, strlen(salt));
    for (i = 0; i < 8; i++) {
        len_le[i] = (uint8_t)((len >> (8 * i)) & 0xff);
    }
    sha256_update(&ctx->base, len_le, sizeof(len_le));
    sha256_update(&ctx->base, string, (size_t)len);
}

/* Find a nonce whose 128-bit score clears the target. out_result receives the
 * decimal score the server expects; result_cap must be at least 40. */
ANUBIS_EXPORT
int anubis_mcaptcha_pow(const char *salt, const char *string,
                        uint32_t difficulty_factor, int threads,
                        double budget_ms, uint64_t *out_nonce,
                        char *out_result, size_t result_cap, double *out_ms) {
    solve_job job;
    mcaptcha_ctx ctx;
    uint8_t target[16];
    uint64_t nonce64 = 0;
    char digest_hex[65];
    int rc;

    if (!salt || !string || !out_nonce || !out_result) {
        return ANUBIS_ERR_ARG;
    }
    if (difficulty_factor == 0 || result_cap < 40) {
        return ANUBIS_ERR_ARG;
    }
    if (threads < 1) {
        threads = 1;
    }
    if (threads > 256) {
        threads = 256;
    }

    memset(&job, 0, sizeof(job));
    job.mode = MODE_TARGET;
    job.hash = mcaptcha_hash;
    job.hash_ctx = &ctx;
    job.check_mask = 0x3ff;
    job.threads = threads;
    job.nonce_start = 1;    /* the Rust crate's loop starts at nonce 1 */
    mcaptcha_target(difficulty_factor, target);
    memcpy(job.target, target, sizeof(target));
    if (budget_ms > 0.0) {
        job.deadline = now_seconds() + budget_ms / 1000.0;
    }

    mcaptcha_base(&ctx, salt, string);

    rc = run_search(&job, &nonce64, digest_hex, out_ms);
    if (rc != ANUBIS_OK) {
        return rc;
    }
    if (memcmp(job.digest, target, sizeof(target)) < 0) {
        return ANUBIS_ERR_INTERNAL;     /* run_search accepted a bad digest */
    }
    u128_to_dec_be(job.digest, out_result);
    *out_nonce = nonce64;
    return ANUBIS_OK;
}

/* Re-check one (nonce, result) pair. The server compares the decimal result
 * with its own calculated score, so a non-canonical string is rejected too. */
ANUBIS_EXPORT
int anubis_mcaptcha_verify(const char *salt, const char *string,
                           uint64_t nonce, const char *result,
                           uint32_t difficulty_factor) {
    mcaptcha_ctx ctx;
    uint8_t digest[32];
    uint8_t target[16];
    char score[40];

    if (!salt || !string || !result || difficulty_factor == 0) {
        return ANUBIS_ERR_ARG;
    }

    mcaptcha_base(&ctx, salt, string);
    mcaptcha_hash(&ctx, nonce, digest);
    mcaptcha_target(difficulty_factor, target);
    if (memcmp(digest, target, sizeof(target)) < 0) {
        return ANUBIS_ERR_UNSOLVED;
    }
    u128_to_dec_be(digest, score);
    return strcmp(score, result) == 0 ? ANUBIS_OK : ANUBIS_ERR_UNSOLVED;
}

/* ------------------------------------------------------------------ */
/* Altcha proof of work                                                */
/*                                                                     */
/* Altcha (altcha.org, MIT) is a self-hosted CAPTCHA. Its v3 challenge  */
/* is a set of parameters plus an HMAC signature:                       */
/*                                                                     */
/*   password = nonce || counter        (counter: big-endian u32, or    */
/*   key      = H^k(salt || password)      decimal text in v1 mode)     */
/*   valid    = key starts with keyPrefix                               */
/*                                                                     */
/* H is SHA-256, SHA-384 or SHA-512 -- the three the widget's `sha`     */
/* algorithm implements. Each round hashes the *full* previous digest   */
/* (32, 48 or 64 bytes); the key is truncated to keyLength only after   */
/* the last round. PBKDF2, Argon2id and Scrypt are different KDFs and   */
/* remain unsupported (the Python layer raises UnsupportedAlgorithm).   */
/*                                                                     */
/* The v1 wire format folds into the same equation: the old             */
/* `challenge` is the keyPrefix, `salt?query` is the nonce (its bytes   */
/* as text), the salt is empty, cost is 1 and the counter is decimal.   */
/* That is how the widget itself converts a v1 challenge, so a v1       */
/* issue is solved by the same search with string_counter=1.            */
/* ------------------------------------------------------------------ */

#define ALTCHA_MAX_PART 256                 /* nonce or salt bytes */
#define ALTCHA_MAX_BUF  (ALTCHA_MAX_PART * 2)
#define ALTCHA_MAX_DIGEST 64                /* SHA-512 */

/* The algorithm identifiers are the digest sizes in bits, so a caller can
 * pass whichever it already has and 0 keeps meaning "default". */
#define ALTCHA_SHA256 256
#define ALTCHA_SHA384 384
#define ALTCHA_SHA512 512

/* KDF selector. SHA is the chained-digest family; PBKDF2 feeds the counter
 * into the password and uses the challenge salt as the PBKDF2 salt. */
#define ALTCHA_KDF_SHA 0
#define ALTCHA_KDF_PBKDF2 1
/* The search carries the derived key in a 64-byte digest buffer. */
#define ALTCHA_MAX_KEY 64

typedef struct {
    uint8_t base[ALTCHA_MAX_BUF];   /* salt || nonce, the SHA message prefix */
    size_t base_len;
    uint8_t salt[ALTCHA_MAX_PART];
    size_t salt_len;
    uint8_t nonce[ALTCHA_MAX_PART];
    size_t nonce_len;
    uint32_t cost;
    int string_counter;
    int algorithm;                  /* 256, 384 or 512 */
    int kdf;                        /* ALTCHA_KDF_* */
    size_t digest_len;              /* 32, 48 or 64 */
    size_t key_len;                 /* bytes of the reported key */
    uint8_t prefix[ALTCHA_MAX_DIGEST];
    int prefix_len;                 /* whole prefix bytes */
    int prefix_nibble;              /* odd hex digit, or -1 */
} altcha_ctx;

/* HMAC over SHA-256/384/512 (bits). out receives the digest. */
static void altcha_hmac(int bits, const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out[ALTCHA_MAX_DIGEST]) {
    uint8_t k[128];
    uint8_t pad[128];
    uint8_t inner[ALTCHA_MAX_DIGEST];
    size_t block = bits == ALTCHA_SHA256 ? 64u : 128u;
    size_t dlen = bits == ALTCHA_SHA256 ? 32u
                : bits == ALTCHA_SHA384 ? 48u : 64u;
    size_t i;

    memset(k, 0, sizeof(k));
    if (key_len > block) {
        if (bits == ALTCHA_SHA256) {
            sha256_ctx s;
            sha256_init(&s);
            sha256_update(&s, key, key_len);
            sha256_final(&s, k);
        } else {
            sha512_ctx s;
            sha512_init(&s, bits == ALTCHA_SHA384);
            sha512_update(&s, key, key_len);
            sha512_final(&s, k);
        }
    } else if (key_len > 0) {
        memcpy(k, key, key_len);
    }

    for (i = 0; i < block; i++) {
        pad[i] = (uint8_t)(k[i] ^ 0x36u);
    }
    if (bits == ALTCHA_SHA256) {
        sha256_ctx s;
        sha256_init(&s);
        sha256_update(&s, pad, block);
        sha256_update(&s, msg, msg_len);
        sha256_final(&s, inner);
    } else {
        sha512_ctx s;
        sha512_init(&s, bits == ALTCHA_SHA384);
        sha512_update(&s, pad, block);
        sha512_update(&s, msg, msg_len);
        sha512_final(&s, inner);
    }

    for (i = 0; i < block; i++) {
        pad[i] = (uint8_t)(k[i] ^ 0x5cu);
    }
    if (bits == ALTCHA_SHA256) {
        sha256_ctx s;
        sha256_init(&s);
        sha256_update(&s, pad, block);
        sha256_update(&s, inner, dlen);
        sha256_final(&s, out);
    } else {
        sha512_ctx s;
        sha512_init(&s, bits == ALTCHA_SHA384);
        sha512_update(&s, pad, block);
        sha512_update(&s, inner, dlen);
        sha512_final(&s, out);
    }
}

/* PBKDF2-HMAC with the digest picked by bits. out_len may exceed the digest
 * (the widget asks crypto.subtle for arbitrary lengths). */
static int altcha_pbkdf2(int bits, const uint8_t *pw, size_t pw_len,
                         const uint8_t *salt, size_t salt_len,
                         uint32_t iterations, uint8_t *out,
                         size_t out_len) {
    uint8_t u[ALTCHA_MAX_DIGEST];
    uint8_t t[ALTCHA_MAX_DIGEST];
    uint8_t s[ALTCHA_MAX_PART + 4];
    size_t hlen = bits == ALTCHA_SHA256 ? 32u
                : bits == ALTCHA_SHA384 ? 48u : 64u;
    size_t done = 0;
    uint32_t block = 1;

    if (iterations == 0) {
        iterations = 1;
    }
    if (salt_len > ALTCHA_MAX_PART) {
        return ANUBIS_ERR_ARG;
    }
    while (done < out_len) {
        size_t n = 0;
        uint32_t j;
        size_t take;

        memcpy(s, salt, salt_len);
        n = salt_len;
        s[n++] = (uint8_t)(block >> 24);
        s[n++] = (uint8_t)(block >> 16);
        s[n++] = (uint8_t)(block >> 8);
        s[n++] = (uint8_t)block;
        altcha_hmac(bits, pw, pw_len, s, n, u);
        memcpy(t, u, hlen);
        for (j = 1; j < iterations; j++) {
            size_t k;
            altcha_hmac(bits, pw, pw_len, u, hlen, u);
            for (k = 0; k < hlen; k++) {
                t[k] ^= u[k];
            }
        }
        take = out_len - done < hlen ? out_len - done : hlen;
        memcpy(out + done, t, take);
        done += take;
        block++;
    }
    return ANUBIS_OK;
}

/* Bytes of the reported key. SHA clamps to the digest; PBKDF2 produces exactly
 * keyLength bytes (0 means 32), capped at what the search can carry. 0 from
 * this function means the requested length is out of range. */
static size_t altcha_key_len(const altcha_ctx *ctx, uint32_t key_length) {
    if (ctx->kdf == ALTCHA_KDF_PBKDF2) {
        if (key_length == 0) {
            return 32;
        }
        return key_length > ALTCHA_MAX_KEY ? 0u : (size_t)key_length;
    }
    if (key_length == 0 || key_length > ctx->digest_len) {
        return ctx->digest_len;
    }
    return (size_t)key_length;
}

/* 0 for an algorithm this build cannot hash. */
static size_t altcha_digest_len(int algorithm) {
    switch (algorithm) {
    case 0:
    case ALTCHA_SHA256:
        return 32;
    case ALTCHA_SHA384:
        return 48;
    case ALTCHA_SHA512:
        return 64;
    default:
        return 0;
    }
}

static int altcha_hex_value(int ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

/* keyPrefix is hex of any length up to the (truncated) key size; an odd
 * length means the last nibble is the high half of the next digest byte. */
static int altcha_prefix(altcha_ctx *ctx, const char *key_prefix,
                         uint32_t key_length) {
    size_t n = key_prefix ? strlen(key_prefix) : 0;
    size_t key_bytes;
    size_t i;

    ctx->prefix_len = 0;
    ctx->prefix_nibble = -1;
    if (key_prefix == NULL) {
        return ANUBIS_OK;
    }
    key_bytes = altcha_key_len(ctx, key_length);
    if (key_bytes == 0) {
        return ANUBIS_ERR_ARG;
    }
    if (n == 0 || n > sizeof(ctx->prefix) * 2 || n > key_bytes * 2) {
        return ANUBIS_ERR_ARG;
    }
    memset(ctx->prefix, 0, sizeof(ctx->prefix));
    for (i = 0; i < n / 2; i++) {
        int hi = altcha_hex_value((unsigned char)key_prefix[2 * i]);
        int lo = altcha_hex_value((unsigned char)key_prefix[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return ANUBIS_ERR_ARG;
        }
        ctx->prefix[i] = (uint8_t)((hi << 4) | lo);
    }
    ctx->prefix_len = (int)(n / 2);
    ctx->prefix_nibble = -1;
    if (n & 1) {
        int hi = altcha_hex_value((unsigned char)key_prefix[n - 1]);
        if (hi < 0) {
            return ANUBIS_ERR_ARG;
        }
        ctx->prefix_nibble = hi;
    }
    return ANUBIS_OK;
}

static int altcha_init(altcha_ctx *ctx, const char *nonce_hex,
                       const char *salt_hex, uint32_t cost,
                       int string_counter, int algorithm, int kdf,
                       const char *key_prefix, uint32_t key_length) {
    uint8_t nonce[ALTCHA_MAX_PART];
    uint8_t salt[ALTCHA_MAX_PART];
    size_t nlen = 0;
    size_t slen = 0;
    size_t dlen = altcha_digest_len(algorithm);
    int rc;

    if (dlen == 0) {
        return ANUBIS_ERR_ARG;
    }
    if (kdf != ALTCHA_KDF_SHA && kdf != ALTCHA_KDF_PBKDF2) {
        return ANUBIS_ERR_ARG;
    }
    if (!nonce_hex || !salt_hex) {
        return ANUBIS_ERR_ARG;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->algorithm = (int)(algorithm ? algorithm : ALTCHA_SHA256);
    ctx->kdf = kdf;
    ctx->digest_len = dlen;
    rc = hex_decode(nonce_hex, nonce, sizeof(nonce), &nlen);
    if (rc != ANUBIS_OK) {
        return ANUBIS_ERR_ARG;
    }
    rc = hex_decode(salt_hex, salt, sizeof(salt), &slen);
    if (rc != ANUBIS_OK) {
        return ANUBIS_ERR_ARG;
    }
    if (slen + nlen > sizeof(ctx->base)) {
        return ANUBIS_ERR_ARG;
    }
    memcpy(ctx->salt, salt, slen);
    ctx->salt_len = slen;
    memcpy(ctx->nonce, nonce, nlen);
    ctx->nonce_len = nlen;
    memcpy(ctx->base, salt, slen);
    memcpy(ctx->base + slen, nonce, nlen);
    ctx->base_len = slen + nlen;
    ctx->cost = cost == 0 ? 1 : cost;
    ctx->string_counter = string_counter != 0;
    ctx->key_len = altcha_key_len(ctx, key_length);
    if (ctx->key_len == 0) {
        return ANUBIS_ERR_ARG;
    }
    return altcha_prefix(ctx, key_prefix, key_length);
}

/* One candidate's derived key: H^k(salt || nonce || counter). */
static int altcha_hash(void *vctx, uint64_t counter, uint8_t out[64]) {
    altcha_ctx *c = (altcha_ctx *)vctx;
    uint8_t msg[ALTCHA_MAX_BUF + 24];
    size_t dlen = c->digest_len;
    size_t len = c->base_len;
    uint32_t i;

    if (c->kdf == ALTCHA_KDF_PBKDF2) {
        /* password = nonce || counter, salt = the challenge salt */
        size_t plen = c->nonce_len;
        memcpy(msg, c->nonce, c->nonce_len);
        if (c->string_counter) {
            char num[24];
            int n = u64_to_dec(counter, num);
            memcpy(msg + plen, num, (size_t)n);
            plen += (size_t)n;
        } else {
            uint32_t v = (uint32_t)counter;
            msg[plen++] = (uint8_t)(v >> 24);
            msg[plen++] = (uint8_t)(v >> 16);
            msg[plen++] = (uint8_t)(v >> 8);
            msg[plen++] = (uint8_t)v;
        }
        return altcha_pbkdf2(c->algorithm, msg, plen, c->salt, c->salt_len,
                             c->cost, out, c->key_len) == ANUBIS_OK
                   ? 0
                   : 1;
    }

    memcpy(msg, c->base, c->base_len);
    if (c->string_counter) {
        char num[24];
        int n = u64_to_dec(counter, num);
        memcpy(msg + len, num, (size_t)n);
        len += (size_t)n;
    } else {
        uint32_t v = (uint32_t)counter;
        msg[len++] = (uint8_t)(v >> 24);
        msg[len++] = (uint8_t)(v >> 16);
        msg[len++] = (uint8_t)(v >> 8);
        msg[len++] = (uint8_t)v;
    }

    if (c->algorithm == ALTCHA_SHA256) {
        sha256_ctx s;
        sha256_init(&s);
        sha256_update(&s, msg, len);
        sha256_final(&s, out);
        for (i = 1; i < c->cost; i++) {
            sha256_init(&s);
            sha256_update(&s, out, dlen);
            sha256_final(&s, out);
        }
        return 0;
    }

    {
        sha512_ctx s;
        sha512_init(&s, c->algorithm == ALTCHA_SHA384);
        sha512_update(&s, msg, len);
        sha512_final(&s, out);
        for (i = 1; i < c->cost; i++) {
            sha512_init(&s, c->algorithm == ALTCHA_SHA384);
            sha512_update(&s, out, dlen);
            sha512_final(&s, out);
        }
    }
    return 0;
}

/* Derive one counter's key without searching. out_key_hex needs 129 bytes
 * for a 64-byte key. */
ANUBIS_EXPORT
int anubis_altcha_derive_kdf(const char *nonce_hex, const char *salt_hex,
                             uint32_t cost, uint32_t key_length,
                             int string_counter, int algorithm, int kdf,
                             uint64_t counter, char *out_key_hex,
                             size_t key_cap) {
    altcha_ctx ctx;
    uint8_t digest[68];
    int rc;

    if (altcha_digest_len(algorithm) == 0) {
        return ANUBIS_ERR_ARG;
    }
    rc = altcha_init(&ctx, nonce_hex, salt_hex, cost, string_counter,
                     algorithm, kdf, NULL, key_length);
    if (rc != ANUBIS_OK) {
        return rc;
    }
    if (!out_key_hex || key_cap < ctx.key_len * 2 + 1) {
        return ANUBIS_ERR_ARG;
    }
    if (altcha_hash(&ctx, counter, digest) != 0) {
        return ANUBIS_ERR_INTERNAL;
    }
    to_hex(digest, ctx.key_len, out_key_hex);
    return ANUBIS_OK;
}

/* Search counters from 0 for one whose key starts with keyPrefix. */
ANUBIS_EXPORT
int anubis_altcha_solve_kdf(const char *nonce_hex, const char *salt_hex,
                            uint32_t cost, uint32_t key_length,
                            const char *key_prefix, int string_counter,
                            int algorithm, int kdf, int threads,
                            double budget_ms, uint64_t *out_counter,
                            char *out_key_hex, size_t key_cap,
                            double *out_ms) {
    solve_job job;
    altcha_ctx ctx;
    uint64_t counter = 0;
    char full[129];
    int rc;

    if (altcha_digest_len(algorithm) == 0) {
        return ANUBIS_ERR_ARG;
    }
    if (!key_prefix || key_prefix[0] == '\0') {
        return ANUBIS_ERR_ARG;
    }
    rc = altcha_init(&ctx, nonce_hex, salt_hex, cost, string_counter,
                     algorithm, kdf, key_prefix, key_length);
    if (rc != ANUBIS_OK) {
        return rc;
    }
    if (!out_counter || !out_key_hex || key_cap < ctx.key_len * 2 + 1) {
        return ANUBIS_ERR_ARG;
    }

    memset(&job, 0, sizeof(job));
    job.mode = MODE_PREFIX;
    job.hash = altcha_hash;
    job.hash_ctx = &ctx;
    job.digest_len = (int)ctx.key_len;
    job.check_mask = 0x3ff;
    job.threads = threads;
    if (job.threads < 1) {
        job.threads = 1;
    }
    if (job.threads > 256) {
        job.threads = 256;
    }
    job.nonce_start = 0;
    /* v3 counts in a u32; v1 counts in decimal text up to 2^53-1, the
     * largest integer a JavaScript number encodes exactly. */
    job.nonce_limit = string_counter ? 9007199254740991ull : 0xffffffffull;
    job.prefix_len = ctx.prefix_len;
    job.prefix_nibble = ctx.prefix_nibble;
    memcpy(job.prefix, ctx.prefix, sizeof(job.prefix));
    if (budget_ms > 0.0) {
        job.deadline = now_seconds() + budget_ms / 1000.0;
    }

    /* The PTX tier implements the SHA KDFs only; PBKDF2 is CPU-only. A hit is
     * re-derived before it is accepted, so a wrong kernel costs a chunk, not
     * a wrong answer. */
    if (!string_counter && ctx.kdf == ALTCHA_KDF_SHA &&
        altcha_use_ptx() && anubis_ptx_altcha_available()) {
        const char *chunk_env = getenv("ANUBIS_PTX_ALTCHA_CHUNK");
        uint64_t chunk = 1u << 20;
        uint64_t start = 0;
        uint64_t limit = 0xffffffffull;
        uint8_t digest[64];
        int gpu_dead = 0;

        if (chunk_env != NULL && chunk_env[0] != '\0') {
            unsigned long long v = strtoull(chunk_env, NULL, 0);
            if (v >= 1024ull && v <= (1ull << 24)) {
                chunk = (uint64_t)v;
            }
        }
        while (!gpu_dead && start <= limit) {
            uint64_t want = chunk;
            uint64_t got_counter = 0;
            char gpu_key[129];
            double gpu_ms = 0.0;
            double left_ms = 0.0;
            int grc;

            if (limit - start + 1 < want) {
                want = limit - start + 1;
            }
            if (job.deadline > 0.0) {
                left_ms = (job.deadline - now_seconds()) * 1000.0;
                if (left_ms <= 0.0) {
                    return ANUBIS_ERR_UNSOLVED;
                }
            }
            grc = anubis_ptx_altcha_solve(
                ctx.base, (uint32_t)ctx.base_len, ctx.algorithm, ctx.cost,
                (uint32_t)ctx.key_len, ctx.prefix, (uint32_t)ctx.prefix_len,
                ctx.prefix_nibble, start, want, left_ms, &got_counter,
                gpu_key, &gpu_ms);
            if (grc == 0) {
                if (got_counter <= limit &&
                    altcha_hash(&ctx, got_counter, digest) == 0 &&
                    digest_ok(&job, digest)) {
                    to_hex(digest, ctx.key_len, out_key_hex);
                    *out_counter = got_counter;
                    if (out_ms != NULL) {
                        *out_ms = gpu_ms;
                    }
                    return ANUBIS_OK;
                }
                /* The kernel disagreed with the reference: stop using it. */
                gpu_dead = 1;
                break;
            }
            if (grc < 0) {
                gpu_dead = 1;
                break;
            }
            start += want;
        }
    }

    rc = run_search(&job, &counter, full, out_ms);
    if (rc != ANUBIS_OK) {
        return rc;
    }
    if (!digest_ok(&job, job.digest)) {
        return ANUBIS_ERR_INTERNAL;
    }
    to_hex(job.digest, ctx.key_len, out_key_hex);
    *out_counter = counter;
    return ANUBIS_OK;
}

/* Re-check a (counter, key) pair: the key must be the derived one and must
 * satisfy the prefix. A NULL/empty key checks the prefix alone. */
ANUBIS_EXPORT
int anubis_altcha_verify_kdf(const char *nonce_hex, const char *salt_hex,
                             uint32_t cost, uint32_t key_length,
                             const char *key_prefix, int string_counter,
                             int algorithm, int kdf, uint64_t counter,
                             const char *key_hex) {
    altcha_ctx ctx;
    solve_job check;
    uint8_t digest[68];
    size_t i;
    int rc;

    if (altcha_digest_len(algorithm) == 0) {
        return ANUBIS_ERR_ARG;
    }
    if (!key_prefix || key_prefix[0] == '\0') {
        return ANUBIS_ERR_ARG;
    }
    rc = altcha_init(&ctx, nonce_hex, salt_hex, cost, string_counter,
                     algorithm, kdf, key_prefix, key_length);
    if (rc != ANUBIS_OK) {
        return rc;
    }
    if (altcha_hash(&ctx, counter, digest) != 0) {
        return ANUBIS_ERR_INTERNAL;
    }

    memset(&check, 0, sizeof(check));
    check.mode = MODE_PREFIX;
    check.prefix_len = ctx.prefix_len;
    check.prefix_nibble = ctx.prefix_nibble;
    memcpy(check.prefix, ctx.prefix, sizeof(check.prefix));
    if (!digest_ok(&check, digest)) {
        return ANUBIS_ERR_UNSOLVED;
    }

    if (key_hex != NULL && key_hex[0] != '\0') {
        char expected[129];
        if (strlen(key_hex) != ctx.key_len * 2) {
            return ANUBIS_ERR_UNSOLVED;
        }
        to_hex(digest, ctx.key_len, expected);
        for (i = 0; i < ctx.key_len * 2; i++) {
            int a = key_hex[i];
            if (a >= 'A' && a <= 'F') {
                a = a - 'A' + 'a';
            }
            if (a != expected[i]) {
                return ANUBIS_ERR_UNSOLVED;
            }
        }
    }
    return ANUBIS_OK;
}

/* The SHA-family defaults, the entry points the first releases exported. */
ANUBIS_EXPORT
int anubis_altcha_derive_alg(const char *nonce_hex, const char *salt_hex,
                             uint32_t cost, uint32_t key_length,
                             int string_counter, int algorithm,
                             uint64_t counter, char *out_key_hex,
                             size_t key_cap) {
    return anubis_altcha_derive_kdf(nonce_hex, salt_hex, cost, key_length,
                                    string_counter, algorithm,
                                    ALTCHA_KDF_SHA, counter, out_key_hex,
                                    key_cap);
}

ANUBIS_EXPORT
int anubis_altcha_solve_alg(const char *nonce_hex, const char *salt_hex,
                            uint32_t cost, uint32_t key_length,
                            const char *key_prefix, int string_counter,
                            int algorithm, int threads, double budget_ms,
                            uint64_t *out_counter, char *out_key_hex,
                            size_t key_cap, double *out_ms) {
    return anubis_altcha_solve_kdf(nonce_hex, salt_hex, cost, key_length,
                                   key_prefix, string_counter, algorithm,
                                   ALTCHA_KDF_SHA, threads, budget_ms,
                                   out_counter, out_key_hex, key_cap, out_ms);
}

ANUBIS_EXPORT
int anubis_altcha_verify_alg(const char *nonce_hex, const char *salt_hex,
                             uint32_t cost, uint32_t key_length,
                             const char *key_prefix, int string_counter,
                             int algorithm, uint64_t counter,
                             const char *key_hex) {
    return anubis_altcha_verify_kdf(nonce_hex, salt_hex, cost, key_length,
                                    key_prefix, string_counter, algorithm,
                                    ALTCHA_KDF_SHA, counter, key_hex);
}

/* The SHA-256 defaults: the v1 wire format and every deployed Altcha server
 * before v3 used SHA-256, and these are the entry points the first releases
 * exported. */
ANUBIS_EXPORT
int anubis_altcha_solve(const char *nonce_hex, const char *salt_hex,
                        uint32_t cost, uint32_t key_length,
                        const char *key_prefix, int string_counter,
                        int threads, double budget_ms,
                        uint64_t *out_counter, char *out_key_hex,
                        size_t key_cap, double *out_ms) {
    return anubis_altcha_solve_alg(nonce_hex, salt_hex, cost, key_length,
                                   key_prefix, string_counter, ALTCHA_SHA256,
                                   threads, budget_ms, out_counter,
                                   out_key_hex, key_cap, out_ms);
}

ANUBIS_EXPORT
int anubis_altcha_derive(const char *nonce_hex, const char *salt_hex,
                         uint32_t cost, uint32_t key_length,
                         int string_counter, uint64_t counter,
                         char *out_key_hex, size_t key_cap) {
    return anubis_altcha_derive_alg(nonce_hex, salt_hex, cost, key_length,
                                    string_counter, ALTCHA_SHA256, counter,
                                    out_key_hex, key_cap);
}

ANUBIS_EXPORT
int anubis_altcha_verify(const char *nonce_hex, const char *salt_hex,
                         uint32_t cost, uint32_t key_length,
                         const char *key_prefix, int string_counter,
                         uint64_t counter, const char *key_hex) {
    return anubis_altcha_verify_alg(nonce_hex, salt_hex, cost, key_length,
                                    key_prefix, string_counter, ALTCHA_SHA256,
                                    counter, key_hex);
}


/* ------------------------------------------------------------------ */
/* Provider detection: Anubis or CrowdSec?                            */
/*                                                                    */
/* The page is the only thing a caller has before it decides which    */
/* protocol to speak. These markers are stable across the supported   */
/* versions: Anubis embeds its JSON challenge or the /.within.website  */
/* assets, CrowdSec injects the _powD/_powP/_powM script and the       */
/* challenge block. A page matching both is reported as both; a        */
/* vendor block page (no challenge) reports unknown.                   */
/* ------------------------------------------------------------------ */

static int body_has(const char *body, size_t len, const char *needle) {
    size_t m = strlen(needle);
    size_t i;

    if (m == 0 || m > len) {
        return 0;
    }
    for (i = 0; i + m <= len; i++) {
        if (memcmp(body + i, needle, m) == 0) {
            return 1;
        }
    }
    return 0;
}

ANUBIS_EXPORT
int anubis_detect_provider(const char *body, size_t len) {
    int mask = ANUBIS_PROVIDER_UNKNOWN;

    if (!body) {
        return mask;
    }
    if (len == 0) {
        len = strlen(body);
    }

    /* Anubis: v1.17+ JSON challenge, the legacy assets, or the version tag. */
    if (body_has(body, len, "anubis_challenge") ||
        body_has(body, len, "/.within.website/x/cmd/anubis/") ||
        body_has(body, len, "anubis_version") ||
        (body_has(body, len, "\"randomData\"") &&
         body_has(body, len, "\"rules\""))) {
        mask |= ANUBIS_PROVIDER_ANUBIS;
    }

    /* CrowdSec: the plain global script is the strongest marker; the block's
     * own status helper is the fallback for a page that only carries the
     * engine (custom template without the script). */
    if (body_has(body, len, "_powD=") &&
        (body_has(body, len, "_powP=") ||
         body_has(body, len, "__CSEC_CHALLENGE_HOOK_v1__"))) {
        mask |= ANUBIS_PROVIDER_CROWDSEC;
    } else if (body_has(body, len, "crowdsecSetChallengeStatus") &&
               body_has(body, len, "crowdsec-internal/challenge")) {
        mask |= ANUBIS_PROVIDER_CROWDSEC;
    }

    /* go-away: the project footer always links its home, and a challenge page
     * loads the loader from <path>/challenge/<name>/script.mjs. */
    if (body_has(body, len, "git.gammaspectra.live/git/go-away") ||
        (body_has(body, len, "/challenge/") &&
         body_has(body, len, "script.mjs"))) {
        mask |= ANUBIS_PROVIDER_GOAWAY;
    }

    return mask;
}

ANUBIS_EXPORT
const char *anubis_provider_name(int mask) {
    switch (mask & (ANUBIS_PROVIDER_ANUBIS | ANUBIS_PROVIDER_CROWDSEC |
                    ANUBIS_PROVIDER_GOAWAY)) {
    case ANUBIS_PROVIDER_ANUBIS:
        return "anubis";
    case ANUBIS_PROVIDER_CROWDSEC:
        return "crowdsec";
    case (ANUBIS_PROVIDER_ANUBIS | ANUBIS_PROVIDER_CROWDSEC):
        return "anubis+crowdsec";
    case ANUBIS_PROVIDER_GOAWAY:
        return "goaway";
    case (ANUBIS_PROVIDER_ANUBIS | ANUBIS_PROVIDER_GOAWAY):
        return "anubis+goaway";
    case (ANUBIS_PROVIDER_CROWDSEC | ANUBIS_PROVIDER_GOAWAY):
        return "crowdsec+goaway";
    case (ANUBIS_PROVIDER_ANUBIS | ANUBIS_PROVIDER_CROWDSEC |
          ANUBIS_PROVIDER_GOAWAY):
        return "anubis+crowdsec+goaway";
    default:
        return "unknown";
    }
}

/* CrowdSec submission body: derive s and emit f and sig. */
ANUBIS_EXPORT
int anubis_crowdsec_submit(const char *key_hex, const char *r, const char *ts,
                           const char *nonce, const char *fp_json,
                           char *out_f, size_t f_cap,
                           char *out_sig, size_t sig_cap) {
    uint8_t key[64];
    size_t key_len = 0;
    char s[65];
    char enc_hex[65];
    char mac[65];
    uint8_t mac_raw[32];
    char *fpenc = NULL;
    uint8_t *xored = NULL;
    char *msg = NULL;
    size_t fp_len, f_len, msg_len, i;

    if (!key_hex || !r || !ts || !nonce || !fp_json || !out_f || !out_sig) {
        return ANUBIS_ERR_ARG;
    }
    if (f_cap == 0 || sig_cap < 65) {
        return ANUBIS_ERR_ARG;
    }
    if (hex_decode(key_hex, key, sizeof(key), &key_len) != ANUBIS_OK ||
        key_len != 32) {
        return ANUBIS_ERR_ARG;
    }

    hmac_sha256(key, key_len, (const uint8_t *)r, strlen(r), mac_raw);
    to_hex(mac_raw, 32, s);

    fpenc = (char *)malloc(strlen(r) + 6);
    if (!fpenc) {
        return ANUBIS_ERR_INTERNAL;
    }
    memcpy(fpenc, "fpenc", 5);
    memcpy(fpenc + 5, r, strlen(r) + 1);
    hmac_sha256((const uint8_t *)s, 64, (const uint8_t *)fpenc, strlen(fpenc),
                mac_raw);
    to_hex(mac_raw, 32, enc_hex);

    fp_len = strlen(fp_json);
    xored = (uint8_t *)malloc(fp_len ? fp_len : 1);
    if (!xored) {
        free(fpenc);
        return ANUBIS_ERR_INTERNAL;
    }
    for (i = 0; i < fp_len; i++) {
        xored[i] = (uint8_t)fp_json[i] ^ (uint8_t)enc_hex[i % 64];
    }
    f_len = base64_std(xored, fp_len, out_f, f_cap);
    free(xored);
    if (f_len == 0) {
        free(fpenc);
        return ANUBIS_ERR_ARG;
    }

    msg_len = strlen(r) + strlen(ts) + strlen(nonce) + f_len;
    msg = (char *)malloc(msg_len + 1);
    if (!msg) {
        free(fpenc);
        return ANUBIS_ERR_INTERNAL;
    }
    i = 0;
    memcpy(msg + i, r, strlen(r));
    i += strlen(r);
    memcpy(msg + i, ts, strlen(ts));
    i += strlen(ts);
    memcpy(msg + i, nonce, strlen(nonce));
    i += strlen(nonce);
    memcpy(msg + i, out_f, f_len);
    i += f_len;

    hmac_sha256((const uint8_t *)s, 64, (const uint8_t *)msg, msg_len, mac_raw);
    to_hex(mac_raw, 32, mac);
    memcpy(out_sig, mac, 65);
    free(msg);
    free(fpenc);
    return ANUBIS_OK;
}

#ifdef ANUBIS_HAVE_QUICKJS
typedef struct {
    double deadline;
    int timed_out;
} crowdsec_irq;

static int crowdsec_interrupt(JSContext *ctx, void *opaque) {
    crowdsec_irq *irq = (crowdsec_irq *)opaque;
    (void)ctx;
    if (now_seconds() > irq->deadline) {
        irq->timed_out = 1;
        return 1;
    }
    return 0;
}
#endif /* ANUBIS_HAVE_QUICKJS */

ANUBIS_EXPORT
int anubis_crowdsec_js_available(void) {
#ifdef ANUBIS_HAVE_QUICKJS
    return 1;
#else
    return 0;
#endif
}

/* The prelude installs the capture hook in front of the static bundle's own
 * assignment, so the dynamic module's call lands on us; debugProtection's
 * deliberate stack recursion is caught by the JS try/catch once QuickJS's
 * stack limit trips, which is why the limit is small (512 KiB). */
#define CROWDSEC_PRELUDE \
    "globalThis.__anubis_captured=null;" \
    "Object.defineProperty(globalThis,'__CSEC_CHALLENGE_HOOK_v1__',{" \
    "configurable:true," \
    "get:function(){return function(p){globalThis.__anubis_captured=p;};}," \
    "set:function(v){}});" \
    "globalThis.window=globalThis;globalThis.self=globalThis;" \
    "globalThis.navigator={hardwareConcurrency:4};" \
    "globalThis.document={readyState:'complete',addEventListener:function(){}," \
    "dispatchEvent:function(){},cookie:''};" \
    "globalThis.location={pathname:'/'};" \
    "globalThis.setTimeout=function(){return 0;};" \
    "globalThis.clearTimeout=function(){};" \
    "globalThis.setInterval=function(){return 0;};" \
    "globalThis.clearInterval=function(){};" \
    "globalThis.console={log:function(){},error:function(){},warn:function(){}," \
    "info:function(){}};" \
    "globalThis.fetch=function(){return Promise.reject(new Error('network disabled'));};" \
    "globalThis.Worker=function(){throw new Error('workers disabled');};" \
    "globalThis.CustomEvent=function(){};"

/* Extract K_epoch from the module script served inside the challenge page.
 * module_js may be either the whole <script type="module"> body (static
 * bundle + dynamic module) or just the dynamic module. */
ANUBIS_EXPORT
int anubis_crowdsec_key(const char *module_js, char *out_key_hex,
                        size_t out_key_cap, int *out_epoch, double timeout_ms,
                        char *errbuf, size_t errbuf_cap) {
#ifdef ANUBIS_HAVE_QUICKJS
    JSRuntime *rt;
    JSContext *ctx;
    JSValue r, g, cap, key, ep;
    crowdsec_irq irq;
    const char *ks = NULL;
    double ms = timeout_ms > 0.0 ? timeout_ms : 2500.0;
    int rc = ANUBIS_OK;
    int i;
    int epoch = 0;

    if (errbuf && errbuf_cap) {
        errbuf[0] = '\0';
    }
    if (!module_js || !out_key_hex || out_key_cap < 65) {
        return ANUBIS_ERR_ARG;
    }

    rt = JS_NewRuntime();
    if (!rt) {
        return ANUBIS_ERR_INTERNAL;
    }
    JS_SetMemoryLimit(rt, 128u << 20);
    JS_SetMaxStackSize(rt, 512u << 10);
    irq.deadline = now_seconds() + ms / 1000.0;
    irq.timed_out = 0;
    JS_SetInterruptHandler(rt, crowdsec_interrupt, &irq);

    ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return ANUBIS_ERR_INTERNAL;
    }

    r = JS_Eval(ctx, CROWDSEC_PRELUDE, strlen(CROWDSEC_PRELUDE),
                "<crowdsec-prelude>", JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(r)) {
        rc = ANUBIS_ERR_INTERNAL;
        goto fail;
    }
    JS_FreeValue(ctx, r);

    r = JS_Eval(ctx, module_js, strlen(module_js), "<crowdsec-module>",
                JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(r)) {
        rc = irq.timed_out ? ANUBIS_ERR_TIMEOUT : ANUBIS_ERR_INTERNAL;
        goto fail;
    }
    JS_FreeValue(ctx, r);

    g = JS_GetGlobalObject(ctx);
    cap = JS_GetPropertyStr(ctx, g, "__anubis_captured");
    if (JS_IsNull(cap) || JS_IsUndefined(cap)) {
        rc = ANUBIS_ERR_ARG;
        goto fail_cap;
    }
    key = JS_GetPropertyStr(ctx, cap, "key");
    ep = JS_GetPropertyStr(ctx, cap, "epoch");
    ks = JS_ToCString(ctx, key);
    if (!ks || strlen(ks) != 64) {
        rc = ANUBIS_ERR_ARG;
        goto fail_key;
    }
    for (i = 0; i < 64; i++) {
        char c = ks[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F'))) {
            rc = ANUBIS_ERR_ARG;
            break;
        }
        out_key_hex[i] = c;
    }
    if (rc == ANUBIS_OK) {
        out_key_hex[64] = '\0';
        JS_ToInt32(ctx, &epoch, ep);
        if (out_epoch) {
            *out_epoch = epoch;
        }
    }

fail_key:
    if (ks) {
        JS_FreeCString(ctx, ks);
    }
    JS_FreeValue(ctx, key);
    JS_FreeValue(ctx, ep);
fail_cap:
    JS_FreeValue(ctx, cap);
    JS_FreeValue(ctx, g);
    if (rc == ANUBIS_OK) {
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return rc;
    }
fail:
    if (errbuf && errbuf_cap) {
        if (rc == ANUBIS_ERR_TIMEOUT) {
            snprintf(errbuf, errbuf_cap, "timed out after %.0f ms", ms);
        } else {
            JSValue e = JS_GetException(ctx);
            const char *s = JS_ToCString(ctx, e);
            if (s) {
                snprintf(errbuf, errbuf_cap, "%s", s);
                JS_FreeCString(ctx, s);
            }
            JS_FreeValue(ctx, e);
        }
    }
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return rc;
#else
    (void)module_js;
    (void)out_key_hex;
    (void)out_key_cap;
    (void)out_epoch;
    (void)timeout_ms;
    if (errbuf && errbuf_cap) {
        snprintf(errbuf, errbuf_cap, "built without QuickJS");
    }
    return ANUBIS_ERR_UNSUPPORTED;
#endif
}

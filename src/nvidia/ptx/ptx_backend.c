/*
 * ptx_backend.c -- the PTX tier inside libanubis_solver.so.
 *
 * The static kernels (SHA-256 and the HashX interpreter) are embedded and
 * driven directly by ptx_loader.c. This file adds the missing half: it takes
 * a live HashX state, exports the program, emits the program-specialized PTX
 * with ptx_hashx_jit.c, and hands it to the driver to JIT. That is the C
 * replacement for the gen_hashx_ptx_jit.py + ctypes path, so the library can
 * reach the ~24x kernel without Python at run time.
 *
 * A generated kernel is cached by the program it was built from: a second
 * challenge with the same program reuses the module, a different one pays the
 * driver JIT (about 0.3 s on a T4) once.
 */

#define _POSIX_C_SOURCE 199309L

#include "ptx_loader.h"

#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "hashx.h"
#include "ptx_hashx_jit.h"
#include "nvidia/sass/sass_jit.h"

#define JIT_MAX_INSTR 512

static pthread_mutex_t g_jit_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_jit_sig;      /* signature of the last prepare attempt */
static uint64_t g_active_sig;   /* signature loaded in the loader right now */
static int g_jit_ready;
static int g_jit_last_ok;
static double g_jit_last_gen_ms;

/* Recently used program-specialized modules. The active module belongs to the
 * loader; when the next challenge needs a different one the active module is
 * detached into this LRU instead of being unloaded. A revisit is then a module
 * pointer swap rather than a driver JIT + cubin/module load. */
#define HX_CACHE_MAX 64

typedef struct {
    uint64_t sig;
    ptx_hx_module *mod;
    unsigned long stamp;
} hx_cache_entry;

static hx_cache_entry g_hx_cache[HX_CACHE_MAX];
static unsigned long g_hx_stamp;

static int hx_cache_size(void) {
    const char *s = getenv("ANUBIS_PTX_HASHX_CACHE");
    long n;
    if (s == NULL || *s == '\0') {
        return 32;
    }
    n = strtol(s, NULL, 10);
    if (n < 0 || n > HX_CACHE_MAX) {
        return 32;
    }
    return (int)n;
}

static void cache_put_locked(uint64_t sig, ptx_hx_module *mod) {
    int limit = hx_cache_size();
    int slot = -1;
    int lru = 0;

    if (mod == NULL) return;
    if (sig == 0 || limit <= 0) {
        anubis_ptx_hashx_free_module(mod);
        return;
    }
    for (int i = 0; i < HX_CACHE_MAX; i++) {
        if (g_hx_cache[i].mod != NULL && g_hx_cache[i].sig == sig) {
            /* Same program already cached: replace the stale module. */
            anubis_ptx_hashx_free_module(g_hx_cache[i].mod);
            g_hx_cache[i].mod = mod;
            g_hx_cache[i].stamp = ++g_hx_stamp;
            return;
        }
    }
    for (int i = 0; i < limit; i++) {
        if (g_hx_cache[i].mod == NULL) {
            slot = i;
            break;
        }
        if (g_hx_cache[i].stamp < g_hx_cache[lru].stamp) lru = i;
    }
    if (slot < 0) {
        slot = lru;
        anubis_ptx_hashx_free_module(g_hx_cache[slot].mod);
    }
    g_hx_cache[slot].sig = sig;
    g_hx_cache[slot].mod = mod;
    g_hx_cache[slot].stamp = ++g_hx_stamp;
}

static ptx_hx_module *cache_take_locked(uint64_t sig) {
    for (int i = 0; i < HX_CACHE_MAX; i++) {
        if (g_hx_cache[i].mod != NULL && g_hx_cache[i].sig == sig) {
            ptx_hx_module *m = g_hx_cache[i].mod;
            g_hx_cache[i].mod = NULL;
            g_hx_cache[i].sig = 0;
            g_hx_cache[i].stamp = 0;
            return m;
        }
    }
    return NULL;
}

/* Move the loader's active JIT module into the cache (or free it when the
 * cache is disabled). Safe to call when the interpreter is active. */
static void stash_active_locked(void) {
    ptx_hx_module *mod;
    if (g_active_sig == 0) return;
    mod = anubis_ptx_hashx_detach();
    cache_put_locked(g_active_sig, mod);
    g_active_sig = 0;
}

static uint64_t fnv1a(uint64_t h, const void *data, size_t n) {
    const unsigned char *p = (const unsigned char *)data;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ull;
    }
    return h;
}

static int env_off(const char *name) {
    const char *e = getenv(name);
    return e != NULL && e[0] != '\0' && e[0] == '0';
}

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

/* 1 when a device can run the JIT. This is the availability question; the
 * policy question is anubis_ptx_hashx_jit_enabled(). */
int anubis_ptx_hashx_jit_available(void) {
    return anubis_ptx_available();
}

/* ANUBIS_PTX_HASHX_JIT=0 selects the interpreter instead of the specialized
 * kernel. Both are the PTX backend; the benchmark runs one, then the other. */
int anubis_ptx_hashx_jit_enabled(void) {
    return !env_off("ANUBIS_PTX_HASHX_JIT");
}

/*
 * Is the specialized kernel worth its compile for this difficulty?
 *
 * Measured on one Tesla T4: the interpreter (hashx_interp.cubin, now embedded
 * so it loads with no JIT at all) does 2^32 nonces in ~75 s, i.e. 57 MH/s. The
 * specialized kernel does 1.43 GH/s but pays the driver JIT first: ~0.25 s for
 * the current ~35 KB module (0.263 s measured for the older 45 KB one).
 *
 * Expected work at difficulty d is 2^d hashes, so
 *     interpreter:  2^d / 57e6
 *     JIT:          0.25 + 2^d / 1.43e9
 * and the two cross at 2^d ~= 1.5e7, d ~= 24. Below that the compile costs more
 * than the work it removes -- and Anubis ships low difficulties, so this is the
 * common case, not a corner. That is the whole reason not to recompile every
 * challenge: at d=20 the interpreter finishes in 18 ms, the JIT path in 251 ms.
 *
 * ANUBIS_PTX_HASHX_JIT=0 still forces the interpreter everywhere;
 * ANUBIS_PTX_HASHX_JIT_MIN_DIFF=<d> moves the crossover.
 */
#define HASHX_JIT_MIN_DIFF_DEFAULT 24

int anubis_ptx_hashx_jit_enabled_for(int difficulty) {
    const char *s;
    long min_diff = HASHX_JIT_MIN_DIFF_DEFAULT;

    if (!anubis_ptx_hashx_jit_enabled()) {
        return 0;
    }
    /* Direct SASS generation costs about 0.25 ms and needs no ptxas or driver
     * JIT, so when the device is SM75 the specialized kernel wins at every
     * difficulty. Keep the PTX-JIT threshold only for the fallback path. */
    if (!env_off("ANUBIS_SASS_HASHX_JIT") &&
        anubis_ptx_hashx_sass_available()) {
        return 1;
    }
    if (difficulty < 0) {
        return 1;
    }
    s = getenv("ANUBIS_PTX_HASHX_JIT_MIN_DIFF");
    if (s != NULL && *s != '\0') {
        char *end = NULL;
        long v = strtol(s, &end, 10);
        if (end != NULL && *end == '\0' && v >= 0 && v <= 64) {
            min_diff = v;
        }
    }
    return (long)difficulty >= min_diff;
}

const char *anubis_ptx_hashx_backend_info(void) {
    return anubis_ptx_hashx_jit_enabled() ? anubis_ptx_hashx_jit_info()
                                          : anubis_ptx_hashx_info();
}

double anubis_ptx_hashx_jit_last_gen_ms(void) {
    return g_jit_last_gen_ms;
}

int anubis_ptx_hashx_jit_failed(void) {
    return g_jit_last_ok == 0;
}

/*
 * Prepare the specialized kernel for `state`.
 *
 * Returns 0 when the JIT is loaded (or was already loaded), -1 on failure;
 * on failure the interpreter stays in place, so the caller can either use it
 * or fall through to another backend. Caller must hold g_jit_mu.
 */
static int prepare_locked(const uint64_t keys[4], const uint32_t *prog,
                          uint32_t instructions) {
    uint64_t sig = 1469598103934665603ull;
    char *ptx = NULL;
    size_t len = 0;
    const char *target = getenv("ANUBIS_PTX_TARGET");
    const char *version = getenv("ANUBIS_PTX_VERSION");
    double sass_ms = 0.0;
    ptx_hx_module *cached;

    sig = fnv1a(sig, keys, sizeof(uint64_t) * 4u);
    sig = fnv1a(sig, &instructions, sizeof(instructions));
    sig = fnv1a(sig, prog, sizeof(uint32_t) * 4u * (size_t)instructions);

    if (g_active_sig != 0 && sig == g_active_sig) {
        return 0;
    }
    if (g_jit_ready && sig == g_jit_sig && !g_jit_last_ok) {
        return -1;
    }

    /* A program compiled earlier in this process: just swap the module. */
    cached = cache_take_locked(sig);
    if (cached != NULL) {
        int ok;
        stash_active_locked();
        if (anubis_ptx_hashx_set_program(keys, prog, instructions) != 0) {
            anubis_ptx_hashx_free_module(cached);
            ok = 0;
        } else if (anubis_ptx_hashx_attach(cached) != 0) {
            ok = 0; /* attach already frees the handle on failure */
        } else {
            ok = 1;
        }
        if (ok) {
            g_jit_ready = 1;
            g_jit_last_ok = 1;
            g_jit_last_gen_ms = 0.0;
            g_jit_sig = sig;
            g_active_sig = sig;
            return 0;
        }
        g_jit_ready = 1;
        g_jit_last_ok = 0;
        g_jit_sig = sig;
        g_active_sig = 0;
        return -1;
    }

    /* Different program. Keep the old one around if the cache has room. */
    stash_active_locked();
    g_jit_ready = 0;
    g_jit_last_ok = 0;
    g_jit_last_gen_ms = 0.0;

    /* Direct SASS first: the cubin is generated in this process and the
     * driver only loads it.  Any rejection falls through to the PTX path. */
    if (!env_off("ANUBIS_SASS_HASHX_JIT") &&
        anubis_ptx_hashx_sass_available()) {
        size_t cubin_len = 0;
        char *cubin;
        double t0 = now_ms();

        cubin = anubis_hashx_sass_generate(keys, prog, instructions,
                                           &cubin_len);
        sass_ms = now_ms() - t0;
        if (cubin != NULL) {
            int ok = anubis_ptx_hashx_set_program(keys, prog, instructions) == 0 &&
                     anubis_ptx_hashx_load_cubin(cubin, cubin_len) == 0;
            anubis_hashx_sass_free(cubin);
            if (ok) {
                g_jit_last_gen_ms = sass_ms;
                g_jit_ready = 1;
                g_jit_sig = sig;
                g_jit_last_ok = 1;
                g_active_sig = sig;
                return 0;
            }
        }
    }

    {
        double t0 = now_ms();

        if (anubis_ptx_hashx_jit_generate(keys, prog, instructions,
                                          (target && *target) ? target : "sm_75",
                                          (version && *version) ? version : "7.5",
                                          "hashx_kernel", &ptx, &len) != 0) {
            g_jit_last_gen_ms = now_ms() - t0;
            g_jit_ready = 1;
            g_jit_sig = sig;
            g_active_sig = 0;
            return -1;
        }
        g_jit_last_gen_ms = sass_ms + (now_ms() - t0);
    }
    if (anubis_ptx_hashx_set_program(keys, prog, instructions) != 0 ||
        anubis_ptx_hashx_load_ptx(ptx) != 0) {
        anubis_ptx_hashx_jit_free(ptx);
        g_jit_ready = 1;
        g_jit_sig = sig;
        g_active_sig = 0;
        return -1;
    }
    anubis_ptx_hashx_jit_free(ptx);
    g_jit_ready = 1;
    g_jit_sig = sig;
    g_jit_last_ok = 1;
    g_active_sig = sig;
    return 0;
}

/*
 * Solve one HashX challenge with the program-specialized kernel.
 *
 * `use_jit` selects the specialized kernel (1) or the interpreter (0); the
 * benchmark uses both, the library uses the former. Returns 0 hit, 1 range
 * exhausted, -1 unavailable/failure, exactly like the loader.
 */
int anubis_ptx_hashx_solve_state(const void *state, size_t state_size,
                                 int difficulty, uint64_t max_nonce,
                                 double budget_ms, int use_jit,
                                 uint32_t *out_nonce, char out_hex[65],
                                 double *out_ms) {
    uint64_t keys[4];
    uint32_t prog[4 * JIT_MAX_INSTR];
    size_t instructions = 0;
    int rc;

    if (state == NULL || out_nonce == NULL || out_hex == NULL) {
        return -1;
    }
    (void)budget_ms;
    if (hashx_export(state, state_size, keys, prog, &instructions) != 0 ||
        instructions == 0 || instructions > JIT_MAX_INSTR) {
        return -1;
    }
    if (!anubis_ptx_available()) {
        return -1;
    }

    pthread_mutex_lock(&g_jit_mu);
    if (use_jit) {
        if (prepare_locked(keys, prog, (uint32_t)instructions) != 0) {
            pthread_mutex_unlock(&g_jit_mu);
            return -1;
        }
    } else {
        stash_active_locked();
        g_jit_ready = 0;
        if (anubis_ptx_hashx_set_program(keys, prog,
                                         (uint32_t)instructions) != 0 ||
            anubis_ptx_hashx_use_interpreter() != 0) {
            pthread_mutex_unlock(&g_jit_mu);
            return -1;
        }
    }
    rc = anubis_ptx_hashx_solve(difficulty, 0, max_nonce, out_nonce, out_hex,
                                out_ms);
    pthread_mutex_unlock(&g_jit_mu);
    return rc;
}

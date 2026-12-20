# GPU backends

GPU use is **opt-in** and every GPU result is re-verified with the reference
implementation; on a mismatch the search silently falls back to the CPU. The
CPU is always built.

Detection order for a given algorithm: **CUDA → PTX → raw i915 → Level Zero →
Vulkan → OpenCL → TPU → CPU** (only the backends compiled into the library and
present at runtime). On Intel gen12lp the raw i915 path is preferred over the
vendor user-space stacks because it runs the hand-written gen12lp kernels
without them (and is faster than the OpenCL path on the Iris Xe).

## One file, every machine

`make universal` compiles every backend whose toolchain/headers exist into one
`libanubis_solver.so`, and the file loads anywhere because every vendor library
is `dlopen()`ed:

- CUDA is linked with `-cudart=static` (`CUDA_RUNTIME=static`, the default), so
  `libcudart` is not a `DT_NEEDED`; with no NVIDIA driver the backend reports
  "no device" instead of the loader failing.
- Level Zero, Vulkan, OpenCL and the PJRT TPU plugin are resolved with
  `dlopen()` at first use, each cached.
- The Level Zero API header is vendored
  (`src/intel/levelzero/level_zero/ze_api.h`), so no `libze-dev` is needed to
  build the Intel path.

`make universal` prints a row per backend (`yes`, or `no` with the reason);
`make universal STRICT=1` turns a skip into an error. `make report` prints what
the `.so` on disk contains, and `python3 anubis_solver.py --backends` prints the
same table including what this machine can use right now.

| backend | build time | runtime |
|---|---|---|
| CUDA | `nvcc` (CUDA toolkit) | NVIDIA driver; cudart is embedded |
| raw i915 | `drm/i915_drm.h` (libdrm-dev) | `/dev/dri/renderD128` + i915 kernel driver |
| Level Zero | vendored `ze_api.h` (or `libze-dev`) | `libze_loader.so.1`, Intel GPU driver + IGC |
| Vulkan | `vulkan/vulkan.h` | `libvulkan.so.1` and an ICD (`mesa-vulkan-drivers`, vendor driver) |
| OpenCL | `CL/cl.h` | `libOpenCL.so.1` and an ICD |
| TPU | nothing | `libtpu.so`, found via `ANUBIS_TPU_LIB` or the loader path |

If the headers are missing the backend is simply not compiled; see
[troubleshooting.md](troubleshooting.md).

## Which flag for which algorithm

| algorithm | env var | backends tried |
|---|---|---|
| Argon2id | `ANUBIS_GPU_ARGON2=1` | CUDA, Level Zero, Vulkan |
| HashX | `ANUBIS_GPU_HASHX=1` | CUDA |
| HashX (Intel iGPU, raw i915) | `ANUBIS_I915_HASHX=1` | raw i915 |
| HashX (Intel iGPU, Level Zero) | `ANUBIS_L0_HASHX=1` | Level Zero |
| HashX (portable) | `ANUBIS_VULKAN_HASHX=1` | Vulkan |
| SHA-256 (`sha256`/`wasm-sha256`, `fast`/`slow`) | on by default | CUDA, PTX, raw i915, Level Zero, Vulkan, OpenCL |

The raw i915, Level Zero and Vulkan HashX kernels are correct but slower than
the CPU on an Iris Xe, hence their separate flags. Raw i915 is the fastest of
the three GPU HashX paths. Its runtime JIT reaches 41.93 MH/s fixed work
(15.35 MH/s for the interpreter) and 7.58 MH/s in the library's find-hit
benchmark (2.90 MH/s for the interpreter), but is still below the CPU's
40.86 MH/s find-hit number. See `results/hashx-i915-jit-irisxe-2026-12-20.json`.

## Benchmark and choose a backend

The dispatch order is a default, not a measurement. The library can time the
candidates and keep the winner per algorithm:

```c
char json[65536];
anubis_benchmark_all(3000, json, sizeof(json));   /* report only */
anubis_autotune_all(3000, json, sizeof(json));    /* report + apply fastest */
anubis_set_preferred_backend("sha256", "opencl"); /* explicit pin */
```

```python
s = AnubisSolver()
print(s.benchmark_backends("sha256", budget_ms=3000))  # every backend
s.autotune_backends(budget_ms=3000)                     # set each fastest
s.set_backend("meatrider", "opencl")
print(s.get_backends())  # {'fast': 'opencl', ...}
```

From the CLI:

```sh
python3 anubis_solver.py --benchmark 3000   # report, keep the current picks
python3 anubis_solver.py --autotune 3000    # report + save the fastest
python3 anubis_solver.py --set-backend sha256=opencl
```

`benchmark` runs a fixed challenge per algorithm at a difficulty large enough
to cover dispatch overhead, warm-starts GPU pipelines, and reports
`{"algorithm": ..., "fastest": ..., "results": [{"backend": ..., "rate": ...}]}`
in hashes/second. `autotune` additionally sets and saves the fastest backend.
The saved file is `~/.config/anubis-solver/backends.json` (respects
`XDG_CONFIG_HOME`), so the CLI, the Python client and the Firefox native host
agree. `set_backend(..., "auto")` restores the built-in order.

Backend names are `cpu`, `cuda`, `ptx`, `i915`, `levelzero`, `vulkan`, `opencl`, `tpu`,
and for `meatrider` the kernel names (`avx2`, `shani`, ...). A preference is
tried first; if it is unavailable or fails, the normal CPU fallback still
applies, so a mis-set preference cannot wedge a solve.

## Useful environment variables

| variable | effect |
|---|---|
| `ANUBIS_NO_CUDA` | disable the CUDA backend |
| `ANUBIS_NO_I915`, `ANUBIS_I915=0` | disable the raw i915 backend |
| `ANUBIS_NO_LEVELZERO` | disable Level Zero |
| `ANUBIS_NO_VULKAN` | disable Vulkan |
| `ANUBIS_NO_OPENCL` | disable OpenCL |
| `ANUBIS_NO_TPU` | disable the TPU backend |
| `ANUBIS_TPU_LIB` | path or soname of the PJRT plugin (`libtpu.so`) |
| `ANUBIS_TPU_WINDOW` | nonces per TPU window (default 131072, max 262144) |
| `ANUBIS_TPU_MIN_WORK` | minimum expected nonces before a TPU window is worth it (default 2^28: every new challenge pays a ~1.3 s StableHLO compile, so 2^16 would buy 0.2 ms of search with it) |
| `ANUBIS_CPU_AFFINITY` | `pcores` (default), `off`, or a mask (`0,2,4,6`) |
| `ANUBIS_CUDA_MIN_WORK` | minimum nonces before a CUDA launch is worth it |
| `ANUBIS_L0_CHUNK`, `ANUBIS_VULKAN_CHUNK`, `ANUBIS_I915_CHUNK` | SHA-256 nonces per dispatch |
| `ANUBIS_I915_MIN_WORK` | minimum expected nonces before a raw-i915 dispatch is worth it (default 2^16 for `sha256`, 2^20 for `fast`/`slow`) |
| `ANUBIS_L0_ARGON2_LANES` | concurrent Argon2id hashes on Level Zero (default 64) |
| `ANUBIS_VULKAN_ARGON2_LANES` | concurrent Argon2id hashes on Vulkan (default 64) |
| `ANUBIS_I915_HASHX` | enable HashX on the raw i915 backend (opt-in) |
| `ANUBIS_I915_HASHX_JIT` | default on; `0` selects the SIMD16 HashX interpreter instead of the runtime JIT |
| `ANUBIS_CUDA_HASHX_CHUNK`, `ANUBIS_I915_HASHX_CHUNK`, `ANUBIS_L0_HASHX_CHUNK`, `ANUBIS_VULKAN_HASHX_CHUNK` | HashX nonces per dispatch |
| `ANUBIS_OPENCL_CHUNK`, `ANUBIS_OPENCL_HASHX_CHUNK` | OpenCL dispatch sizes |
| `ANUBIS_OPENCL_SPIRV` | build SHA-256 from the embedded OpenCL-SPIR-V blob instead of OpenCL C (experimental) |
| `ANUBIS_OPENCL_SPIRV_PATH` | load a different `.spv` file instead of the embedded blob |
| `ANUBIS_GPU_NO_VERIFY=1` | skip the CPU re-check of GPU hits (benchmarking only) |
| `ANUBIS_TPU_NO_VERIFY=1` | skip the CPU re-check of TPU hits (benchmarking only); also via `anubis_set_tpu_verify(0)` |

### OpenCL SPIR-V (experimental)

OpenCL can ingest SPIR-V on OpenCL 2.1+ (`clCreateProgramWithIL`) or with
`cl_khr_il_program` (`clCreateProgramWithILKHR`), but it is the **OpenCL
dialect**: `OpCapability Kernel`, the `Kernel` execution model, the `OpenCL`
memory model and `OpenCL.std`, not the `Shader`/`GLCompute`/`GLSL.std.450`
dialect used by the Vulkan kernels. The optional SHA-256 port in
`src/opencl/sha256_pow.spv` is that OpenCL dialect, generated from the
OpenCL C kernel with clang and llvm-spirv.

It is **not faster on the Iris Xe**, so it is opt-in and not used by the
autotuner:

| SHA-256 backend | sustained rate |
|---|---:|
| OpenCL C | ~344–365 Mhash/s |
| OpenCL SPIR-V | ~252–256 Mhash/s |

The OpenCL C kernel is about 1.35–1.45× faster on this driver; the SPIR-V ingestion
path appears to go through a less optimized backend. A hand-written OpenCL
SPIR-V kernel might change the absolute number, but this experiment says the
ingestion path itself is not a shortcut. Regenerate the blob with
`tools/build_opencl_spirv.sh` (needs `clang`, `llvm-spirv` and `spirv-val`),
or point `ANUBIS_OPENCL_SPIRV_PATH` at another module. The shared benchmark is
`python3 tools/bench_opencl_spirv.py`.

Argon2id needs ~19 MiB of device memory per concurrent hash (64 lanes ≈ 1.3 GB).

Every accepted GPU hit is re-computed once on the CPU before it is returned.
That is a single hash per hit (not per candidate): 13.7 ms for Argon2id and
0.08 ms for HashX on a T4 host, so `--no-verify-gpu` only saves time when a hit
is found inside one GPU batch (about 10% at d6–d10 on 2× T4).

The TPU has its own switch, `anubis_set_tpu_verify(0)` or
`ANUBIS_TPU_NO_VERIFY=1`, which does **not** affect the other backends; it
inherits `ANUBIS_GPU_NO_VERIFY` when neither is set. Turning it off removes
only the core's second hash: `anubis_tpu_solve()` always derives the winning
digest on the host, because the StableHLO module returns a lane flag rather
than a digest.

## What we measured

| backend | hardware | Argon2id | HashX |
|---|---|---|---|
| CUDA | 2× Tesla T4 | ~1750 h/s | ~70–110 MH/s |
| Vulkan | Intel Iris Xe | ~230–330 h/s | error |
| Level Zero | Intel Iris Xe | ~200–290 h/s | ~2–3 MH/s |
| CPU | 1 thread | ~40 h/s | ~4 MH/s |

The 2026-12-20 HashX run on the Iris Xe measured the raw-i915 runtime JIT at
41.93 MH/s fixed work (4,194,304-nonce dispatch; the interpreter measured
15.35 MH/s) and 7.58 MH/s in the library's find-hit benchmark, with Vulkan at
1.30 MH/s and CPU at 40.86 MH/s. The earlier interpreter-only run is in
`results/hashx-i915-irisxe-2026-12-20.json`; the JIT measurements are in
`results/hashx-i915-jit-irisxe-2026-12-20.json`.

Full tables, per-version numbers and raw JSON live in [SPEED.md](../SPEED.md)
and `results/`.

## Boost, and what the clock actually does

An iGPU clocks itself. On the Iris Xe in this laptop the floor is 100 MHz, the
idle clock 300 MHz, and the boost clock 1400 MHz; the driver raises it under
load, on its own schedule. There is **no i915 ioctl for a frequency**, so a
library cannot request one — the only lever is the sysfs floor,
`/sys/class/drm/cardN/gt_min_freq_mhz`, which is root-only on a stock system.

The library still reports and, where permitted, uses it:

```c
int anubis_gpu_freq_mhz(void);          /* current clock, 0 if no Intel GPU */
int anubis_gpu_boost(int enable);       /* 1 pins the floor at boost, 0 restores */
const char *anubis_gpu_power_state(void); /* JSON: card, clocks, writable, profile */
```

```python
s = AnubisSolver()
s.gpu_power_state()   # {'card': 'card1', 'cur_mhz': 300, 'max_mhz': 1400, ...}
s.gpu_boost(True)     # 0 when it pinned, -1 with EACCES on a stock system
s.gpu_freq_mhz()      # 1400 while hashing, 300 when idle
```

`ANUBIS_GPU_BOOST=1` runs the pin at library load. On this laptop it returns
`EACCES`: the sysfs files are `root:root 0644`. A udev rule can grant it if you
want the pin without root:

```
SUBSYSTEM=="drm", KERNEL=="card[0-9]*", RUN+="/bin/chown miku6 /sys/class/drm/%k/gt_min_freq_mhz"
```

What the clock costs, measured with `python3 tools/bench_gpu_boost.py`
(OpenCL/IGC sha256, difficulty 24, performance platform profile active):

| | MH/s | clock |
|---|---:|---|
| first solve, cold GPU | 168.5 | 300 → 1400 MHz |
| steady state (median) | 245.6 | 1100–1150 MHz |

So the ramp is 1.46x on a 40 ms solve, and the sustained clock sits below the
1400 MHz ceiling (power/thermal, even in the performance profile). If you are
benchmarking a GPU, discard the first solve — it measures the governor, not the
kernel.

## Raspberry Pi 5

Mesa's V3DV driver is detected but the compute kernels do not produce verified
digests there yet, so everything falls back to the CPU (Argon2id ≈ 29 h/s on
one core, ≈ 46 h/s on two). See [SPEED.md](../SPEED.md).

## OpenCL

The OpenCL backend is wired for SHA-256 and is the last GPU link in the chain:
it is used when no vendor backend answers, or when `ANUBIS_OPENCL=1` asks for
it by name. `ANUBIS_NO_OPENCL=1` turns it off. Devices that report themselves
as CPUs (pocl) are refused, because the hand-written SIMD kernels are faster.

It carries its own kernel, `src/opencl/sha256_pow.cl`, rather than reusing the
Level Zero one: the Anubis `sha256` challenge uses 32 bytes of `randomData`, so
the message is a partial block plus nonce, while the Level Zero kernel only
takes whole 64-byte blocks (its params struct is baked into a precompiled
SPIR-V blob). The OpenCL kernel takes the leftover bytes in `pre[]`/`pre_len`.

Measured on the Iris Xe (gen12lp, 96 EUs) through Intel NEO + IGC 2.16, against
the same challenge served by `betterAnusbis --algorithm sha256 --difficulty 26`
(one work-item per nonce, 64 lanes per workgroup):

| backend | difficulty 26 solve | M hashes/s |
|---|---|---|
| OpenCL (Intel NEO) | 236-296 ms | 260-268 |
| Vulkan (same GPU) | ~4 s | ~70 |
| CPU, 4 threads (the CLI default) | 3.6-9.1 s | 19.5 |
| CPU, 1 thread (`bench_gpu.py`) | | 5.0-5.6 |

`ANUBIS_OPENCL_CHUNK` sets the dispatch size (default 4 Mi work-items) and
`ANUBIS_OPENCL_MIN_WORK` the work threshold below which the CPU wins anyway.
`ANUBIS_OPENCL_DEBUG=1` prints one line per dispatch, which is the honest way
to see whether the GPU actually did the work.

`python3 tools/bench_gpu.py` prints one row per backend. Read it with care on a
machine without the vendor backends: the row labelled `level zero` there is the
OpenCL fallback, because Level Zero is not compiled in when
`level_zero/ze_api.h` is absent, and a row whose env only disables CUDA and
Vulkan still ends up at the last GPU link, which is this one.

A caveat worth knowing: this backend had never been exercised before, and the
first run of it found `clCreateBuffer` called with its size and flags arguments
swapped, so no device buffer was ever created and every search returned
"exhausted". Results are now checked for `CL_SUCCESS` and the backend reports
itself unavailable instead of pretending to have searched.

Mesa's `rusticl` needs `RUSTICL_ENABLE=iris` and is very slow to compile the
Argon2id kernel; a vendor ICD (Intel NEO, NVIDIA, AMD) is the intended target.

## Raw i915 (Intel gen12lp, no Mesa/OpenCL/NEO)

`src/i915/i915_raw.c` is a self-contained SHA-256 and HashX backend for Intel Xe-LP
(gen12lp: Iris Xe / Tiger Lake / Rocket Lake / Alder Lake / DG1). It opens
`/dev/dri/renderD128`, creates a private i915 VM and context, and submits a
batch carrying the gen12lp compute state (STATE_BASE_ADDRESS, MEDIA_VFE_STATE,
the interface descriptor, surface states and the GPGPU walker) together with a
hand-written gen12lp kernel: `sha256_pow_sha.asm` for mode 1 (raw 4-byte
nonce), `sha256_pow_fast.asm` for mode 0 (decimal nonce) and `hashx_pow.asm`
for the SIMD16 HashX interpreter. HashX also has a runtime JIT: it compiles
the exported challenge program into a straight-line gen12lp kernel from
preassembled units in `src/i915/hashx_jit_templates.h`, with the eight 64-bit
HashX registers kept in GRF r64..r95. The assembly and JIT units are generated
and assembled with IGA by `tools/gen_i915_asm.py`; the normal build needs only
`drm/i915_drm.h`, and the run-time path needs only the i915 kernel driver.
Mesa, libdrm, OpenCL, Level Zero, Vulkan, IGC and IGA are not linked or opened
at run time.

`make` auto-detects the headers (`I915=auto`); `make I915=0` skips the backend.
Regenerating the embedded kernels is `make i915-kernel`, which needs `iga64`
(for example from libigc2-tools) on the build machine and writes
`src/i915/sha256_pow_{sha,fast}.asm`, `src/i915/hashx_pow.asm` and
`src/i915/i915_kernel.h`, plus `src/i915/hashx_jit_templates.h`. This is a
build-time step only;
`tools/gen_i915_asm.py --selftest` checks the SHA block construction, division
mags, SHA ring and HashX kernel structure without IGA. The SHA-256 path is
work-threshold gated like the others; the HashX path is opt-in with
`ANUBIS_I915_HASHX=1` and uses the JIT by default (`ANUBIS_I915_HASHX_JIT=0`
selects the interpreter). Pick either explicitly with
`solver.set_backend("sha256", "i915")` / `solver.set_backend("hashx", "i915")`,
the CLI `--set-backend`, or the backend-preference API.

Three quirks of the i915 compute path are worth writing down, because each one
looks like a kernel bug:

1. **The execbuffer out-fence is not a completion fence for the asynchronous
   GPGPU walker.** The batch ends with a `PIPE_CONTROL` post-sync store and the
   backend polls the 64-bit value it writes before reading results.
2. **The first request on a fresh VM context can return before it executes.**
   The backend primes the context with a harmless no-op request on its own GEM
   object and never relies on that first fence.
3. **`STATE_COMPUTE_MODE` (header `0x61050000`, payload `0x00180010`) is part
   of the gen12lp preamble.** Without it the compiler's global-id derivation
   breaks (some nonces disappear and others are duplicated).

Fixed-work throughput on the Iris Xe (ADL GT2), 4 Mi nonces per dispatch,
median of 15 runs after 3 warm-ups, performance platform profile active (the
run-to-run spread was about 10-15%, mostly the GPU clock):

| workload | raw i915 (hand-written asm) | OpenCL (NEO) | Vulkan |
|---|---:|---:|---:|
| `sha256` one nonce per work-item | **296.0 MH/s** | 271.1 MH/s | 204.3 MH/s |
| `fast` (decimal nonce) | **284.5 MH/s** | 232.6 MH/s | 198.5 MH/s |

For HashX on the same Iris Xe, the fixed-work 4 Mi-nonce dispatch measures
**41.93 MH/s** for the runtime JIT and **15.35 MH/s** for the interpreter
(9 measured runs after 3 warm-ups, difficulty 64). The JIT is 2.73x the
interpreter; the CPU is still faster for HashX (40.86 MH/s find-hit in the
library benchmark). The JIT notes, SWSB handoff and fallback rules are in
[src/i915/README.md](../src/i915/README.md).

These are medians of three complete runs; the best run reached 318.6 MH/s
(`sha256`) and 292.8 MH/s (`fast`). The previous IGC-compiled raw-i915 kernel
measured 268.1/226.2 MH/s with OpenCL at 258.3/227.2 MH/s in the same
fixed-work benchmark, so the hand-written kernels are no longer at parity with
OpenCL: they are faster on both workloads, particularly the decimal path. The
kernel design, ABI, ISA notes and references are in
[src/i915/README.md](../src/i915/README.md). The per-solve tables are in
[SPEED.md](../SPEED.md). The fixed-work benchmark is
`python3 tools/bench_backend_fixed.py --backends i915,opencl,vulkan --reps 15`.

`ANUBIS_I915_CHUNK` sets the dispatch size (default adaptively from the
difficulty, capped at 4 Mi), and `ANUBIS_NO_I915=1` / `ANUBIS_I915=0` disable
the backend. The internal launch state is compared against a reference driver
capture (Mesa's `genxml` field layouts and Intel's NEO encoder are the written
references); the code itself builds the state from those definitions rather
than replaying a recording.

## VPU (Intel NPU): not a backend

Core Ultra's neural accelerator also speaks Level Zero (`ZE_INIT_FLAG_VPU_ONLY`,
`ZE_DEVICE_TYPE_VPU`), but as **graph blobs** (`zeGraphCreate`) compiled by
Intel's Driver Compiler, not as modules you can hand SPIR-V to. So unlike
`levelzero_sha256.c`, there is no kernel to dispatch, and no `vpu` backend
exists. `make vpu-probe` is the first-contact check — it reports whether the
machine has a VPU at all and whether its driver would accept our SPIR-V
sha256 kernel. Details and the measurement that decided this:
[vpu.md](vpu.md).

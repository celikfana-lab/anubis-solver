# PTX kernels for Anubis SHA-256

Hand-written PTX for the two SHA-256 proof-of-work paths and for the HashX
interpreter. PTX is NVIDIA's documented intermediate ISA, so `ptxas` can
assemble these directly; unlike SASS there is no control-word/scheduler problem
(see `../sass/README.md`).

These are complete kernels: all 64 SHA-256 rounds, the message schedule,
the difficulty check and result reporting. They are not stubs.

They are also **inside `libanubis_solver.so`** now. `tools/embed_ptx.py`
turns the checked-in `.ptx` files into `ptx_embedded.h`; `ptx_loader.c` JITs
that text through the CUDA driver, so the library needs no cubin directory,
no `ptxas` and no `nvcc` at run time.

The **precompiled sm_75 cubins** are embedded beside the PTX. A cubin is what
`ptxas` already produced, and `cuModuleLoadData()` takes one as-is, so on a
Tesla T4 the fixed kernels (SHA-256, the HashX interpreter) load with **no
driver JIT at all** instead of paying ~0.1-0.3 s per module per process. The
PTX stays embedded as the fallback: a cubin only loads on the arch it was built
for and on a driver new enough for the toolkit, so anything else falls back to
the JIT (set `ANUBIS_PTX_VERBOSE=1` to see when). Regenerate both with
`python3 tools/embed_ptx.py`; `build_ptx.sh` rebuilds the cubins.

The per-challenge HashX kernel is the one module this library still compiles at
run time (its PTX is unique per challenge, so it cannot be precompiled).
`ANUBIS_PTX_JIT_FAST=1` asks the driver to trade code quality for compile time
(`CU_JIT_FAST_COMPILE`, plus `ANUBIS_PTX_JIT_OPT=<0..4>` for
`CU_JIT_OPTIMIZATION_LEVEL`). It is off by default: measure `bench_ptx` with and
without it on the target card before turning it on. `ptx_backend.c` builds the
program-specialized HashX kernel in C (`ptx_hashx_jit.c`) and wires it into
the core's HashX dispatch, so the 24x kernel no longer needs Python either.

On SM75 the same backend first emits a complete SASS cubin with the local
assembler in [`../sass`](../sass) (`sass_jit.c`) and loads that with
`cuModuleLoadData`; ptxas and the driver PTX compiler never run for that path.
The SASS kernel uses the same `hashx_kernel` ABI and results layout, so the
loader drives either implementation unchanged.  If the cubin is rejected, or
`ANUBIS_SASS_HASHX_JIT=0` is set, the PTX JIT above is the fallback.

The same assembler also emits the fixed SHA-256 mode-1 kernel
(`sha256_opt_kernel`, the 17-parameter IMAD/`one` ABI, ILP=1).  On an all-SM75
machine `ptx_loader.c` generates it once and swaps it in for the optimized SHA
module; `ANUBIS_SASS_SHA256=0` disables the override and keeps the PTX/cubin
path.  Mode 0 (decimal nonce) still uses `sha256_pow`.  The SASS kernel shares
the 304-byte `ptx_results` layout, so the host loop is unchanged.  It passes
the edge-case test in [`tests/test_sha_sass.c`](../../../tests/test_sha_sass.c)
and is ~5% slower than the ptxas IMAD ILP=2 cubin on a T4 at 1200 MHz (2.57 vs
2.71 GH/s kernel-only); `SPEED.md` has the instruction-level comparison and
explains what is and is not causing the difference.

## Files

| File | Description |
|---|---|
| `sha256_pow.ptx` | Both modes (`fast`/`slow` decimal nonce and `sha256` u32 nonce). Block + schedule in local memory. |
| `sha256_opt.ptx` | Mode 1 only, register-only message schedule, `ILP=2` by default. **Generated** -- see below. |
| `sha256_opt_loop.ptx` | The same kernel wrapped in a grid-stride loop, so a thread hashes many nonce groups. **Generated**. |
| `hashx_interp.ptx` | The HashX interpreter: SipHash expansion, the 11 opcodes, finalisation, leading-zero-bit test. **Generated**. |
| `altcha_sha512.ptx` | Altcha SHA-384/SHA-512: one thread per counter, `cost` chained rounds, prefix check, hit reporting. **Generated**. |
| `altcha_sha256.ptx` | The same for SHA-256 (32-bit words, 64 rounds). **Generated**. |
| `gen_altcha_ptx.py` | Generates `altcha_sha512.ptx` and, with `--algo sha256`, `altcha_sha256.ptx`. |
| `test_altcha_ptx.py` | Runs the Altcha kernel in `ptxsim` against hashlib (both algorithms, block/padding edges, odd-nibble prefixes). |
| `test_altcha_ptx_gpu.py` | The same kernel through the library on a real GPU, with counters/s and compressions/s (needs `make`). |
| `altcha_gpu_selftest.py` | Clone-only GPU self-test: drives the checked-in PTX with ctypes, checks K[0..3], 8 digest rows, the hit path and rates; runs the C loader test when the `.so` exists. |
| `gen_hashx_ptx_jit.py` | Generates a program-specialized HashX kernel from the exported program: the 512 instructions unrolled, `r[0..7]` in real registers. |
| `gen_opt_ptx.py` | Generates `sha256_opt.ptx` for `--ilp 1|2|4`. |
| `gen_hashx_ptx.py` | Generates `hashx_interp.ptx`. |
| `build_ptx.sh` | Assembles both kernels to `cubin/` with `ptxas`. |
| `ptx_loader.c` | Driver-API loader (`cuModuleLoadData`) with the scalar ABI below, SHA-256 and HashX. Compiled into `libanubis_solver.so`. |
| `ptx_loader.h` | Its public entry points. |
| `ptx_backend.c` | The library side: exports a live HashX state, builds the JIT, caches it by program, falls back to the interpreter. |
| `ptx_hashx_jit.c`/.h | The C port of `gen_hashx_ptx_jit.py` (byte-identical output, checked by `test_hashx_ptx_jit_c.py`). |
| `ptx_embedded.h` | Generated: the `.ptx` text as C strings, compiled into the `.so`. `python3 tools/embed_ptx.py`. |
| `bench_ptx.c` | The C benchmark that links the `.so`; this is what the Kaggle job runs. |
| `test_hashx_ptx_jit_c.py` | C emitter vs the Python generator, 5 programs. |
| `kaggle_gpu_c/` | The 2x T4 Kaggle job: builds the tree, runs `build/bench_ptx`. |
| `hashx_shim.c` | ctypes wrapper around the CPU HashX reference (`../../hashx/hashx.c`). |
| `ptxsim.py` | Minimal PTX interpreter used only by the offline tests. |
| `test_ptx.py` | Executes both SHA-256 kernels and checks every digest against `hashlib`. |
| `test_hashx_ptx.py` | Executes the HashX interpreter and checks every digest against `hashx_hash()`. |
| `test_hashx_ptx_jit.py` | The same for the unrolled kernel, over three programs (14 checks). |
| `kaggle_bench_ptx.py` | SHA-256 benchmark: builds, then reports exact MH/s and digests. |
| `kaggle_ab.py` | A/B harness: rebuilds per configuration, runs each in its own process, reports kernel-only GH/s and the SM clock. |
| `kaggle_bench_hashx_ptx.py` | HashX benchmark: same, plus the CPU reference rate and the speedup. |
| `kaggle_bench_hashx_ptx_jit.py` | Interpreter vs program-specialized PTX vs `cuda_hashx.cu`, one session, with a driver-JIT time. |
| `bench_argon2id_ptx.py` | Emits `cuda_argon2.cu` as PTX, loads it through the driver, and compares it with the CUDA runtime and CPU. |
| `kaggle_hashx/` | `kaggle kernels push` job that clones and runs the HashX benchmark on a T4. |
| `kaggle_hashx_jit/`, `kaggle_sha256_t4/`, `kaggle_module_probe/` | JIT, SHA-256 and kernel-module probes for Kaggle. |
| `cubin/` | Built cubins. |

`sha256_opt.ptx` and `hashx_interp.ptx` are generated. Do not edit them;
change the generators and regenerate. The C emitter is a port of the JIT
generator, so a change to either must be made in both (the parity test fails
otherwise):

```bash
python3 gen_opt_ptx.py --ilp 2 > sha256_opt.ptx
python3 gen_opt_ptx.py --ilp 2 --loop > sha256_opt_loop.ptx
python3 gen_hashx_ptx.py > hashx_interp.ptx
python3 gen_altcha_ptx.py > altcha_sha512.ptx
# the JIT is generated per challenge, at run time:
python3 gen_hashx_ptx_jit.py --seed-hex HEX > hashx_jit.ptx
```

`--imad-add` emits every add as `mad.lo.u32 d, a, %one, b` (or `%one, 0xK` for
the round constant) with `one` a kernel parameter fixed at 1, so ptxas cannot
fold it and the add issues as `IMAD` on the FMA pipe instead of `IADD3` on the
ALU pipe. SHA-256 is ALU-bound (the 637 shifts and 348 `LOP3` can only run
there), so this is the only lever left on IPC. It changes the kernel signature
(one extra `u32` before `results_ptr`), so cubins built with it need a loader
that passes that argument; `ptx_loader.c` does, selected by `ANUBIS_PTX_IMAD`.

`--imad-reg-only` restores the older behaviour (register adds move, the `0xK`
constants stay on `IADD3`). It exists only so `ANUBIS_PTX_IMAD=2` can A/B the
two variants on one card.

## Building

```bash
export PATH="/path/to/cuda/bin:$PATH"
cd src/nvidia/ptx
./build_ptx.sh sm_75 2          # T4: sm_75, ILP=2
# -> cubin/sha256_pow.cubin, cubin/sha256_opt_ilp2.cubin,
#    cubin/sha256_opt_loop_ilp2.cubin, cubin/hashx_interp.cubin
```

The third argument is a `-maxrregcount` cap (`0` = let ptxas choose), and
`PTX_OUT_DIR` redirects the output, which is what `kaggle_ab.py` uses to keep one
directory per configuration:

```bash
./build_ptx.sh sm_75 1 32        # 32 regs, 0 spills at ILP=1
PTX_OUT_DIR=/tmp/cfg ./build_ptx.sh sm_75 1
```

`ptxas` from the `nvidia-cuda-nvcc-cu12` wheel works if there is no toolkit:

```bash
PTXAS=$(python3 -c 'import nvidia.cuda_nvcc, os; print(os.path.join(os.path.dirname(nvidia.cuda_nvcc.__file__), "bin", "ptxas"))')
```

## Kernel ABI

Both entry points take flat scalar parameters and write hits through
`results_ptr`:

```
sha256_pow_kernel / sha256_opt_kernel(
    u32 mid0..mid7, u32 prefix_len, u32 mode, u32 use_le,
    u32 difficulty, u32 check_bits, u32 base, u32 count, u64 results_ptr)
```

`mode` is 0 for the decimal-nonce challenge, 1 for the fixed u32 nonce.
`use_le` selects little- or big-endian nonce bytes (mode 1 only).
`check_bits` is 0 for difficulty in nibbles and 1 for bits.
`base + count` never exceeds `2^32 - 1`.

```c
typedef struct {
    uint32_t count;
    uint32_t pad[3];
    uint32_t nonces[8];
    uint32_t hashes[8][8];   /* 8 big-endian words, as u32 */
} ptx_results;               /* 304 bytes */
```

A thread claims a slot with `atom.global.add.u32` on `count`; at most eight
hits are stored per launch. Every digest is re-verified by
`src/core/anubis_solver.c` before it is accepted.

HashX uses the same results struct. `hashx_interp.ptx` takes the four SipHash
keys, a pointer to the exported program (`hashx_export()`, 16 bytes per
instruction), the instruction count, the difficulty in leading zero bits and
the nonce range:

```
hashx_kernel(u64 k0..k3, u64 prog_ptr, u32 code_size, u32 difficulty,
             u32 base, u32 count, u64 results_ptr)
```

The driver API for it is:

```c
int anubis_ptx_hashx_available(void);
int anubis_ptx_hashx_set_program(const uint64_t keys[4], const uint32_t *prog,
                                 uint32_t instructions);
int anubis_ptx_hashx_solve(int difficulty, uint64_t start, uint64_t max_nonce,
                           uint32_t *out_nonce, char out_hex[65], double *out_ms);
```

### Altcha SHA-384 / SHA-512

Altcha's proof is `key = SHA^cost(salt || nonce || counter)` with the counter a
big-endian u32, and every round hashes the previous digest in full (48 bytes
for SHA-384, 64 for SHA-512). The kernel is one thread per counter: the
`cost` rounds are a serial chain inside that thread, so the grid supplies the
parallelism and `cost` only lengthens each thread.

```
altcha_kernel(
    u64 base_ptr, u32 base_len, u32 is384, u32 cost, u32 key_len,
    u64 prefix_ptr, u32 prefix_len, u32 prefix_nibble,
    u32 base, u32 count, u64 results_ptr)
```

`prefix_nibble` is the odd hex digit (`0..15`) or `16` for none. The device
buffer is one allocation: results at 0, `salt || nonce` at 0x1000, the prefix
bytes at 0x2000.

```
struct altcha_results {
    u32 count; u32 pad[3];
    struct { u32 counter; u32 zero; u8 key[64]; } hits[8];   /* at offset 16 */
};
```

The loader entry point is

```c
int anubis_ptx_altcha_solve(const uint8_t *base, uint32_t base_len,
                            int is384, uint32_t cost, uint32_t key_len,
                            const uint8_t *prefix, uint32_t prefix_len,
                            int prefix_nibble, uint64_t start,
                            uint64_t count, double budget_ms,
                            uint64_t *out_counter, char out_hex[129],
                            double *out_ms);
```

and the core re-derives every reported key before accepting it. Only the v3
u32 counter is done here; v1's decimal-text counter stays on the CPU.

The round constants must be addressed with `mov.u64 %rk, c_k512`, not
`cvta.const`: `ld.const` takes the const-space address, and the generic one
`cvta.const` produces read back as zero on a T4. The kernel dumps `K[0..3]`
at `results+0x800` and `altcha_gpu_selftest.py` checks it before anything else.

Measured on a Colab T4 (`results/altcha-sha512-t4-2026-12-10.json`): 94M
counters/s at cost 1 and ~100M compressions/s at cost 10.

### Program-specialized HashX (the JIT)

A HashX program is fixed for the whole challenge, so the generator can unroll
it instead of interpreting it. There are now two implementations of the same
emitter: `gen_hashx_ptx_jit.py` (reference and offline tests) and
`ptx_hashx_jit.c` (what the library calls at run time). Their output is
byte-identical, which `test_hashx_ptx_jit_c.py` checks over five programs. The `r[0..7]` index is known at code
generation time, so the eight 64-bit registers become ordinary PTX registers:
`ptxas` (12.9, `-arch=sm_75`) reports **38 registers, 0 bytes of stack and 0
spills**, against 56 registers, a 96-byte frame and 20 `LDL` + 19 `STL` per
hash for the interpreter. A `BRANCH` target is a compile-time label; the
replayed body is a back-edge behind a per-thread predicate (`%pbe`), so it is
emitted once instead of twice. The 16 duplicated bodies and the unconditional
jumps over them are gone: for the same program the PTX is **35,666 bytes**
against 45,711, and the assembled `.text` is **36,096 bytes** against 48,384
(sm_75, 16 bytes/instruction), with two fewer registers. The entry point and
results ABI are identical, so the same loader drives both.

```c
int anubis_ptx_hashx_load_ptx(const char *ptx);   /* driver-JITs, replaces the interpreter */
const char *anubis_ptx_hashx_jit_info(void);
```

The driver compiles the PTX on `cuModuleLoadData`, so no `ptxas` is needed at
run time; a 45 KB blob took 263 ms on a Colab T4. Call
`anubis_ptx_hashx_set_program()` first for the keys and code size, then
`anubis_ptx_hashx_load_ptx()`.

Measured on one Colab Tesla T4 (`results/hashx-ptx-jit-colab-2026-12-02.json`):
**1,512.1 MH/s** for the JIT (best of three; 1,384.5 in an earlier run) against
**61.7 MH/s** for the interpreter and **60.2 MH/s** for the CUDA interpreter, so
**24.5x** the interpreter and **25.1x** CUDA on identical work. Every digest was
checked against `hashx_hash()`; the 12- and 16-bit searches returned the first
real solution (548 and 30948). A cold driver JIT took 263 ms; a second load in
the same runtime took 1 ms from the driver's cache.
### Argon2id: PTX parity, because the wall is memory

Argon2id (`m=19456 KiB, t=2, p=1`) is 19 MiB per nonce. `bench_argon2id_ptx.py`
emits the existing CUDA kernel with `nvcc -ptx`, loads the 810 KB module with
`cuModuleLoadData`, and runs the same grid (one 64-thread block per nonce, 128
lanes). On one Colab T4:

| implementation | H/s |
|---|---:|
| `argon2-cffi`, one process | 33.3 |
| CUDA runtime backend | 1,145.1 |
| **PTX, driver-JITed** | **1,155.4 (1.009x CUDA)** |

Digests for nonces 0, 1, 7 and 123456 match `argon2-cffi`. Parity is the
expected answer: the kernel is bound by random global-memory traffic, not by
instruction selection, and there is no interpreter overhead to remove as there
was with HashX. More in-flight hashes did not help either: 256 lanes
(4.75 GiB) measured 1,128.5 H/s, 2.4% below 128 lanes, so the kernel is at its
latency/occupancy plateau and the backend's 128-lane cap is not the limit. A
faster Argon2id needs a different block/thread mapping, not the ISA.
Raw data: `results/argon2id-ptx-t4-2026-12-02.json`.

Note that this PTX is compiler-generated from `cuda_argon2.cu`; it is not a
hand-written Argon2id.

## Using the library

The PTX tier is compiled in by the normal build, with or without a CUDA
toolkit:

```bash
make                 # embeds the kernels, no ptxas needed
make bench-ptx       # the C benchmark
./build/bench_ptx --reps 3 --out /tmp/bench_ptx.json
```

`make CUDA=0` is the useful configuration for measuring PTX: it removes the
`nvcc`-built sibling so the PTX path is the NVIDIA backend, not the fallback.

The standalone loader still works if you want to drive one cubin by hand:

```bash
gcc -O2 -shared -fPIC -o libanubis_ptx_loader.so ptx_loader.c -lcuda
```

If the machine has `ptxas` but no driver headers (Kaggle images do), gcc needs
`-I` on the CUDA include directory, or `-DANUBIS_MIN_CUDA_H` to use the
bundled `cuda_min.h`:

```bash
gcc -O2 -shared -fPIC -DANUBIS_MIN_CUDA_H -o libanubis_ptx_loader.so \
    ptx_loader.c -lcuda
```

If there is also no `libcuda.so` to link against (Kaggle again: the driver
library is only present at run time), build with `-DANUBIS_DLOPEN_CUDA` and no
`-lcuda`. The loader then resolves the driver entry points with
`dlopen("libcuda.so.1")` + `dlsym`:

```bash
gcc -O2 -shared -fPIC -DANUBIS_DLOPEN_CUDA -o libanubis_ptx_loader.so \
    ptx_loader.c
```

Then set `ANUBIS_PTX_DIR` to the directory holding the cubins and call
`anubis_ptx_solve()` / `anubis_ptx_available()`.

| Variable | Default | Effect |
|---|---|---|
| `ANUBIS_PTX` | unset | `1` forces SHA-256 onto PTX even when a CUDA kernel exists |
| `ANUBIS_PTX_HASHX` | unset | `1` enables the HashX accelerator (with `ANUBIS_GPU_HASHX`) |
| `ANUBIS_PTX_HASHX_JIT` | `1` | `0` uses the interpreter instead of the specialized kernel |
| `ANUBIS_PTX_DIR` | `.` | Directory holding cubins; the embedded text is the fallback |
| `ANUBIS_PTX_ILP` | `2` | Selects `sha256_opt_ilp<N>.cubin` (1, 2 or 4) |
| `ANUBIS_PTX_IMAD` | `1` if cc < 10, else `0` | `1` loads `sha256_opt_imad_ilp<N>.cubin` (every add on the FMA pipe); `2` loads `sha256_opt_imadreg_ilp<N>.cubin` (register adds only, for A/B); `0` forces the plain kernel. On by default only where the integer pipe is still a separate 16-lane unit — on Blackwell (cc 10+) the same variant costs 19% more instructions, so the default flips to `0` there. Falls back to the plain kernel if the cubin is missing |
| `ANUBIS_PTX_CHUNK` | `1<<22` | Nonces per launch per device (max `1<<24`) |
| `ANUBIS_PTX_BLOCK` | `256` | Threads per block, clamped to 32..1024 and to a multiple of 32 |
| `ANUBIS_PTX_LOOP` | `1` | Nonce groups per thread. Above 1 it loads `sha256_opt_loop_ilp<N>.cubin` and sizes the grid to `count/(block*ILP*loop)`; if that cubin is missing it falls back to one group per thread rather than under-covering the range |

## Why PTX instead of SASS

| | SASS | PTX |
|---|---|---|
| Documented | no | yes (PTX ISA) |
| Official assembler | no | `ptxas` |
| Portable across SMs | no | yes (recompiled per arch) |
| Control word | chosen by the scheduler | `ptxas` handles it |

## Verification

No GPU is required to check these kernels. `test_ptx.py` runs the actual PTX
through `ptxsim.py` and compares to `hashlib`:

```bash
python3 src/nvidia/ptx/test_ptx.py
```

It checks:

- mode 1 with little- and big-endian nonces, including `0xfffffffe`;
- mode 0 decimal nonces of 1, 2, 3, 6 and 10 digits;
- nibble and bit difficulty, that each stored hit really has the required
  leading zeros and the reported digest is correct;
- the optimized kernel at ILP=2, both lanes, with 1 and 2 active nonces;
- the grid-stride loop build (`sha256_opt_loop.ptx`) covers a range exactly at
  loop depths 1, 2, 3, 4 and 8, including ranges that are not a multiple of the
  block width, in both nonce byte orders, and its bit-difficulty hits are real;
- that the midstate + padded-tail path agrees with `hashlib` on the full
  message.

The HashX kernel has its own test, which needs `gcc` but no GPU:

```bash
python3 src/nvidia/ptx/test_hashx_ptx.py
```

It builds `libhashx_shim.so` from `src/hashx/hashx.c`, exports a real generated
program, runs the PTX in `ptxsim.py` and checks:

- difficulty 0 digests against `hashx_hash()` for single nonces, the top of the
  u32 range, and eight nonces at once;
- that the number of hits over 400 nonces equals the number of real solutions
  at 4 and 8 leading zero bits, and that every stored hit is one of them;
- the two-block launch geometry (200 nonces) and the eight result slots.

The JIT has its own offline test, which generates and runs three different
programs (so the unrolled opcode mix and every branch target change):

```bash
python3 src/nvidia/ptx/test_hashx_ptx_jit.py
```

It checks 47 single-nonce digests per program (including 2^32-1), a 400-nonce
range, the 4- and 8-bit hit counts, the multi-block geometry and the eight
result slots: 14 checks, every digest against `hashx_hash()`.

`ptxsim.py` is a test aid, not a general emulator: it implements only the
instruction subset these kernels use.

## Performance

## High-difficulty, fixed-work (Colab 1x T4, 2026-12-03)

The short `24`-bit row is clock-ramp limited: the T4 idles at 300 MHz and a
16 ms kernel does not boost it. A full 2^32-nonce scan (difficulty 64, so the
u32 range is exhausted rather than stopped at a hit) gives the sustained
number:

| kernel | 2^32 hashes | rate |
|---|---:|---:|
| SHA-256 PTX, kernel-only | 1.55-1.74 s | 2.46-2.76 GH/s |
| SHA-256 PTX, wall | 1.66-1.91 s | 2.25-2.59 GH/s |
| HashX JIT | 3.00-3.14 s | 1.37-1.43 GH/s |
| HashX interpreter | ~75 s | 57 MH/s |

The JIT is **25x** the interpreter across the whole run (1.430 GH/s against
57.0 MH/s). The per-clock SHA rate is 1.74-1.88 MH/s/MHz depending on the
clock the card actually held. Raw data:
`results/ptx-c-1xt4-colab-2026-12-03.json`.


Measured on a Kaggle T4 (2x, `sm_75`, `monktelv31/anubis-ptx-t4-ab`, 2026-11-18,
`results/ptx-t4-ab-2026-11-18.json`): **2.75 GH/s kernel-only** for the `sha256`
tier on one T4 at 1470 MHz (2.69 GH/s wall, 5.3 GH/s on two).

The interesting part is that 21 configurations land inside 7 % of each other, so
this kernel is at a plateau rather than a tuning point:

| knob | range tried | result |
|---|---|---|
| ILP | 1, 2 | flat (ILP 1 uses 42 regs, ILP 2 uses 64 for 2 nonces) |
| grid-stride loop (`ANUBIS_PTX_LOOP`) | 1, 2, 8, 32 | flat: 2.71 (loop 8) vs 2.73 (loop 1) at ILP 2 / 256 |
| threads per block | 128, 256, 512, 1024 | 512 is ~1 % better than 256, 1024 is worse |
| `-maxrregcount` (occupancy) | 42 (default), 40, 32 | **32 regs is 5 % slower**, so it is not occupancy-starved |

Why it is flat: the integer pipe is the wall. Turing has 64 INT32 lanes per SM,
so an INT instruction retires for two warps per clock, and the kernel needs
1440 SASS instructions per hash:

    40 SM x 1.47 GHz x 2 warp-instr/clk x 32 lanes / 1440 = 2.6 GH/s

and we measure 2.75 GH/s (the ~5 % above the model is the 101 `IMAD` adds that
run on the FP32/FMA pipe instead). 1440 is also the arithmetic floor: 64 rounds
x 15 instructions (three shifts + one `LOP3` per sigma, one `LOP3` each for Ch
and Maj, five adds) + 48 schedule words x 10. So there is no scalar instruction
left to delete, which is why the loop and occupancy knobs do nothing.

Two consequences for anyone tuning this further:

- **Do not chase the "uniform schedule" idea.** Only `w17`, `w19` and `w21` of
  the expanded message are non-varying (`w[j]` depends on `w[j-7]` and `w[j-15]`,
  so an odd word stops being constant as soon as `j-7 >= 16`). The grid-stride
  loop therefore hoists nothing, and the SASS confirms it: 1448 instructions for
  the loop build against 1440 for one hash per thread.
- **Forcing adds onto the FMA pipe does work — for ~1.2x, not 2x.** An earlier
  version of this note said `ptxas` canonicalises `mad.lo.u32 d, a, 1, b` back
  to `IADD3`, byte-identical SASS, and stopped there. That is true of the
  *literal* 1. With a runtime multiplier (`%one`, from the parameter block)
  ptxas cannot fold it, and the code it emits is a different kernel. Counted
  with ptxas 12.9 + `nvdisasm` on sm_75, per hash at ILP=2 — ALU column first,
  because the ALU is the binding constraint:

  | variant | ALU | FMA | total | ALU-bound cycles |
  |---|---:|---:|---:|---:|
  | plain | 1237 | 110 | 1408 | 2474 |
  | `--imad-add --imad-reg-only` | 1094 | 508 | 1648 | 2187 |
  | `--imad-add` (constants too) | 1030 | 572 | 1648 | 2060 |

  The kernel executes *more* instructions and *fewer* ALU instructions, and on a
  16-lane INT pipe the arithmetic roofline for that is 1.20x (1.13x if the `0xK`
  adds stay on `IADD3`).

  **Measured on a Colab T4, 2026-12-09: +5.2 %, not +20 %.** 2.82 GH/s against
  2.68 (`imad=1` vs `imad=0`, best of 3 at 2^29 nonces), or per clock 1.918
  against 1.787 MH/s/MHz. The direction holds — `imad=1` is at or above `imad=0`
  in 9 of 9 rows, and the session's fastest run is `imad=1` — the magnitude does
  not. The same table says why: `imad=1` (1030 ALU/hash) and `imad=2` (1094
  ALU/hash) measure the same 1.918 vs 1.916 MH/s/MHz, so ALU lane occupancy stops
  being the constraint after the first ~287 adds move and the round constants buy
  nothing. If throughput is `1/max(2*ALU, X)`, those two agreeing pins `X` at
  ~2306 cycles per warp-hash — ~1.4 cycles per instruction at 1648
  instructions/hash, which is latency and issue, not lanes. Record:
  `results/ptx-t4-imad-ab-2026-12-09.json`.

  The roofline was right about the pipe and wrong about the size: it counted
  instructions per pipe with no cost term for an IMAD and no latency term, and a
  3-input `IADD3` was already doing two adds in one slot, so "move the adds"
  removes less ALU work than the instruction count suggests. Re-run with
  `colab/sha256_imad_colab.ipynb`, and use `AB_ROUNDS=3`: a 5 % effect does not
  survive the clock drift between sequential runs, and the harness samples
  `clocks.sm` late enough that a row caught mid-downclock looks fast per MHz.
- **On Blackwell the same trick inverts, so do not ship it there.** ptxas 12.9
  targeting `sm_120` produces 1392 instructions per hash at ILP=4 plain, 1416 at
  ILP=2, and **1652** for the `--imad-add` variant — the trick adds 19%
  instructions, which was worth paying only while the ALU was a separate,
  saturated 16-lane pipe. Blackwell unifies FP32/INT32 into 128 lanes per SM
  (32 per partition), so a warp integer instruction retires in one clock and the
  kernel becomes issue- and latency-bound: the right knob moves from "which pipe"
  to ILP and occupancy, which is exactly what a T4 showed to be flat. Build for
  Blackwell with `--arch sm_120` and *without* `--imad-add`:
  `gen_opt_ptx.py --ilp 4 --arch sm_120`. Untested on silicon as of 2026-12-09
  (ZeroGPU hosting needs a paid plan; `colab/zerogpu-sha256/` is the ready app).
- **~1.3x is the arithmetic ceiling, and the practical one is already reached.**
  Each processing block has 16 INT32 and 16 FP32 lanes, so a warp-wide ALU
  instruction costs two clocks. Of the 1237 ALU instructions per hash, ~942 are
  `SHF` and `LOP3` — 6 shifts and 4 boolean ops per round, 6 + 2 per schedule
  word — and neither can issue anywhere but the ALU. 2474/1884 is 1.31x, so once
  every add is on the FMA pipe there would be nothing left to move. In practice
  the measurement above stops at 1.92 MH/s/MHz because the bound is latency
  before it is lanes, so the last 10 % of that 1.31x is not reachable by
  instruction selection. Anything past it needs an SM with a second INT pipe,
  not another PTX instruction.

Compare per clock, not per run: the T4 idles at 300 MHz and boosts to 1590, and
this session ran at 1425-1485 under load. The best configuration is 1.87 MH/s
per MHz; published hashcat 1400 numbers (3.0-3.34 GH/s) work out to 2.0-2.1
MH/s per MHz, i.e. 10-12 % more per clock — and 3.34 GH/s at 1.87 MH/s/MHz would
need 1786 MHz, above the card's 1590 MHz maximum, which is why a same-session,
clock-logged comparison is the only honest one. Use `kaggle_ab.py` for that; it
reports kernel-only GH/s and the SM clock per row.

The HashX interpreter was measured in the same way on 2026-11-17 (kernel
`monktelv31/anubis-hashx-ptx`): **115.4 MH/s** on two T4s over a fixed 128 Mi
nonce range, against 9.7 MH/s for one CPU thread (11.9×). That is level with
the CUDA interpreter (~108 MH/s under the library's dispatch), which is what
the work says it should be. Every digest was checked against `hashx_hash()`.
See `results/hashx-ptx-t4-2026-11-17.json`.

The program-specialized JIT changes the picture: **1,512.1 MH/s on one Colab
T4** against 61.7 MH/s for the interpreter and 60.2 MH/s for CUDA on the same
device (**24.5×** and **25.1×**), with 42 registers and no local memory. That is
~5.3× the TPU's 284.6 MH/s on one T4, and the old "TPU is 2.5× the PTX
interpreter" comparison does not apply to the JIT. At 1,512 MH/s it is also
faster than the SASS JIT's 1,244-1,400 MH/s (19.9-22.4×), and it runs at 55% of
the SHA-256 PTX kernel's 2.75 GH/s. See
`results/hashx-ptx-jit-colab-2026-12-02.json`.

Measure on real hardware by loading the cubins with `ptx_loader.c`; the CUDA
kernels in `../cuda/` are the reference numbers (`fast` ~922 MH/s and `sha256`
~1.7 GH/s on one T4, difficulty 6 / 24 bits, from `results/cuda-t4.json`).

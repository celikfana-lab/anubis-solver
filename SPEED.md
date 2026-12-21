# Speed per challenge tier and per Anubis version

How long the solver needs for each Anubis difficulty tier, and what each
release can actually ask for.

All times below are **expected time on one core** of the test machine, not
best case. A single solve is geometric: with `E[t]` being the expectation, one
run is often faster than that (median ≈ 0.69 × E[t]) and occasionally several
times slower.

## Test setup

| | |
|---|---|
| CPU | Intel i7-1260P (Alder Lake), 16 threads |
| Build | `-O3 -march=native`, SHA-NI (single-block and 8-way multi-buffer) + AVX2 8-way + AVX-512 assembly kernels |
| Threads | 1 (pinned with `taskset -c 0`) |
| Run | `python3 tools/bench_tiers.py --reps 7`, measured 2026-11-11 |
| GPU | Intel Iris Xe (Vulkan, and OpenCL through Intel NEO where noted) |
| Raw data | [`results/speed-tiers.json`](results/speed-tiers.json) |

The per-tier table below was measured before the 2026-12-20 SHA-NI
multi-buffer and AVX2 kernel update; see
[SHA-256 kernel update (2026-12-20)](#sha-256-kernel-update-2026-12-20) for
the current CPU numbers.

The host runs a `powersave` governor on a laptop, so its frequency is not
stable. Rates were estimated from the total number of nonce candidates tested
across repetitions, which is far less noisy than a single solve time. A
desktop/server CPU with a fixed governor will be faster; the relative ordering
between algorithms is what matters.

## Throughput per algorithm (one core)

| algorithm | hashes/second | notes |
|---|---:|---|
| `fast`, `slow` | ~8.3 M/s | AVX2 8-way, one SHA-256 compression per 8 candidates |
| `sha256` (WASM) | ~8.0 M/s | same kernel, fixed 4-byte nonce tail |
| `hashx` (WASM, compiled) | ~3.2 M/s | the challenge's program compiled to wasm in the page |
| `hashx` (WASM, interpreted) | ~0.46 M/s | fallback when the compile cannot run |
| `argon2id` (WASM) | ~15/s | 19,456 KiB and ~65 ms per hash |
| `sha256` (pure JS, browser fallback) | ~0.89 M/s | one nonce per hash, reused padding; ~9x slower than the wasm kernel |
| `hashx` (pure JS, browser fallback) | ~13-15 k/s | BigInt interpreter of the challenge's program; no wasm/WebGPU |
| `argon2id` (pure JS, browser fallback) | ~0.7-1.4/s | ~0.7-1.5 s/hash, 19 MiB; ~9-16x the wasm module |
| `tensor` (WASM, browser) | ~4.2-8.1 GMAC/s | int8 GEMM, SIMD dot; not a hash rate, see below |
| `tensor` (pure JS, browser fallback) | ~0.4-0.7 GMAC/s | same GEMM in JavaScript; ~10-13x slower |
| `fast`, `slow` (pure JS, browser) | ~0.36 M/s |
| `sha256` (Scratch blocks, TurboWarp) | ~1.7 k/s | the same tier written in Scratch blocks; 410,000x below the TPU kernel — see [SHA-256 in Scratch blocks](#sha-256-in-scratch-blocks-the-slow-end) |
| `sha256` (Brainfuck, `src/brainfuck`) | **~30 H/s** | 306.9 MB of generated Brainfuck, 9.0M tokens; 30-38 ms per 68-byte hash on the same i7, ~57x slower than the Scratch project — see [SHA-256 in Brainfuck](#sha-256-in-brainfuck-the-other-slow-end) |
| solver as raw CPython 3.15 bytecode (`src/python`) | **~111 k/s** 64-lane `sha256` solve, 3.2 k/s `fast`, 3.0 k/s `hashx`, 0.81 k/s `meatrider`, ~0.05/s `argon2id` | hand-assembled 3.15 bytecode (26 base opcodes, correct cache slots); same source compiled by CPython measured at parity — see [raw CPython 3.15 bytecode](#raw-cpython-315-bytecode-the-same-source-without-the-compiler) |
| `sha256` (PlayStation 1, 33 MHz MIPS R3000A) | **3.8 k/s** | real PAL console, 2 MB RAM, one 64-byte block per candidate; see [SHA-256 on a PlayStation 1](#sha256-on-a-playstation-1-the-slow-end-with-a-controller) |
| `sha256` (DuckStation, software renderer) | 4.6 k/s | the same binary in an emulator: **20% faster than the console**, because the number is host-bound |
| `sha256` (Dream Multimedia DM500-S, PowerPC 405, software) | **59.3 kH/s** | 252 MHz STBx25xx, 32 MB RAM, 720x576 8bpp vulcanfb; five 5 s difficulty-32 TCP scans after a 3 s warm-up; see [SHA-256 on a Dream Multimedia DM500-S](#sha256-on-a-dream-multimedia-dm500-s) |
| `sha256` (ESP32-S3, SHA accelerator, H0-only scan) | **372.5 k/s** | 240 MHz LX7 + the S3 SHA block engine, one 64-byte block per candidate; 237.3 k/s when the full digest is read. See [SHA-256 on an ESP32-S3](#sha256-on-an-esp32-s3-the-one-block-hardware-engine) |
| `meatrider` (native, one core) | ~0.91 M/s | SHA-256d over an 80-byte Bitcoin header: two compressions per hash, no SHA-NI path |
| `meatrider` (WASM) | ~1.04 M/s | the same `src/meatrider/meatrider.c`, compiled for wasm32 |
| `meatrider` (pure JS, browser fallback) | ~0.12 M/s | three JS compressions per hash — see [`meatrider`: two compressions and a price tag](#meatrider-two-compressions-and-a-price-tag) |
 a fresh padded block per candidate; the nibble challenges have no wasm module |

Correcting an earlier row here: this table used to say `hashx` was 3.6 M/s
"interpreted". It is not. The interpreter measures 0.46 M/s and the 3.2-3.6 M/s
figure is the compiled program, so the row was crediting the interpreter with
the JIT's number. The interpreter is still 1.16x the module Anubis ships
(0.456 M/s against 0.394 M/s), and the compiled path is 8.1x it.

## Tier tables

Anubis' documented light/medium/hard tiers (see the
[WASM challenge docs](https://anubis.techaro.lol/docs/admin/configuration/challenges/wasm)):

### `fast` / `slow` — difficulty in leading zero nibbles

| tier | difficulty | expected hashes | expected time |
|---|---:|---:|---:|
| light | 2 | 256 | 0.1 ms |
| medium | 4 | 65,536 | 9.8 ms |
| hard | 6 | 16,777,216 | 2.01 s |

### `sha256` (WASM) — difficulty in leading zero bits

| tier | difficulty | expected hashes | expected time |
|---|---:|---:|---:|
| light | 8 | 256 | 0.1 ms |
| medium | 16 | 65,536 | 8.7 ms |
| hard | 24 | 16,777,216 | 2.10 s |

The pure-JavaScript fallback (no WebAssembly, or `#pure-js`) is ~9x slower at
the same tiers; the measured table is in
[Pure JavaScript: the sha256 fallback](#pure-javascript-the-sha256-fallback).

### `hashx` (WASM)

The browser now compiles the challenge's program to wasm before hashing it, so
these are the compiled numbers with the interpreter in brackets:

| tier | difficulty | expected hashes | expected time |
|---|---:|---:|---:|
| light | 7 | 128 | 40 µs (281 µs) |
| medium | 15 | 32,768 | 10.3 ms (72 ms) |
| hard | 20 | 1,048,576 | 330 ms (2.3 s) |

The pure-JavaScript fallback is ~13-15k hashes/s, or about 24 ms / 2.44 s /
78 s at these tiers; see [HashX in pure JavaScript](#hashx-in-pure-javascript).

### `argon2id` (WASM)

| tier | difficulty | expected hashes | expected time |
|---|---:|---:|---:|
| light | 2 | 4 | 260 ms |
| medium | 4 | 16 | 1.03 s |
| hard | 6 | 64 | 4.1 s |

`argon2id` is deliberately expensive per attempt, so its observed hashrate is
~15/s per core — and each worker thread needs ~19 MiB, so 16 threads cost
~300 MiB. The pure-JavaScript fallback is ~0.7-1.5 s/hash, or 2.8 s / 11 s /
45 s at these tiers; see
[Argon2id in pure JavaScript](#argon2id-in-pure-javascript). These numbers were 30% faster than reality before the module was
rebuilt; see [the wasm section](#argon2id-in-wasm-why-it-was-2x-slower-and-what-fixed-it).

### `tensor` (WASM, WebNN, pure JS) — difficulty selects the matrix

`tensor` is not a hash tier, so its difficulty is not a bit count. It is the
matrix size: `N = 64 * clamp(difficulty, 2, 16)`, so difficulty 8 is a
512x512x512 int8 product. One challenge is one GEMM and there is no nonce to
search: the digest of the result is the answer, and the server recomputes that
same GEMM to check it.

| difficulty | N | work | wasm kernel | pure JS | C verifier (16 threads) |
|---:|---:|---:|---:|---:|---:|
| 4 | 256 | 0.034 GMAC | 7.9 ms | 82 ms | 3.7 ms |
| 8 | 512 | 0.27 GMAC | 41 ms | 408 ms | 20 ms |
| 12 | 768 | 0.91 GMAC | 112 ms | 1.46 s | 54 ms |
| 16 | 1024 | 2.15 GMAC | 281 ms | 3.44 s | 130 ms |

The wasm kernel runs 4.2-8.1 GMAC/s depending on size (it is memory-bound at
N=256 and compute-bound above 512), the JavaScript GEMM 0.4-0.7 GMAC/s, and
the C verifier is one GEMM on the server, not `2^difficulty` of them. WebNN,
when the browser has it, is a single int8 `gemm` in a graph and is the reason
the tier exists; it is not in the table because this box has no browser that
exposes `navigator.ml`, so any number for it would be invented. See
[the section below](#tensor-one-integer-gemm-and-why-webnn-is-its-real-target).

## Per-version table

The solver's speed does not depend on the Anubis version — only on the
challenge algorithm and difficulty. The version determines *which* algorithms
exist and what the built-in default difficulty is. The last column is the
expected time for that release's default `fast` difficulty (the fallback used
when a policy rule does not set one).

| version | default difficulty | algorithms available | `fast` at default |
|---|---:|---|---:|
| v1.12.1 | 5 | fast | 126 ms |
| v1.13.0 | 5 | fast | 126 ms |
| v1.14.0 | 5 | fast | 126 ms |
| v1.14.1 | 5 | fast | 126 ms |
| v1.14.2 | 5 | fast | 126 ms |
| v1.15.0 | 4 | fast | 8 ms |
| v1.15.1 | 4 | fast | 8 ms |
| v1.15.2 | 4 | fast | 8 ms |
| v1.16.0 | 4 | fast | 8 ms |
| v1.17.0 | 4 | fast | 8 ms |
| v1.17.1 | 4 | fast | 8 ms |
| v1.18.0 | 4 | fast | 8 ms |
| v1.19.0 | 4 | fast | 8 ms |
| v1.19.1 | 4 | fast | 8 ms |
| v1.20.0 | 4 | fast, slow | 8 ms |
| v1.21.0 | 4 | fast, slow | 8 ms |
| v1.21.1 | 4 | fast, slow | 8 ms |
| v1.21.2 | 4 | fast, slow | 8 ms |
| v1.21.3 | 4 | fast, slow | 8 ms |
| v1.22.0 | 4 | fast, slow | 8 ms |
| v1.23.0 | 4 | fast, slow | 8 ms |
| v1.23.1 | 4 | fast, slow | 8 ms |
| v1.24.0 | 4 | fast, slow | 8 ms |
| v1.25.0 | 4 | fast, slow | 8 ms |
| v1.26.0 | 4 | fast, slow | 8 ms |
| v1.26.1 | 4 | fast, slow | 8 ms |
| v1.26.2 | 4 | fast, slow | 8 ms |
| v1.27.0 | 4 | fast, slow | 8 ms |
| v1.28.0 | 4 | fast, slow, sha256, hashx, argon2id | 8 ms |
| v1.28.1 | 4 | fast, slow, sha256, hashx, argon2id | 8 ms |
| v1.28.2 | 4 | fast, slow, sha256, hashx, argon2id | 8 ms |

Pre-release tags follow their era; see
[`results/version-matrix-prereleases.json`](results/version-matrix-prereleases.json).

## GPU (Vulkan)

SHA-256 challenges can run on a Vulkan compute device. The GPU is only used
when the expected work is large enough to cover dispatch overhead; below the
threshold the CPU path runs. Every GPU result is re-verified on the CPU.

Measured on an Intel Iris Xe (i7-1260P), median of 3 runs:

| tier | CPU | GPU | speedup | used by default? |
|---|---:|---:|---:|---|
| `fast` difficulty 4 | 19 ms | ~20 ms | ~1× | no |
| `fast` difficulty 5 | 108 ms | 29 ms | 3.7× | yes |
| `fast` difficulty 6 | 2.27 s | 77 ms | 29× | yes |
| `sha256` 16 bits | 6.7 ms | 3.3 ms | 2× | yes |
| `sha256` 20 bits | 396 ms | 26 ms | 15× | yes |
| `sha256` 24 bits | 1.75 s | 78 ms | 22× | yes |

Default thresholds: `fast`/`slow` difficulty ≥ 5 (16⁵ = 1,048,576 expected
hashes), `sha256` ≥ 16 bits (65,536). Override with
`ANUBIS_VULKAN_MIN_WORK`, disable with `ANUBIS_NO_VULKAN=1`, or force a device
with `ANUBIS_VULKAN_DEVICE=NAME` (`ANUBIS_VULKAN_ALLOW_CPU=1` permits Mesa
lavapipe). The first call in a process pays pipeline creation; the driver's
shader cache usually makes that a few tens of milliseconds.

### Raw SPIR-V assembly kernels (2.80)

The four Vulkan kernels are no longer compiled from GLSL by glslang. They are
checked-in SPIR-V assembly (`src/vulkan/spvasm/*.spvasm`) assembled by
`tools/build_vulkan_spvasm.sh`; the generators are in `tools/spvasm/`, and the
opcode survey of all 899 SPIR-V instructions is in
[`docs/vulkan-spirv-opcodes.md`](docs/vulkan-spirv-opcodes.md).

The port keeps the hot paths in SSA (no local arrays or per-hash calls), turns
the 64-bit add/sub idiom into `OpIAddCarry`/`OpISubBorrow`, uses
`OpUMulExtended`'s low/high members correctly for multiply-high, dispatches the
HashX interpreter with `OpSwitch`, and replaces the digest branch ladder with a
clamped `OpExtInst` GLSL.std.450 `UMin`/`UMax` shift.

Measured with `python3 tools/spvasm/bench_kernels.py <label>` on the same Iris
Xe (ADL GT2, Mesa 25.2), one run each; run-to-run spread is about ±10%:

| Vulkan kernel | glslang | raw assembly | change |
|---|---:|---:|---:|
| `sha256` (decimal nonce) | 96.1 Mhash/s | **141.6 Mhash/s** | 1.47× |
| `meatrider` | 48.6 Mhash/s | **89.4 Mhash/s** | 1.84× |
| `argon2id` | 133 hash/s | **148 hash/s** | 1.11× |
| `hashx` | wrong digests | **8.9 Mhash/s** | fixed |

OpenCL is still faster than the Vulkan path for the tiers it implements on
this iGPU, and this table measures the Vulkan port, not the fastest backend:
`tools/meatrider_backends.py` gives **122.9 Mhash/s for OpenCL** against 72.8
for Vulkan (100 real d23 solves each), and `tools/bench_gpu.py` gives
**152–194 Mhash/s for OpenCL against 114–148 for Vulkan** on sha256 b24/b26.
OpenCL is last in the dispatch chain and has no Argon2id or HashX kernel, so it
is not auto-selected while Vulkan answers; force it with
`ANUBIS_NO_VULKAN=1 ANUBIS_OPENCL=1`, or pin meatrider with
`ANUBIS_MEATRIDER_BACKEND=opencl`. The asm port still matters where OpenCL is
missing or slow, and for the two algorithms OpenCL does not implement.

The benchmark runs at difficulty 255, so no result is stored and the number is
raw hashing throughput; `argon2id` is 64 concurrent lanes. The HashX `glslang`
column is not a speed comparison: that kernel returned the wrong digest (the
two halves of `OpUMulExtended` were swapped, and the dynamic rotate dropped the
cross-word bits), so it was fast and incorrect. The new kernel matches the CPU
interpreter at every tested nonce, and `tools/spvasm/test_parity.py` exercises
all four kernels against independent references.

`argon2id` and `hashx` GPU paths remain opt-in (`ANUBIS_GPU_ARGON2=1`,
`ANUBIS_VULKAN_HASHX=1`) rather than auto-selected; the CPU stays the fallback
on a device whose driver is slow or suspect.

### OpenCL SPIR-V SHA-256 (experimental)

OpenCL 2.1 / `cl_khr_il_program` also accepts SPIR-V, but only the OpenCL
dialect (`Kernel` execution model, `OpenCL` memory model, `OpenCL.std`), not the
Vulkan modules above. The port is compiled from `src/opencl/sha256_pow.cl` with
clang + llvm-spirv and can be selected with `ANUBIS_OPENCL_SPIRV=1`:

| Iris Xe, same harness | SHA-256 |
|---|---:|
| OpenCL C | **344–364 Mhash/s** |
| OpenCL SPIR-V | 252–256 Mhash/s |

It is ~0.73× the OpenCL C kernel on this driver, so it is off by default and
present only to answer the question experimentally. `tools/bench_opencl_spirv.py`
runs both modes back to back.

### Auto-tuned backend per algorithm

`anubis_autotune_all()` (the Firefox panel's **Benchmark & use fastest**
button) measured every backend on this Iris Xe, default threads, 2 s cap per
backend, one run:

| algorithm | fastest | rate | runner-up |
|---|---|---:|---|
| `fast` | OpenCL | **152.0 M/s** | Vulkan 134.8 M/s |
| `sha256` | OpenCL | **173.3 M/s** | Vulkan 140.0 M/s |
| `argon2id` | Vulkan | **192.9 h/s** | CPU 173.8 h/s |
| `hashx` | CPU | **28.9 M/s** | Vulkan 1.3 M/s |
| `meatrider` | OpenCL | **80.3 M/s** | Vulkan 50.6 M/s |

The winners are stored per algorithm and applied on the next solve. The
fixed-challenge benchmark is not the same as a page's difficulty (HashX's
Vulkan kernel pays a large start-up cost at low difficulties), so the per-tier
tables above are still the right place for a specific challenge; this table
answers "which engine should I stop overriding?".


## Dual-Xeon server benchmark

2× Intel Xeon E5-2680 v4 (Broadwell-EP), 28 cores / 56 threads, 64 GB RAM,
no SHA-NI and no GPU — AVX2 only. Measured 2026-11-12:

| threads | `fast` | `sha256` | `argon2id` |
|---:|---:|---:|---:|
| 1 | 11.6 MH/s | 14.4 MH/s | 75 h/s |
| 4 | 43.1 MH/s | 53.0 MH/s | 229 h/s |
| 14 | 133.9 MH/s | 176.8 MH/s | 403 h/s |
| 28 | 214.7 MH/s | 204.9 MH/s | **411 h/s** |
| 56 | **349.6 MH/s** | **407.8 MH/s** | 266 h/s |

Argon2id is memory-bound and peaks at one thread per physical core (28);
hyperthreading makes it slower. SHA-256 keeps scaling to 56 threads.
Single Argon2id hash on one core: 13.3 ms.

Raw data: [`results/server-2026-11-12.json`](results/server-2026-11-12.json).


## Raspberry Pi 5 (Cortex-A76)

ARMv8 SHA-2 hardware path (`src/cpu/arm/neon.s`), 4 cores at 2.4 GHz, 2 GB RAM,
measured 2026-11-12:

| threads | `fast` d6 | `sha256` bits20 | `hashx` d15 | `argon2id` |
|---:|---:|---:|---:|---:|
| 1 | 10.1 MH/s | 12.8 MH/s | 1.63 MH/s | 29.3 h/s |
| 2 | 20.3 MH/s | 25.8 MH/s | 3.25 MH/s | 46.1 h/s |
| 4 | 40.4 MH/s | 43.2 MH/s | **6.35 MH/s** | 41.2 h/s |

**GPU on the Pi 5:** Mesa's V3DV driver (V3D 7.1.10.2) is detected and the
Vulkan backend loads, but neither the SHA-256 nor the Argon2id compute kernel
produces a verifiable digest there yet (the solver falls back to CPU, which is
why the Vulkan and CPU rows match). So Argon2id on the Pi 5 is CPU-only for
now: ~29 h/s on one core, ~46 h/s on two.

The NEON/SHA-2 kernel is ~5× faster than the portable C fallback
(`fast` d6: 1.09 s vs 5.22 s). `ANUBIS_NO_NEON=1` reproduces the fallback.

The HashX JIT is ~5.3× the interpreter: 0.30 / 0.60 / 1.20 MH/s for
1 / 2 / 4 threads with `FB_HASHX_NOJIT=1`. Argon2id is memory-bound and
peaks at two threads on this board.

### NEON/SHA-2 vs OpenSSL on the Pi 5 (2026-12-20)

The current 2.115 tree was built on the same Pi 5 with GCC 14.2.0 and OpenSSL
3.5.7, one thread pinned to one Cortex-A76 core with `taskset -c 0` (ondemand
governor). The 200 single-block correctness cases matched OpenSSL's public
`SHA256_Transform()`, and the kernel cost is the same within noise:

| kernel | ours | OpenSSL |
|---|---:|---:|
| `sha256_block_neon` (one block) | 34.20 ns | 34.38 ns |

SVE2 is not available on Cortex-A76 and the ARM batch path is off by default,
so both solver rows below hash one candidate per block:

| path | `fast` d6 | `sha256` bits 20 |
|---|---:|---:|
| `neon.s` default | **10.09 MH/s** | **12.38 MH/s** |
| `ANUBIS_USE_OPENSSL=1` | 9.90 MH/s | 11.77 MH/s |
| `ANUBIS_NO_NEON=1` (portable C) | 2.11 MH/s | 2.22 MH/s |

So the single-block NEON/SHA-2 kernel is ~4.8x the portable C fallback and
within measurement noise of OpenSSL's ARMv8 SHA-2 assembly. The remaining ARM
headroom is a multi-stream interleaved SHA-2 kernel (the ARM analogue of the
x86 SHA-NI multi-buffer path), not a rewrite of the single-block schedule.


## GitHub arm64 runner (Cobalt 100): `sha256h` vs SVE2

Measured 2026-11-28 on GitHub's hosted arm64 runners — `ubuntu-24.04-arm` and
`ubuntu-22.04-arm`, an Arm Neoverse N2 ("Cobalt 100") at 4 vCPU and 2 GHz
nominal — one thread, `-O3`. The two images agree within noise (262 / 261 ns,
18.6 / 19.4 MH/s); the 24.04 numbers are below.

`python3 tools/bench_arm_isa.py` reproduces this. It is a C harness rather than
a Python one on purpose: one ctypes call is microseconds, roughly 10x the
kernel, so a Python loop measures the FFI boundary instead of the kernel.

| path | per candidate | `sha256` b20 |
|---|---:|---:|
| `src/cpu/arm/neon.s` — one block via `sha256h` (default) | **31 ns** (~62 cycles) | **18.6 MH/s** |
| `src/cpu/arm/sve2.s` — four candidates, `ANUBIS_SVE2=1` | 261-262 ns | 3.9 MH/s |
| ratio | 8.5x slower | 4.8x slower |

The cause is instruction count, not stalls — both paths run at about 2 IPC:

| | instructions | covers |
|---|---:|---|
| `neon.s` | 118 | one block |
| `sve2.s` | 4528 | four candidates (1132 per candidate) |

- `sha256h`/`sha256h2` perform **four SHA-256 rounds per instruction**, so all
  64 rounds are 32 instructions; `sha256su0`/`sha256su1` do the schedule in 24
  more.
- SVE2 has no SHA-2 instruction, so each round is generic vector arithmetic:
  three rotates, Ch, Sigma0, Maj, the adds and a K broadcast — about 45
  instructions per round. Four rounds cost ~180 instructions instead of 5.
- About 40% of the SVE2 kernel is rotate plumbing (`lsr`+`mov`+`lsl`+`orr`,
  1824 of 4528 instructions): SVE2 has no vector `ROR`, and the rotate has to
  go through a scratch register.
- SVE2 also lacks the fused three-input logic that x86 gets from `vpternlogd`
  and Arm from FEAT_SHA3's `EOR3`, so Ch costs 4 instructions and Maj 6, and
  the destructive predication makes `mov` the most frequent instruction (1018
  of 4528).

The four lanes divide the ~38x per-block instruction ratio down to the 8.5x
measured. Wider vectors would help (16 lanes at VL=512 is ~130 cycles per
candidate) but the 256- and 512-bit SVE cores implement SVE1 rather than SVE2,
and every SVE2 core also has the crypto extension. So the SVE2 batch kernel is
off by default and `ANUBIS_SVE2=1` opts in; it exists as the batch path for a
core without FEAT_SHA2, and the `arm64 asm` CI job plus
`tests/test_cpu_sve2.py` keep it correct. Under qemu-user,
`-cpu max,sve-max-vq=1` pins the vector length to 128 bits, which runs the
4-lane path without arm64 hardware.

## ISA comparison

Measured on one Kaggle Xeon core (2.00 GHz, `avx512f/bw/cd/dq/vl`, no SHA-NI),
one thread, Vulkan disabled, 2026-11-12:

| backend | batch width | `fast` d6 | `sha256` b24 |
|---|---:|---:|---:|
| AVX-512 16-way (register schedule) | 16 | **18.49 MH/s** | **25.13 MH/s** |
| AVX-512 16-way (first version) | 16 | 17.40 MH/s | 23.42 MH/s |
| AVX2 8-way | 8 | 11.65 MH/s | 14.23 MH/s |
| SHA-NI single block | — | not present on this host | — |
| portable C | 0 | 3.01 MH/s | 3.17 MH/s |

On a client CPU with SHA-NI but no AVX-512 (Alder Lake laptop), the 2026-12-20
kernels with CPU boost enabled measure SHA-NI 8-way multi-buffer 27.6 MH/s
`fast` d6 vs AVX2 8-way 19.0 MH/s and portable C 3.95 MH/s; the non-batchable
32-byte WASM `sha256` tail uses the SHA-NI single-block path and measures
16.0 MH/s vs 4.38 MH/s with SHA-NI disabled. The dispatch order is therefore
AVX-512 16-way → SHA-NI 8-way multi-buffer → AVX2 8-way → portable C.

`tools/bench_isa.py` and `tools/bench_avx512.py` compare the x86 kernels and
verify every digest against hashlib.
Raw data: [`results/avx512-kaggle.json`](results/avx512-kaggle.json).

### SHA-256 kernel update (2026-12-20)

The SHA-NI single-block schedule was retuned to interleave msg1/msg2/palignr
work between the two SHA256RNDS2 halves. `avx2.s` was rewritten to gather
message words with `vpshufb`, keep a 16-word schedule ring interleaved with the
rounds, use `vpandn`/`vpand` for Ch, and transpose the final state with vector
unpacks. `shani.s` gained an 8-way multi-buffer kernel that interleaves four
pairs of independent SHA-256 states. Correctness was checked against OpenSSL
on 200 random 8-lane batches and 200 random single-block cases.

Kernel microbenchmarks (one pinned i7-1260P core, boost enabled, median of six
alternating warmed trials; ns per block):

| kernel | ours | OpenSSL |
|---|---:|---:|
| SHA-NI single block | 28.1 | 28.3 |
| SHA-NI 8-way multi-buffer | 23.8 | 24.3 |
| AVX2 8-way | 37.2 | 36.7 |

Absolute ns vary with the laptop's clock; the ratios repeated across runs. Our
SHA-NI multi-buffer is 1.56x faster than our AVX2 8-way and 1.18x faster than
our SHA-NI single block.

End-to-end solver throughput on the same core and boost state:

| path | `fast` d6 | `sha256` bits 20 |
|---|---:|---:|
| portable C | 3.95 MH/s | 3.96 MH/s |
| AVX2 8-way (SHA-NI disabled) | 19.0 MH/s | 4.38 MH/s |
| SHA-NI 8-way multi-buffer (default) | **27.6 MH/s** | **16.0 MH/s** |

The `sha256` column uses the 32-byte random WASM payload, which is not
batch-eligible; those rows measure the single-block path (SHA-NI or scalar C).
The `fast` rows use the 8-way batch kernels. The AVX-512 path remains first on
hosts that have it; this CPU does not.

For an A/B comparison, `ANUBIS_USE_OPENSSL=1` routes the CPU SHA-256 paths
through OpenSSL's public `SHA256_Transform()` instead of our assembly. On the
same core it measured 18.4 MH/s `fast` d6 and 12.2 MH/s `sha256` bits 20; the
public OpenSSL entry point is single-block, so it does not use OpenSSL's
internal multi-buffer kernel.

## CUDA (NVIDIA GPUs)

Built automatically when `nvcc` is on PATH (`make CUDA=0` disables it), and
preferred over Vulkan at runtime. `fast`/`slow` and `sha256` run on the GPU;
`argon2id`/`hashx` stay on the CPU.

Measured on Kaggle with 2× Tesla T4, one CPU thread for the CPU column
(2026-11-12):

| workload | CUDA (2× T4) | CPU (1 core) | speedup |
|---|---:|---:|---:|
| `fast` d6 | 922.4 MH/s | 17.6 MH/s | 52× |
| `fast` d7 | 2286.3 MH/s | 16.4 MH/s | 140× |
| `sha256` b24 | 1719.8 MH/s | 22.7 MH/s | 76× |
| `sha256` b26 | 2985.1 MH/s | 22.8 MH/s | 131× |

Both GPUs are used: each round launches a chunk on every visible device and
the earliest hit wins; the CPU re-verifies the digest before accepting it.
`tools/bench_gpu.py` reproduces the table and verifies every digest against
hashlib. Raw data: [`results/cuda-t4.json`](results/cuda-t4.json).

## PTX: hand-written kernels, no nvcc

`src/nvidia/ptx/` holds the SHA-256 kernels written directly as PTX, so
`ptxas` assembles them and nothing else is needed on the build machine. They
are now compiled into `libanubis_solver.so` as embedded text: the library
needs neither a cubin directory nor `ptxas`/`nvcc` at run time, and
`ptx_loader.c` JITs the embedded copy through the driver. The same loader still
builds as a standalone `.so` for the Python harness. Its flat ABI is
`anubis_ptx_solve` plus `anubis_ptx_hashx_*` for HashX. Every digest is
re-verified by the CPU before it counts.

Measured on Kaggle with 2× Tesla T4, `ptxas` 13.0, 2026-11-17. The range is
fixed and a hit is impossible, so MH/s is nonces ÷ wall time — launch and
copy-back included, nothing extrapolated:

| workload | 1× T4 | 2× T4 | scaling |
|---|---:|---:|---:|
| PTX `sha256`, ILP=1 | 2655 MH/s | 5280 MH/s | 1.99× |
| PTX `sha256`, ILP=2 | **2687 MH/s** | 5265 MH/s | 1.96× |
| PTX `sha256`, ILP=4 | 2673 MH/s | **5291 MH/s** | 1.98× |

A later run with kernel-only timing (CUDA events around each launch, so the
results memset, the sync and the copy-back are excluded) and with the grid-stride
loop, threads per block and a register cap all varied, put the same kernel at
**2750 MH/s kernel-only** on one T4 at 1470 MHz, and showed why every knob is
flat: 21 configurations sit inside 7 % of each other, and 32 registers
(full occupancy) is 5 % *slower* than the default 42. The integer pipe is the
wall — 40 SM × 1.47 GHz × 2 warp-instr/clk × 32 lanes ÷ 1440 SASS instructions
per hash = 2.6 GH/s, and 1440 is exactly the arithmetic floor for scalar
SHA-256 (64 rounds × 15 + 48 schedule words × 10) after `ptxas` fuses Ch and Maj
into one `LOP3` each. Per clock that is 1.87 MH/s per MHz, against 2.0–2.1 for
published hashcat 1400 numbers, so compare per clock and per session, never
across them: a T4 idles at 300 MHz and boosts to 1590.

Two devices split the range and scale to ~1.96×, i.e. the PCIe copies are not on
the critical path for a range this size (1–4 M nonces per launch).

These are scan rates from a standalone kernel, like the WASM and SASS tables;
the CUDA rows above are timings of a real search through the library, with
per-chunk dispatch and verification, so the two are not directly comparable —
read the PTX column as "what this kernel does on its own". Verification ran in
the same job: `test_ptx.py` executes every kernel in `ptxsim.py` and matches
every digest against `hashlib` (mode 1 little- and big-endian, decimal nonces
of 1–10 digits, nibble and bit difficulty, both ILP lanes, and the grid-stride
loop at depths 1–8 including ranges that are not a multiple of the block width).

Raw data: [`results/ptx-t4-2026-11-17.json`](results/ptx-t4-2026-11-17.json) and
[`results/ptx-t4-ab-2026-11-18.json`](results/ptx-t4-ab-2026-11-18.json).
Reproduce with `python3 src/nvidia/ptx/kaggle_ab.py` on any CUDA machine, or
`kaggle kernels push -p src/nvidia/ptx/kaggle_hashx` for the HashX job.

### High-difficulty, fixed work: the sustained rate (one T4, 2^32 nonces)

The short rows above are clock-ramp limited: a T4 idles at 300 MHz and a 16 ms
kernel does not boost it. With the kernels embedded in `libanubis_solver.so`
(branch `ptx-c-port`), a full 2^32-nonce scan — difficulty 64, so the u32 range
is exhausted rather than stopped at the first hit — gives the steady-state
number. Colab, 1× Tesla T4, 2026-12-03, block 512, chunk 2^24:

| workload | 2^32 hashes | rate |
|---|---:|---:|
| SHA-256 PTX, kernel-only | 1.55–1.74 s | **2.46–2.76 GH/s** |
| SHA-256 PTX, wall | 1.66–1.91 s | 2.25–2.59 GH/s |
| HashX JIT | 3.00–3.14 s | **1.37–1.43 GH/s** |
| HashX interpreter | ~75 s | 57 MH/s |

The JIT is **25.1x** the interpreter across the full run (1.430 GH/s against
57.0 MH/s), and SHA-256 is at 1.74–1.88 MH/s per MHz depending on the clock the
card actually held. The long run also removes the short-window artifacts that
made the first rows look slower: the 24-bit SHA row at 1.88 GH/s and the 50 ms
JIT rows at 1.25–1.55 GH/s are boost/throttle transients, not kernel ceilings.

Raw data: [`results/ptx-c-1xt4-colab-2026-12-03.json`](results/ptx-c-1xt4-colab-2026-12-03.json).
Reproduce with `python3 src/nvidia/ptx/bench_ptx_high.py --reps 3` on any
machine with one CUDA device (add `--interp` for the 75 s interpreter row).

## Intel GPU: oneAPI Level Zero vs Vulkan

Iris Xe (ADL GT2), one thread driving the GPU, median of 5, 2026-11-12.
Level Zero is preferred over Vulkan when both are available.

| workload | Level Zero | Vulkan | speedup |
|---|---:|---:|---:|
| `fast` d6 | 137.4 MH/s | 104.8 MH/s | 1.31× |
| `sha256` b24 | 155.8 MH/s | 92.5 MH/s | 1.68× |
| CPU (1 core, d6) | — | — | 5.9 MH/s |

Building the backend needs the Level Zero headers (`level_zero/ze_api.h`,
package `libze-dev`); the loader is `dlopen`ed, so the library still loads on
machines without an Intel GPU. At runtime it needs the Intel Level Zero
driver (`libze_intel_gpu.so.1`) and IGC for SPIR-V compilation.

`tools/bench_gpu.py` compares auto / Level Zero / Vulkan / OpenCL / CPU and
verifies every digest against hashlib. Raw data:
[`results/levelzero-irisxe.json`](results/levelzero-irisxe.json).

## Intel GPU: OpenCL (NEO + IGC)

The portable OpenCL backend was wired for SHA-256 in 2026-11-13 and is the
**last** GPU link in the chain (CUDA, Level Zero, Vulkan, OpenCL, CPU): it is
used when no vendor backend answers, or when `ANUBIS_OPENCL=1` asks for it by
name. On this laptop Vulkan answers, so OpenCL only takes over with that
variable set, which is also the only way to see it in the tables below.

End-to-end, through the actual protocol rather than a harness: an
Anubis-compatible gate issued the challenge, the CLI solved it, the protected
page came back, and the digest was checked against hashlib.

| difficulty 26 `sha256`, 64-byte `randomData` | solve | hashes/s |
|---|---:|---:|
| OpenCL (Intel NEO, 96 EUs) | 236 ms | 268 M |
| OpenCL, run 2 | 296 ms | 260 M |
| Vulkan, same GPU | ~4 s | ~70 M |
| CPU, 4 threads (CLI default) | 3.6 s | 19.5 M |
| CPU, 4 threads, run 2 | 9.1 s | 19.6 M |
| CPU, 1 thread (`bench_gpu.py`) | | 5.0-5.6 M |

That is 13x the CLI's four threads and roughly 47x one thread. The gap to
Vulkan is the interesting one: same silicon, 3.7x the throughput. The likely
reason is that the OpenCL kernel is a plain 32-bit 64-round loop while the GLSL
one carries `uvec2` 64-bit emulation, but that has not been isolated by
measurement, so treat it as a hypothesis and not a finding.

Steady-state dispatch cost, `ANUBIS_OPENCL_DEBUG=1` and a 4 Mi work-item chunk:

| chunk | time | rate |
|---|---:|---:|
| 4,194,304 nonces, warm | 14.3-15.5 ms | 270-293 MH/s |
| first dispatch after idle | 50-190 ms | clock ramp, not the kernel |

Per-backend rows from `python3 tools/bench_gpu.py`, 2026-11-13, MH/s:

| workload | auto | vulkan | opencl | cpu (1 thread) |
|---|---:|---:|---:|---:|
| `fast` d6 | 84.0 | 93.9 | 77.4 | 5.8 |
| `fast` d7 | 104.0 | 73.0 | 149.0 | 5.3 |
| `sha256` b24 | 49.6 | 60.0 | 141.1 | 5.0 |
| `sha256` b26 | 59.2 | 78.1 | 179.9 | 5.6 |

Short workloads understate the GPU: each of those rows pays the cold first
dispatch. Read the `level zero` row from that same run with even more care,
because Level Zero is not compiled in here (no `level_zero/ze_api.h`), so that
row ends up at the OpenCL fallback and reports 76-178 MH/s.

Two things this backend needed before it could measure anything at all: its
`clCreateBuffer` was being called with the size and flags arguments swapped, so
no device buffer existed and every search returned "exhausted" without hashing;
and it dispatched one lane per workgroup with a blocking transfer per chunk
(14 MH/s). Devices that report themselves as CPUs (pocl) are refused, since the
AVX2 kernels beat them. Raw data:
[`results/intel-xe-opencl-2026-11-13.json`](results/intel-xe-opencl-2026-11-13.json).

## Intel GPU: raw i915 (no Mesa, OpenCL, NEO, Vulkan or Level Zero)

`src/i915/i915_raw.c` runs hand-written gen12lp kernels through the i915 GEM
uAPI alone: `/dev/dri/renderD128`, a private VM and context, a GPGPU batch with
the gen12lp compute state, and the kernel text embedded in the library
(12.5 KB for SHA-256 mode 1, 14.4 KB for `fast` mode 0, plus the HashX
interpreter and preassembled JIT units). The whole user-space stack (OpenCL
ICD, NEO, Level Zero, Vulkan, Mesa) is gone at run time; only the i915 kernel
driver remains. The assembly is in `src/i915/sha256_pow_{sha,fast}.asm` and
`src/i915/hashx_pow.asm`, assembled with IGA by `tools/gen_i915_asm.py`; the
HashX JIT units are built by `tools/gen_i915_hashx_jit.py`. See
[`src/i915/README.md`](src/i915/README.md).

**Fixed-work throughput**, Iris Xe (ADL GT2, 96 EU, PCI 8086:46a6) on the
performance platform profile, 4,194,304 nonces per dispatch, no hit expected
(`sha256` difficulty 32, `fast` difficulty 10), 15 repetitions after 3
warm-ups. Each cell is the median of a run; the table is the median of three
complete runs (the run-to-run spread was about 10-15%, mostly the GPU clock):

| workload | raw i915 (hand-written asm) | OpenCL (NEO) | Vulkan |
|---|---:|---:|---:|
| `sha256`, one nonce per work-item | **296.0 MH/s** | 271.1 MH/s | 204.3 MH/s |
| `fast`, decimal nonce | **284.5 MH/s** | 232.6 MH/s | 198.5 MH/s |

The table is the median of three complete runs (spread about 10-15%, mostly the
GPU clock; the best run reached 318.6/292.8 MH/s). The previous IGC-compiled
raw-i915 kernel measured 268.1/226.2 MH/s in this fixed-work benchmark, with
OpenCL at 258.3/227.2 MH/s, i.e. parity. The hand-written kernels now beat
OpenCL on both workloads; most of the gain is on the decimal `fast` path
(a 10^4 split followed by two parallel divide-by-10 chains), with a smaller
gain from the 3x16-round loop, the 16-round unrolled tail, interleaved round
scheduling and SIMD16-safe stores. The point remains that the user-space driver
stack is gone from the run-time path: a kernel driver, a few ioctls and an
embedded kernel remain.

The cold-first-dispatch tax is real here too: the first 4 Mi dispatch after
idle measured ~100 MH/s while the clock ramped from 300 MHz; the same dispatch
warm was 270-320 MH/s in the current runs. The boost profile's dynamic clock
reached 950-1050 MHz in the monitor samples (max 1400 MHz). `tools/bench_gpu.py`
solves until a hit, so its per-solve rows depend on where the hit lands and on
the 4 Mi chunk overshoot; the earlier solve-until-hit examples are kept in the
raw-data JSON. Use the fixed-work table for the kernel and
`bench_gpu.py --reps` for the end-to-end solve path.

Reproduce:

```sh
python3 tools/bench_backend_fixed.py --backends i915,opencl,vulkan --reps 15
python3 tools/bench_gpu.py --modes "raw i915,opencl" --reps 5
```

The gen12lp-specific launch details (the out-fence not being a completion
fence, the first request on a fresh VM, and the `STATE_COMPUTE_MODE` preamble)
are in [docs/gpu.md](docs/gpu.md#raw-i915-intel-gen12lp-no-mesaopenclneo).
Raw data: [`results/intel-xe-i915-2026-12-20.json`](results/intel-xe-i915-2026-12-20.json).

### HashX on raw i915: interpreter and runtime JIT

The raw i915 HashX path runs a SIMD16 interpreter (`src/i915/hashx_pow.asm`)
and, by default, a program-specialized runtime JIT. The JIT is a template
compiler: `tools/gen_i915_hashx_jit.py` preassembles complete units per
`(opcode, dst, src, main/replay)` with IGA into
`src/i915/hashx_jit_templates.h`, and `i915_raw.c` concatenates them per
challenge. The eight 64-bit HashX registers stay in GRF `r64..r95` for the
whole program, so the JIT body has no opcode dispatch, loop, or `a0` register
file access. A taken branch is a predicated second copy of the target segment
on the current MR state, matching the interpreter's replay semantics. Gen12
has no register scoreboard, so the generator normalizes the first
instruction's SWSB `RegDist` at each unit boundary; the JIT is correct only
with those explicit dependencies.

Fixed work on the same Iris Xe (ADL GT2, 96 EU), 4,194,304 nonces per dispatch
at difficulty 64 (no hit expected), 3 warm-up dispatches then 9 measured
dispatches:

| HashX kernel | rate | time per dispatch |
|---|---:|---:|
| runtime JIT | **41.93 MH/s** | 100.04 ms |
| SIMD16 interpreter | 15.35 MH/s | 273.31 ms |

The JIT is **2.73x** the interpreter. In the library's find-hit benchmark at
difficulty 20 (`anubis_benchmark_algorithm("hashx", 1500)` after
`anubis_set_preferred_backend("hashx", "i915")`), the JIT reports 7.58 MH/s,
the interpreter 2.90 MH/s, Vulkan 1.30 MH/s, and the CPU 40.86 MH/s. The CPU
is still fastest for HashX on this Iris Xe, so the raw-i915 HashX path stays
opt-in (`ANUBIS_I915_HASHX=1` or preferring `i915`); the JIT is default-on
once that path is selected and `ANUBIS_I915_HASHX_JIT=0` selects the
interpreter. The Firefox panel exposes `i915` in its per-algorithm backend
selector, so the JIT can be compared against the CPU, Vulkan and the in-page
wasm JIT without environment variables.

The JIT was checked against `hashx_hash`: a deterministic nonce-0 matrix
covered every opcode, every `dst`/`src` register index and the immediate edge
values for `ADD_RS`, `ROR_C`, `ADD_C` and `XOR_C`; synthetic branch programs
covered taken, not-taken and empty replay segments; and 300 random challenges
at difficulty 4 verified every returned digest, with all 16 hit lanes covered.
The full matrix (1241 checks per mode) passed with 0 failures for both
`ANUBIS_I915_HASHX_JIT=1` and `=0`. Raw data:
[`results/hashx-i915-jit-irisxe-2026-12-20.json`](results/hashx-i915-jit-irisxe-2026-12-20.json);
the earlier interpreter-only run is
[`results/hashx-i915-irisxe-2026-12-20.json`](results/hashx-i915-irisxe-2026-12-20.json).

## Argon2id on CUDA (opt-in)

Two Tesla T4s, one CUDA block per hash (64 threads cooperate on the BlaMka
permutation, the 1 KiB block lives in shared memory, the 19 MiB matrix in
global memory), 128 concurrent hashes per device. Enabled with
`ANUBIS_GPU_ARGON2=1`; digests are re-verified against the reference Argon2.

Measured on Kaggle (4 vCPU host), 2026-11-12:

| difficulty | CPU (4 vCPU) | 2x T4 | speedup |
|---|---:|---:|---:|
| d6 (64 hashes) | 718 ms | 204 ms | 3.5× |
| d8 (256 hashes) | 3012 ms | 146 ms | **20.7×** |

d8 works out to ~1750 h/s on the two T4s vs ~85 h/s on the 4-vCPU host, and
is ~4× the 28-thread Xeon (411 h/s) from the earlier benchmark.

Raw data: [`results/argon2id-cuda-t4.json`](results/argon2id-cuda-t4.json).
`tools/bench_argon2_gpu.py` reproduces it.

## Argon2id on Level Zero (Intel GPUs, opt-in)

One work-group (32 work-items) per hash, 1 KiB block in local memory, 19 MiB
matrix in device memory, 64 concurrent hashes. Enabled with
`ANUBIS_GPU_ARGON2=1`; digests are re-verified on the CPU.

Iris Xe (ADL GT2), 2026-11-12, CPU column is one laptop thread:

| difficulty | CPU (1 thread) | Iris Xe (L0) | speedup |
|---|---:|---:|---:|
| d6 (64 hashes) | 1498 ms | 319 ms | 4.7× |
| d8 (256 hashes) | 6737 ms | 1310 ms | 5.1× |

That is ~200 h/s on the iGPU against 38-43 h/s for one CPU thread. Raising the
concurrency to 128 hashes made it slower (2.55 GB working set thrashes the
shared memory), so 64 is the default.

Raw data: [`results/argon2id-levelzero-irisxe.json`](results/argon2id-levelzero-irisxe.json).

## Argon2id on Vulkan (opt-in)

Same cooperative design as the Level Zero/CUDA kernels, written in GLSL with
`uvec2` emulation of the 64-bit BlaMka arithmetic (GLSL has no 64-bit ints).
H0 and the first two blocks are computed on the host; the 19 MiB matrix lives
in an SSBO. 64 concurrent hashes, `ANUBIS_GPU_ARGON2=1`.

Iris Xe (ADL GT2), 2026-11-12, CPU column is one laptop thread:

| difficulty | CPU (1 thread) | Iris Xe (Vulkan) | speedup |
|---|---:|---:|---:|
| d6 (64 hashes) | 1498 ms | 279 ms | 5.4× |
| d8 (256 hashes) | 6737 ms | 784 ms | 8.6× |

On this GPU the Vulkan path is slightly ahead of Level Zero (229/326 h/s vs
201/196 h/s), because the BLAKE2b prefix work is offloaded to the host.

Raw data: [`results/argon2id-vulkan-irisxe.json`](results/argon2id-vulkan-irisxe.json).

## HashX on CUDA (opt-in)

The generated HashX program is uploaded once; each CUDA thread expands its
512-bit register file from the SipHash key + nonce, interprets the program and
checks the leading zero bits. Every hit is re-verified on the CPU. Enabled with
`ANUBIS_GPU_HASHX=1`.

2× Tesla T4, 2026-11-12 (CPU column is one host thread):

| difficulty | CPU (1 thread) | 2× T4 | speedup |
|---|---:|---:|---:|
| d24 | 795.6 ms | 98.9 ms | 8.0× |
| d26 | 8910.6 ms | 753.3 ms | 11.8× |
| d28 | 8879.4 ms | 724.8 ms | 12.2× |

That is ~70–110 MH/s on the pair of T4s versus ~8.8 MH/s for one CPU thread
(~35 MH/s on four server cores, so still ~3× faster than a 4-thread CPU).

Raw data: [`results/hashx-cuda-t4.json`](results/hashx-cuda-t4.json).

The same interpreter written in PTX (`src/nvidia/ptx/hashx_interp.ptx`) lands
at **115.4 MH/s** on the same pair of T4s — 3 reps over a fixed 128 Mi nonce
range at a difficulty no digest can meet, so the denominator is the work done.
One CPU thread is 9.7 MH/s, so 11.9×. That it matches the CUDA interpreter
(~108 MH/s under the library's dispatch) is the expected result: same program,
same twelve operations per instruction, and `r[]` lives in local memory either
way because the register index is data. Every digest was checked against
`hashx_hash()` at nonces 0, 1, 7, 123456 and 2^32−1, and the 12- and 16-bit
searches returned the *first* real solution with the required zeros.

Raw data: [`results/hashx-ptx-t4-2026-11-17.json`](results/hashx-ptx-t4-2026-11-17.json).

### HashX on Level Zero (Intel GPUs)

The same interpreter ported to OpenCL C. It is **correct** (it finds the same
nonces as the CPU search) but on the Iris Xe it is *slower* than the CPU,
because HashX is a branchy scalar interpreter and the iGPU has weak
per-thread scalar throughput:

| difficulty | CPU (1 thread) | Iris Xe (L0) | ratio |
|---|---:|---:|---:|
| d24 | 1402 ms | 1841 ms | 0.76× |
| d26 | 20020 ms | 40491 ms | 0.49× |
| d28 | 21259 ms | 45607 ms | 0.47× |

It is therefore gated behind `ANUBIS_L0_HASHX=1`, not enabled by
`ANUBIS_GPU_HASHX` (which turns on the CUDA path). Raw data:
[`results/hashx-levelzero-irisxe.json`](results/hashx-levelzero-irisxe.json).

### HashX on Vulkan

The interpreter is hand-written SPIR-V assembly since 2.80 (see
[Raw SPIR-V assembly kernels](#raw-spir-v-assembly-kernels-280)). It keeps the
register file in `uvec2` halves, uses `OpIAddCarry`/`OpISubBorrow` for the
64-bit arithmetic, and dispatches the eleven opcodes with `OpSwitch`. It matches
the CPU interpreter at every tested nonce, which the old GLSL kernel did not: it
mixed up the two halves of `OpUMulExtended` and lost the cross-word bits of a
rotate.

Raw throughput on the Iris Xe is **8.9 Mhash/s**, against 7.1 Mhash/s for the
old GLSL kernel. The old kernel's d24/d26 timings below are kept to show why the
Vulkan HashX path was opt-in rather than auto-selected; the new kernel is
correct, but on this iGPU one CPU thread is still competitive for the branchy
interpreter, so the gate remains:

| difficulty | CPU (1 thread) | Iris Xe (Vulkan, GLSL 2.50) | ratio |
|---|---:|---:|---:|
| d24 | 1402 ms | 2355 ms | 0.60× |
| d26 | 20020 ms | 26174 ms | 0.76× |

Gated behind `ANUBIS_VULKAN_HASHX=1`. Raw data:
[`results/hashx-vulkan-irisxe.json`](results/hashx-vulkan-irisxe.json).

### HashX on a TPU (Colab, PJRT)

One Colab TPU device, one StableHLO module generated from the challenge's
program ([`src/google/tpu/hashx_pjrt.c`](src/google/tpu/hashx_pjrt.c)), 32,768
nonces per window:

| | HashX |
|---|---:|
| 1 CPU thread | 9.7 MH/s |
| 4 CPU threads | ~35 MH/s |
| **TPU, 8.4M-lane window** | **284.6 MH/s** |
| 2x T4, PTX interpreter | 115.4 MH/s |
| 1x T4, CUDA interpreter | 60.2 MH/s |
| **1x T4, program-specialized PTX JIT** | **1,512.1 MH/s** |

33,554,432 hashes per measurement; the module compiles in 18-20 s, and the
window is the knob. A 2026-12-04 sweep on libtpu 0.0.50 (one fresh process per
row, so each row pays its own compile) measured:

| window | HashX | compile |
|---|---:|---:|
| 8,192 | 30.3 MH/s | 15.2 s |
| 32,768 | 60.3 MH/s | 14.8 s |
| 131,072 | 149.4 MH/s | 15.9 s |
| 524,288 | 209.5 MH/s | 16.7 s |
| 1,048,576 | 224.8 MH/s | 17.1 s |
| 4,194,304 | 248.8 MH/s | 18.5 s |

The same sweep measured the TPU `sha256` tier at 431.9 MH/s (524,288 window,
1.6 s compile), which is why the library gates TPU at 2^28 `ANUBIS_TPU_MIN_WORK`:
1.3-1.6 s of compile is ~0.6 GHash at 432 MH/s, i.e. ~2^29. HashX's 15-18.5 s
compile needs ~2^32 nonces (~4 GHash at 249 MH/s) before the device covers the
compile, so it is not wired into the `.so`; the TPU tier there is `sha256`.
Raw data: [`results/tpu-bench-2026-12-04.json`](results/tpu-bench-2026-12-04.json).

That comparison is against the interpreter. The program-specialized PTX kernel
([`src/nvidia/ptx/gen_hashx_ptx_jit.py`](src/nvidia/ptx/gen_hashx_ptx_jit.py)),
which unrolls the challenge's program so `r[0..7]` live in 42 real registers
instead of local memory, measured **1,512.1 MH/s on one T4** (best of three;
1,384.5 in an earlier run) against 61.7 MH/s for the interpreter and 60.2 MH/s
for the CUDA interpreter on the same device: **24.5x** the interpreter,
**25.1x** CUDA, **171x** one CPU thread and **5.3x the TPU** on one device. Raw
data: [`results/hashx-ptx-jit-colab-2026-12-02.json`](results/hashx-ptx-jit-colab-2026-12-02.json).

### HashX, program-specialized PTX on one T4

One Colab Tesla T4 (sm_75), CUDA 13.0, seed
`000102...1f`, 2^28 nonces at difficulty 64 so no digest can hit; MH/s is the
wall time of the scan including launch and copy-back. Best of three reps.

| implementation | reps (ms) | MH/s | vs interpreter |
|---|---|---:|---:|
| `hashx.c`, 1 CPU thread | — | 8.83 | 0.14x |
| CUDA interpreter (`cuda_hashx.cu`) | 4464.23 / 4457.83 / 4474.39 | 60.22 | 0.98x |
| PTX interpreter (`hashx_interp.cubin`) | 4386.66 / 4352.08 / 4398.55 | 61.68 | 1.0x |
| **PTX JIT, program unrolled** | **177.52** / 199.89 / 198.74 | **1,512.11** | **24.5x** |

The JIT is 42 registers, 0 bytes of stack, 0 spills; the interpreter is 56
registers, a 96-byte frame and 20 `LDL` + 19 `STL` per hash. A cold driver JIT
of the 45,711-byte PTX took 263 ms; a second load in the same runtime took 1 ms
from the driver's cache. The C emitter inside the library (commit `bf1c968`)
drops the duplicated branch-replay bodies: 35,666 bytes of PTX, 38 registers
and 36,096 bytes of sm_75 `.text` against 48,384, with the same ABI. Its
sustained 2^32-nonce number is in
[the high-difficulty section above](#high-difficulty-fixed-work-the-sustained-rate-one-t4-232-nonces). Every digest was checked against `hashx_hash()` at
nonces 0, 1, 7, 123456 and 2^32-1, and the 12- and 16-bit searches returned the
first real solution (548 and 30948).

That is also faster than the hand-written SASS JIT's 1,244 MH/s at ILP 1 and
1,400 MH/s at ILP 4 (19.9-22.4x), at one nonce per thread and without shipping a
cubin per challenge: `ptxas` gets to schedule straight-line PTX, and the driver
caches the result. At 1,512 MH/s the unrolled HashX kernel runs at 55% of the
SHA-256 PTX kernel's 2.75 GH/s on the same class of card.

The 64-bit registers are emulated in i32 pairs and each of the 16 program blocks
runs its body twice for the branch, so HashX lands at ~41% of the TPU `sha256`
tier's 700 MHash/s. The serialized executable (`--serialize`) is a
`xla.TpuExecutableProto` carrying a `jellyfish.TpuCompilationEnvironment`.
Raw data: [`results/hashx-tpu-colab-2026-11-21.json`](results/hashx-tpu-colab-2026-11-21.json).

```bash
./hashx_pjrt --lib libtpu.so --data HEX --difficulty 32 --window 32768 \
    --bench-hashes 2097152 --json
```

### HashX, direct SASS JIT vs PTX JIT: 1,000 challenges on one T4

This measures a different cost from the fixed-work table above: 1,000 different
HashX challenges, each with its own program, so each one pays per-challenge
compilation/loading as well as the scan. One Colab Tesla T4 (sm_75), 2026-12-19,
1,000 deterministic programs, difficulty 20, max nonce `32 * 2^20`, both run
through the same `anubis_ptx_hashx_solve_state(..., use_jit=1)` path. The PTX
process set `ANUBIS_SASS_HASHX_JIT=0`; the SASS process left it on. A
five-challenge warmup was excluded so the one-time CUDA context/driver startup
is not charged to the 1,000. Every returned nonce was re-hashed with
`hashx_hash()` on the CPU and checked for at least 20 leading zero bits:
**0 failures, 0 mismatches** for both.

| 1,000 new challenges (cold driver JIT cache) | SASS JIT | PTX JIT |
|---|---:|---:|
| **total wall** | **5.840 s** | 31.508 s |
| scan/solve only | 5.559 s | 4.126 s |
| JIT/load overhead | **0.281 s** | **27.382 s** |
| mean wall per challenge | 5.84 ms | 31.51 ms |
| median wall per challenge | 5.79 ms | 3.63 ms |
| p95 wall per challenge | 5.95 ms | 115.09 ms |

SASS wins by **5.4x** on 1,000 *new* challenges because the PTX path pays a
program-specific driver JIT compile for every new program. The ptxas-compiled
PTX kernel is still faster once it exists: the scan-only time is 4.13 s for PTX
against 5.56 s for SASS (~1.35x). Of the 0.281 s SASS overhead, 0.150 s is cubin
generation and the rest is module load/lookup; of the 27.38 s PTX overhead,
0.251 s is PTX emission and the rest is the driver's compile/load. The PTX
median is low (3.63 ms) but its mean is 31.51 ms because a tail of programs takes
100-200 ms to compile (p95 115 ms, max 192 ms). A second cold PTX run after
deleting `~/.nv/ComputeCache` measured 31.787 s.

The CUDA driver caches compiled PTX modules. Re-running the same 1,000
challenges with a warm `~/.nv/ComputeCache` gives PTX **3.654 s** total (0.528 s
JIT/load overhead) against SASS's **5.976 s**. That is a cache replay of the
same 1,000 programs, not 1,000 new challenges. The answer therefore depends on
the question: for fresh challenges, SASS; for repeated/cached challenges, the
ptxas PTX kernel is faster.

The SASS in this benchmark is the new direct assembler backend in
[`src/nvidia/sass/sass_jit.c`](src/nvidia/sass/sass_jit.c), at roughly 0.6 GH/s
scan rate. The earlier `_jit` entry elsewhere in this file (1,244-1,400 MH/s)
was a CUDA-C program compiled to SASS by nvcc/ptxas, not this assembler.

Raw data: [`results/hashx-sass-vs-ptx-1000-t4-2026-12-19.json`](results/hashx-sass-vs-ptx-1000-t4-2026-12-19.json).

### SHA-256, direct SASS vs PTX IMAD ILP=2: why the SASS kernel is ~5% slower

The direct-SASS SHA-256 path (`sha256_opt_kernel`, ILP=1) is correct but about
5% slower than the ptxas IMAD ILP=2 cubin at the same clock.  The obvious
explanations (instruction count, uniform datapath, source-bank conflicts) do
not hold; the instruction-level comparison points at ILP=2.

Setup: one Colab Tesla T4 (sm_75), `nvidia-smi -lgc 1200,1200`, 2^28 fixed
nonces, CUDA-event kernel time.  Both paths run through the same
`anubis_ptx_solve` call; PTX is selected with
`ANUBIS_SASS_SHA256=0 ANUBIS_PTX_IMAD=1`.

| path | kernel ms for 2^28 | kernel rate |
|---|---:|---:|
| PTX `sha256_opt_imad_ilp2` (ILP=2) | 98.7-99.0 | 2.71-2.72 GH/s |
| direct SASS `sha256_opt_kernel` (ILP=1) | 104.2-104.6 | 2.57 GH/s |
| PTX plain ILP=2 (earlier measurement) | — | ~2.56 GH/s |

The SASS kernel matches the plain PTX ILP=2 kernel but not the IMAD ILP=2 one.
Per hash, the two IMAD kernels are nearly identical:

| metric | PTX IMAD ILP=2 | direct SASS ILP=1 |
|---|---:|---:|
| instructions | 1648 | 1624 |
| ALU pipe | ~1028 | ~1037 |
| FMA pipe | ~572 | ~562 |
| average stall | 1.988 | 2.028 |
| reuse-hinted operands | 327.5 per hash | 0 (disabled) |
| nonces per thread | 2 | 1 |

Both use the same basic tricks: single-instruction SHF rotates, LOP3 Ch/Maj
and XOR3, and IMAD adds on the FMA pipe with the constant-bank `one` multiplier
(the `--imad-add` variant).  ptxas uses only six uniform-datapath instructions
in the whole two-hash kernel, so uniform execution is not the missing speed.
Under our simple source-bank conflict metric the ptxas kernel even has more
conflicts than our remapped kernel, yet runs faster.

The remaining gap is ILP=2.  The PTX kernel interleaves two independent nonces,
so each round has two independent t1 chains and two message schedules.  The SASS
kernel computes one nonce per thread and recovered some parallelism by computing
the next message-schedule word one round ahead and hoisting Ch/Maj before the
sigma finishes; that reduced the average stall from 3.15 (first working version)
to 2.03.  The remaining ~5% is consistent with the second nonce's independent
chain.  A two-nonce rewrite (two state/W sets per thread) is the obvious next
step.

#### 1000 SHA-256 challenges on one T4

The earlier HashX 1000-challenge benchmark used difficulty 20.  With the same
setup for SHA-256 (1000 deterministic 64-byte prefixes, mode 1, big-endian
nonce, difficulty 20, max nonce 32*2^20, five warmup challenges, default
`ANUBIS_PTX_CHUNK=4M`, clocks locked at 1200 MHz):

| 1000 SHA-256 challenges (difficulty 20) | Direct SASS | PTX IMAD ILP=2 |
|---|---:|---:|
| total wall | **1.56 s** | 1.53 s |
| mean per challenge | 1.55 ms | 1.52 ms |
| median per challenge | 1.52 ms | 1.50 ms |
| p95 per challenge | 1.56 ms | 1.52 ms |
| max per challenge | 3.15 ms | 3.02 ms |
| mean GPU kernel time | 1.53 ms | 1.50 ms |

All 1000 returned nonces verified against OpenSSL (0 failures).  The total is
dominated by whole-chunk scanning: at difficulty 20 the default 4M-nonce chunk
usually examines 4.07M nonces before returning a hit, not the 1.05M needed on
average.  With the same chunking the SASS total is only about 2% slower than
PTX IMAD ILP=2; the short per-challenge kernels and host/launch overhead
dilute the ~5% long-kernel gap above.

Raw data:
[`results/sha256-sass-1000ch-t4-2026-12-20.json`](results/sha256-sass-1000ch-t4-2026-12-20.json).
Reproduce with [`tests/bench_sha_1000.c`](tests/bench_sha_1000.c).

Operand reuse hints are not free parallelism.  Our first generator marked a
source as reusable whenever the next instruction read the same register in the
same operand slot.  That corrupts digests when the source is also the current
instruction's destination: the next instruction reads the old cached value
instead of the new result.  After excluding destination overlap the hints were
correct but slightly slower, so the SHA kernel leaves the reuse bits clear.

Two correctness bugs found while comparing the kernels are worth recording,
because both only showed up in the hit path:

- `IMAD.WIDE` with a constant-bank C stores its B register in high[7:0], not
  low[39:32].  Remapping the wrong field left the nonce-address multiplier
  unmapped and made the hit path misaligned.
- The eighth hash store and the nonce address computation both used R46:R47.
  At difficulty 0, where every lane stores, the nonce IMAD.WIDE could overwrite
  the address before the eighth STG read it, scattering the eighth digest word
  into the next slot.  A second address pair (R48:R49) removes the WAR hazard.

Validation: [`tests/test_sha_sass.c`](tests/test_sha_sass.c) (OpenSSL reference)
covers prefix lengths 0/64/128/192, little- and big-endian nonce words,
difficulties 0/8/12/16/20/24, isolated nonces, the >32-bit check path and sweep
minimality.  Repeated runs on the T4 passed, and `bench_ptx` reports
`verified: true` for the sha-sass backend.

Raw data: [`results/sha256-sass-vs-ptx-t4-2026-12-19.json`](results/sha256-sass-vs-ptx-t4-2026-12-19.json).

### Argon2id as PTX on one T4: parity, as the memory wall predicts

Argon2id here is `m=19456 KiB, t=2, p=1`, i.e. **19 MiB per nonce and two
passes**. The existing `cuda_argon2.cu` kernel was emitted as PTX with
`nvcc -ptx` (810 KB, entry `argon2id_kernel`), loaded through
`cuModuleLoadData`, and run with the same grid: one 64-thread block per nonce,
128 lanes, 2.38 GiB.

| implementation | H/s (best of 3) | vs CUDA |
|---|---:|---:|
| `argon2-cffi`, one process | 33.3 | 0.03x |
| CUDA runtime backend (`cuda_argon2.cu`) | 1,145.1 | 1.0x |
| **PTX, driver-JITed** | **1,155.4** | **1.009x** |

All four test nonces match `argon2-cffi`; the driver JIT of the 810 KB module
took 4 ms (warm cache). The parity is the expected result: the kernel is bound
by 19 MiB of random global-memory traffic, and PTX is just a different front
end to the same SASS scheduler. Argon2id does not have HashX's interpreter
overhead to remove, so there is no 20x hiding in the ISA.

The obvious next lever was more in-flight hashes: the CUDA backend hardcodes
`A2_LANES` at 128 (2.38 GiB), while the PTX launcher can pass any lane count.
It did not help. **256 lanes (4.75 GiB) measured 1,128.5 H/s, 2.4% *lower*
than 128 lanes**, inside clock/run variance. The kernel is already at its
latency/occupancy plateau at 128; the CUDA cap is not leaving throughput on the
table. A faster Argon2id would need a different block shape — the kernel needs
64 threads and packs the 8x16 matrix into 8 groups — not more lanes and not the
ISA. Raw data:
[`results/argon2id-ptx-t4-2026-12-02.json`](results/argon2id-ptx-t4-2026-12-02.json).

## CUDA: the `tensor` tier on a Tesla T4

One Kaggle session, 2x Tesla T4 (15,360 MiB each), CUDA 13.0, built with
`CUDA_ARCH=sm_75` so the `__dp4a` path is the one that runs. The numbers are
wall-clock per solve through `anubis_solve_tensor`, which on one call does the
GPU expand + GEMM + copy back, then the host SHA-256 of C:

| difficulty | N | work | one T4 | +CPU verify | two T4 | CPU only |
|---:|---:|---:|---:|---:|---:|---:|
| 2 | 128 | 4.2 MMAC | 0.60 ms | 1.68 ms | 0.91 ms | 1.00 ms |
| 4 | 256 | 33.6 MMAC | 1.70 ms | 5.67 ms | 1.99 ms | 3.94 ms |
| 8 | 512 | 268 MMAC | 5.88 ms | 24.0 ms | 6.06 ms | 17.4 ms |
| 12 | 768 | 906 MMAC | 15.9 ms | 62.9 ms | 16.3 ms | 47.8 ms |
| 16 | 1024 | 2.15 GMAC | 29.6 ms | 127 ms | 29.1 ms | 100 ms |

Read the middle column as a floor, not a GEMM rate: at difficulty 16 the host
SHA-256 of the 4 MiB result is ~10 ms of the 29.6 ms, the per-call `cudaMalloc`
and copy add a few more, and the GEMM itself is a fraction of what is left. The
honest summary is that on this tier a T4 buys **3-3.4x over the CPU** end to
end, against **10-13x** for the wasm kernel versus the browser's JavaScript
(see [the tensor section](#tensor-one-integer-gemm-and-why-webnn-is-its-real-target)).
A second T4 changes nothing: the work per solve is small enough that launch,
allocation and the duplicated A/B expansion are the cost, not the multiply-adds.
That is the same conclusion the per-algorithm CUDA sections reach one tier down,
just with a smaller budget to amortise it over.

Correctness came first, and the GPU re-check earned its keep: the first T4 run
produced a digest the CPU refused for **every** difficulty, because the copy
back read each device's slice from `dC[0]` instead of its row offset, so only
device 0's rows were real. The fix and a test that reads the GPU digest with
verification *off* (the old one compared through the verifying path, where a
mismatch silently falls back and agrees with itself) then ran 36/36 checks on
the T4: GPU == CPU at difficulties 2, 5, 8, 12, 16 on three challenges, plus an
independent `hashlib` reference.

Raw data: [`results/cuda-tensor-t4-2026-11-15.json`](results/cuda-tensor-t4-2026-11-15.json).
Reproduce: `kaggle kernels push -p src/nvidia/cuda/kaggle_tensor` (the harness clones
this repo, builds with `CUDA_ARCH=sm_75`, runs the tests and both benchmarks).

## TPU: the `tensor` tier through PJRT, no Python

One Colab TPU v5e-1 (single chip), libtpu 0.0.50, PJRT API 0.116, driven by
`src/google/tpu/tensor_pjrt.c`: plain C, `dlopen` the plugin, `GetPjrtApi`,
`PJRT_Plugin_Initialize`, client, buffers, execute. No Python anywhere in the
measurement path.

The tier's dot is `stablehlo.dot_general` on `tensor<NxNxi8>` pairs producing
`tensor<NxNxi32>`. That combination is legal in practice even though StableHLO's
spec (C20) says the result element type must equal the operands': the TPU
backend accepts the widening dot and runs it on the MXU. Two details cost real
time to find and are worth writing down: the plugin must be initialized *before*
`Client_Create` (otherwise libtpu aborts with `InitGoogle() has not finished
yet`), and an empty `compile_options` means zero replicas, which the TPU backend
refuses (`Requested total cores: 0`). The fix is six bytes of
`CompileOptionsProto` with `num_replicas=1, num_partitions=1`.

| difficulty | N | execute | execute rate | end-to-end | e2e rate |
|---:|---:|---:|---:|---:|---:|
| 4 | 256 | 0.173 ms | 194 GMAC/s | 1.37 ms | 24 GMAC/s |
| 8 | 512 | 0.217 ms | 1.24 TMAC/s | 4.74 ms | 57 GMAC/s |
| 12 | 768 | 0.222 ms | 4.08 TMAC/s | 10.2 ms | 89 GMAC/s |
| 16 | 1024 | 0.239 ms | 8.99 TMAC/s | 17.8 ms | 121 GMAC/s |

Every one of those digests matched the plain-C i-k-j reference exactly, so the
TPU's int32 accumulation and the copy-back layout agree with the engine.

Execute is flat at ~0.2 ms while the work grows 64x across that table, which
means the tier's sizes are launch-bound and the "execute rate" above is a
ceiling implied by the overhead, not the chip. Two bigger dots, run separately
and honestly marked unverified (the C reference at N=4096 is ~1 minute
single-threaded), show the silicon:

| N | work | execute | rate |
|---:|---:|---:|---:|
| 2048 | 17.2 GMAC | 0.421 ms | 40.8 TMAC/s |
| 4096 | 137 GMAC | 0.763 ms | **180 TMAC/s** |

180 TMAC/s is ~91% of a v5e chip's int8 spec, so the multiply-adds are not the
constraint at any size the tier uses. What is, is the return path: at N=4096
`e2e` is 294 ms of which 293 ms is copy back plus the host SHA-256 of a 64 MiB
result (`io_ms` in the JSON). That is the same shape of result the T4 produced
one order of magnitude down: the accelerated GEMM is no longer the cost, and a
tier that wants to be proof-of-compute rather than proof-of-bandwidth has to
hash on the device too.

For scale, the same dot is 8.1 GMAC/s in the browser's wasm kernel, 72 GMAC/s
end-to-end on a T4 and ~21 GMAC/s on the CPU reference, so the TPU's executed
dot is about 22,000x the wasm kernel and about 8,500x the CPU.

Raw data: [`results/tensor-tpu-2026-11-15.json`](results/tensor-tpu-2026-11-15.json).
Reproduce: `cc -O2 -I. -o tensor_pjrt tensor_pjrt.c -ldl` then
`./tensor_pjrt --lib /path/libtpu.so --difficulty 4,8,12,16 --rounds 5`.

## TPU: `tensor-v`, the GEMM is free

The same client with `--tensor-v` (`src/google/tpu/tensor_pjrt.c`) runs the
sampled tier's dot as `dot_general` with `contracting_dims = [1] x [1]`
(`C[i][j] = sum_k A[i][k]*B[j][k]`) on the MXU, copies C back, and builds the
tensor-v commitment on the host.

| difficulty | N | execute | execute rate | e2e | e2e rate | copy back |
|---:|---:|---:|---:|---:|---:|---:|
| 8 | 512 | 0.212 ms | 1.27 TMAC/s | 0.436 ms | 616 GMAC/s | 0.224 ms |
| 12 | 768 | 0.202 ms | 4.49 TMAC/s | 0.604 ms | 1.50 TMAC/s | 0.402 ms |
| 16 | 1024 | 0.188 ms | 11.5 TMAC/s | 0.821 ms | 2.62 TMAC/s | 0.634 ms |

Every root matched `anubis_tensor_v_root()` byte for byte:
`36a0a638...` at d8, `83db3c0b...` at d12, `2478762e...` at d16. Compile is
232-294 ms, once per challenge.

One caveat before quoting the e2e column: it is execute + copy-back only. The
Merkle tree runs on the host after the timed loop and is not included; the
16-thread C client's `root + tree` line above is 69 ms at d16. What the TPU
removes is the GEMM: execute is flat at ~0.2 ms and the copy-back dominates even
at N=1024. Hashing the tree on the device is the step that would make `tensor-v`
a single-device tier.

The copy-back is the term to attack. libtpu on v5e keeps a premapped host
region (`libtpu::RequiresPremappedBuffers()` is true from v4 up) and a
destination outside it is bounced through that region: one DMA plus one host
memcpy. `--dmamap` registers our own 2 MiB-aligned buffer with
`PJRT_Client_DmaMap` - a first-class PJRT C call, so no C++ objects - and the
JSON carries `"dma_mapped"` so the two runs are distinguishable. 0.63 ms for
4 MiB is 6.6 GB/s, about half of what one Gen4 x16 descriptor should manage,
which is what a staging copy looks like. Same family, zero code:
`TPU_PREMAPPED_BUFFER_SIZE`, `TPU_PREMAPPED_BUFFER_TRANSFER_THRESHOLD_BYTES`
and `--tfrt_tpu_pjrt_client_host_transfer_prefer_zero_copy_over_premap`.

Raw data: [`results/tensor-v-tpu-2026-11-21.json`](results/tensor-v-tpu-2026-11-21.json).
Reproduce: `cc -O2 -I. -o tensor_pjrt tensor_pjrt.c -ldl` then
`./tensor_pjrt --lib /path/libtpu.so --tensor-v --difficulty 8,12,16 --rounds 5 --json`.

## SHA-256 in Scratch blocks (the slow end)

The same algorithm at the other end of every scale in this document. A Scratch 3
project ([`scratch/`](scratch/)) implements the `sha256` tier in blocks: no wasm,
no JavaScript, no extension, 30 KiB of `.sb3` that opens in TurboWarp and runs.

It is a solver, not a demo — it asks for a challenge, searches the nonce space, and
reports its own rate and ETA while it works.

| runtime | hashes/second | difficulty 20 (2^20) | difficulty 21 (2^21) |
|---|---:|---:|---:|
| `scratch-vm`, the reference interpreter (Node) | 25 | 11.7 h | 23.3 h |
| TurboWarp in Chrome, compiled | **1,708** | **~10 min** | ~20.5 min |
| the same blocks compiled to WebAssembly (a separate compiler) | 2,100-2,600 | 7-8 min | ~14 min |

Measured 2026-11-23 on the same i7-1260P, one browser tab, difficulty 20 (five
leading zero nibbles, 20 bits):

```
nonce 1016595 in 595.7 s at 1708 H/s, hash 0000059c88d0ba19...
```

Expected work is 2^20 = 1,048,576 hashes, so the solve landed at 97% of the
expectation — an ordinary draw, not a lucky one.

Two things this number is good for.

**It is the honest floor for this tier.** Anubis's own wasm module runs this tier
at 1.7-1.9 M hashes/s — a thousand times more — and the TPU kernel in this
repository does 700.2 MHash/s, 410,000x more. None of the
*algorithm* changed — SHA-256 is SHA-256 — and there is no dispatch loop in the
Scratch project either, since the blocks are the program. What changed is that
Scratch has no integers and no bitwise operators, so one 32-bit `xor` becomes eight
16x16 table lookups over doubles.

**It separates interpretation from the language.** The same blocks run 68x slower
in the reference interpreter than compiled to wasm — yet compiling to wasm buys
only ~1.0-1.6x over TurboWarp's JavaScript compiler. Dispatch was never the wall.
The wall is that the program is arithmetic on doubles pretending to be integers,
and no compiler can fix that without recovering the integer semantics: an `i64`
backend would replace the tables with `xor` outright, and that is the only
remaining order of magnitude on this end.

Reproduce the project side with:

```bash
cd scratch && make test     # 20 vectors against hashlib, and the rates
cd scratch && make bench    # per-statement cost of the interpreter (~1 us)
```

The browser figure is a TurboWarp tab running `scratch/build/sha256.sb3`; the
interpreter figure is `scratch/tools/verify_sha256.py` timing the same project
through `scratch-vm`. The wasm figure comes from a compiler that is not part of
this repository, hence the range.


## SHA-256 in Brainfuck (the other slow end)

The Scratch section is a language without integers. This is a language without
anything: `src/brainfuck/` generates a real Brainfuck program that implements
the `sha256` tier, and `fastbf` runs it on ordinary 8-bit cells. It reads the
68-byte Anubis message (`randomData` 64 bytes || `uint32` nonce), pads it, runs
both compressions, and writes the 32 digest bytes.

| measurement | value |
|---|---:|
| generated program | 306.9 MB, 9,037,331 tokens, 1,412 tape cells |
| one 68-byte hash | **30-38 ms** (~26-33 H/s) |
| expected, difficulty 20 | ~9-11 h |
| expected, difficulty 21 | ~18-22 h |
| engine | 5-7 G run-length ops/s (~9M token dispatches per hash) |

A 32-bit word is 32 cells, one bit per cell, so rotations are free and XOR is
addition modulo two. There is no bitwise NOT: `~e & g` is rewritten as
`g ^ (e & g)`. Addition is a ripple of full adders over one cell holding the
three input bits, and the state is rotated by renaming its eight slots instead
of copying them. The whole program is unrolled, which is where the 307 MB comes
from; the engine is not the wall, the program is.

This is ~57x slower than the Scratch project's TurboWarp build and ~23 million
times slower than the TPU `sha256` kernel (700.2 MHash/s). It is not a tier to
reach for. It exists because the same question as Scratch applies one step
further down: how much of the cost is the algorithm, and how much is the
language? Here the answer is entirely the language — the C engine executes ~9M
tokens per hash at ~250M tokens/s, and the 30 ms is the program, not dispatch.

Verified with five known-answer vectors against `hashlib`, ten random 68-byte
messages, and three live Anubis-style searches in both nonce byte orders
(`make check`). The engine's `--anubis` mode finds the nonce and checks the
leading-zero-bit rule itself.

```bash
cd src/brainfuck && make            # generates sha256.b (~4 s, 307 MB) + fastbf
cd src/brainfuck && make check      # hashlib KATs + Anubis searches
cd src/brainfuck && make bench      # 20 hashes through the engine
head -c 68 /dev/zero | ./src/brainfuck/fastbf src/brainfuck/sha256.b | xxd -p -c 256
```


## Raw CPython 3.15 bytecode (the same source without the compiler)

`src/python/` is the solver as raw CPython 3.15 bytecode: a sourceless
`anubis315.pyc` assembled by `asm315.py` from opcodes, inline cache slots,
`EXTENDED_ARG`s and constant tables. It implements `sha256`/`wasm-sha256`,
`fast`/`slow`, `meatrider`, `hashx` and `argon2id` from scratch (no
`hashlib`/`libanubis_solver.so` in the runtime path), including BLAKE2b,
SipHash, the HashX program generator + VM, and Argon2id's BlaMka memory fill.

To separate "hand-written bytecode" from "the algorithm got optimised", two
normal Python source versions live in `src/python/pysrc/`:

- `anubis_pure.py` — readable loop-based Python with scalar 32/64-bit words
- `anubis_text.py` — the exact optimized source the bytecode was assembled
  from, compiled by CPython's own compiler (same unrolled rounds and 64-lane
  packing)

Measured 2026-12-15 with CPython 3.15.3+dev built from the local `cpython`
checkout on the i7-1260P, one core, `cd src/python && make compare` (best of
3 interleaved repetitions for short workloads; Argon2id is one hash per
implementation because it takes ~20 s):

| workload | bytecode | text-py | pure-py | bytecode vs pure | bytecode vs text |
|---|---:|---:|---:|---:|---:|
| `sha256_hash` | 1,754 H/s | 1,757 H/s | 1,503 H/s | 1.17x | 1.00x |
| `sha256_solve` (64-lane, 4096 nonces) | 110,667 H/s | 109,996 H/s | 1,376 H/s | **80.4x** | 1.01x |
| `fast_hash` | 3,235 H/s | 3,057 H/s | 2,582 H/s | 1.25x | 1.06x |
| `meatrider_hash` | 810 H/s | 812 H/s | 656 H/s | 1.24x | 1.00x |
| `hashx_hash` | 2,997 H/s | 2,713 H/s | 2,867 H/s | 1.05x | 1.10x |
| `argon2id` (one hash) | 18.7 s | 18.6 s | 28.8 s | 1.54x | 0.99x |

What this says, without rounding in our favour:

- **Hand-assembled bytecode is not faster than CPython's compiler on the same
  source.** It is at parity (0.99-1.10x, inside the ±10 % noise of this
  powersave laptop). CPython 3.15 already emits borrowed fast locals and
  superinstructions that a conservative assembler does not.
- The speed comes from the algorithm work, not from skipping the compiler:
  packing 64 candidate nonces into one Python big-int with 36-bit lanes makes
  the SHA-256/SHA-256d search **~80x faster** than the readable scalar Python
  version. That is the same trick a SIMD kernel uses, expressed in bytecode.
- HashX and Argon2id are close to pure Python (1.05x / 1.54x) because those
  tiers are already loops over large state; Argon2id is dominated by 38,912
  BlaMka block compressions. At ~19 s per hash it is a correctness tier, not a
  practical one: a difficulty-16 challenge is ~2^16 hashes, i.e. weeks, and a
  difficulty-24 challenge is not a human lifetime.
- The pure scalar Argon2id is 28.8 s/hash; the bytecode's unrolled BlaMka
  rounds shave that to ~19 s, while CPython's compiler gets the same ~19 s
  from the text version.

Reproduce:

```bash
cd src/python
make check   PYTHON=/path/to/cpython315/python   # vectors vs hashlib + C lib; Argon2id ~20 s
make bench   PYTHON=/path/to/cpython315/python   # quick hash-rate table
make compare PYTHON=/path/to/cpython315/python   # the three-way table above (~1.5 min)
```

The bytecode audit in `check.py` also verifies that every emitted opcode is a
base 3.15 opcode and that every instruction has its exact inline-cache slots.

## SHA-256 on a PlayStation 1 (the slow end, with a controller)

The Scratch section above is the slow end of *software*. This is the slow end of
*hardware that shipped*: a retail PlayStation 1, a MIPS R3000A at 33.8688 MHz with
2 MB of RAM and a 4 KB instruction cache, booting the solver from a CD-R. The port
lives in [`src/sony/ps1/`](src/sony/ps1/).

| | |
|---|---:|
| clock | 33.8688 MHz |
| hashes/second, real console (PAL, 50 Hz) | **3,800** |
| hashes/second, DuckStation + software renderer | 4,600 |
| cycles per digest | ~8,900 |
| one digest | one 64-byte block: 32-byte challenge + 4-byte nonce |
| solver size | 50 KB binary, ~1.1 MB of RAM in use |

```
ANUBIS PS1                                    SOLVING
DIFFICULTY 24        NONCE 0X0009FC00
HASHES      654,336
RATE        3.8 KH/S
AVERAGE     3.8 KH/S
ELAPSED     2M 58S
ETA         1H 09M
EXPECTED    16,777,216              DONE 3%
```

Difficulty costs what the arithmetic says, for once: at 3.8 kH/s, 2^20 is 4m36s,
2^24 is about 1h10m and 2^30 is three days. The port is faster than a naive one
would be because the padding is built once (the nonce is the only thing that
changes), rounds 0-15 skip the message schedule, the scheduled rounds use a 4-deep
window that fits the register file without a MIPS spill, and the leading-zero test
is two word compares so most nonces never materialise a digest. This CPU has no
rotate instruction, so every `ror` is the three-instruction `shl/shr/or` - most of
why it is 8,900 cycles instead of ~2,000.

Three things this number is good for.

**It is the honest floor for a console.** 3.8 kH/s is 1/2,100,000 of the TPU kernel
(700.2 MHash/s) and 1/447 of one laptop core's wasm path. All three run the same 64
SHA-256 rounds; what changes is 33 MHz against 1.4 GHz, plus a register-starved ISA.

**It says what the anti-GPU nonce rule is actually for.** Anubis picks the nonce
byte order from the last challenge byte (`>= 0x80` means little-endian) so GPU miners
cannot get a free 2^32 precompute. A console implements that rule in eight lines and
finds nonces with it - the rule is about *precomputation*, not about making the work
impossible. Difficulty is what keeps a client out, not byte order.

**And it tells you not to trust emulator numbers.** The same binary on DuckStation
reports 4.6 kH/s, 20% faster than the console it is emulating, because the figure is
bounded by the host's frame pacing rather than by an R3000A. Every "it runs at X"
claim about this generation is fiction until a real one is timed.

One honest correction to the "expected time" convention at the top of this document:
a difficulty whose ETA said ~20 minutes came home in 45 seconds, which is a 1-in-27
draw (3.7%), not a bug. The display now says `more (past avg)` instead of sitting at
`ETA 0s / DONE 100%`, because for a while it looked broken.

Verify the console's arithmetic on a PC, with no SDK and no console:

```bash
cd src/sony/ps1 && make hosttest   # 8 known-answer vectors, a scan at every difficulty, the response formatter
```

The console runs the same self-test at boot and refuses to mine if any vector
disagrees, which is the only acceptable behaviour for a device whose output is
somebody's proof of work.

## SHA-256 on a PlayStation 2 (the same slow end, one generation later)

The PS1 port's successor lives in [`src/sony/ps2/`](src/sony/ps2/): a retail PAL console,
the Emotion Engine (MIPS R5900 at 294.912 MHz) running ps2sdk, a PS1-style
640x448 UI on libdraw, and the same one-block solver.

| | |
|---|---:|
| clock | 294.912 MHz |
| hashes/second, real console (PAL, 50 Hz), four-lane MMI | **315,000** |
| hashes/second, real console (PAL, 50 Hz), scalar core | 136,500 |
| hashes/second, PCSX2 2.9 + EE recompiler, scalar core | 60,600 |
| cycles per digest, four-lane | ~936 |
| cycles per digest, scalar | ~2,160 |
| one digest | one 64-byte block: 32-byte challenge + 4-byte nonce |
| solver size | 1.5 MB ELF, almost all ps2sdk |

```
ANUBIS PS2                                    SOLVING
difficulty 26        nonce 0x012b8000
hashes      19,628,032
rate        60.6 kH/s
average     60.6 kH/s
elapsed     5m 23s
ETA         ~13m 02s
expected    67,108,864              done 29%
```

Difficulty 26 is 2^26 hashes: 3m33s on the average draw at 315 kH/s, 8m11s on
the scalar core, 18m27s in the emulator (the screenshot above is the scalar
number, taken before the four-lane kernel passed its self-test).

Three things worth saying about these numbers.

**The emulator is slower than the console here**, the reverse of the PS1 note
above. There the 3.8 -> 4.6 kH/s difference was frame pacing on a host that had
cycles to spare; here the loop is 64 rounds of shift/shift/or with a large
working set and PCSX2's recompiler spends about 2.25x the console's cycles on it.
So an emulator screenshot is a floor, never a claim about the hardware.

**2,160 cycles per digest on the scalar core is what the padding trick buys.** The challenge half of
the block never changes, so its schedule is built once and only the four nonce
bytes are rewritten per attempt; the leading-zero test compares the first word of
the state output and most nonces never materialise a digest at all. The R5900 has
no rotate instruction (MIPS III), so every `ror` is `sll`/`srl`/`or` - the PS1
port's 8,900 cycles become 2,160 because the clock is 8.7x higher, the register
file is wider, and the same 64 rounds fit without a spill.

**The rate is what the instruction count says it should be.** The generated
kernel is 1,677 instructions; with the 16-round block executed three times a
call executes 3,604 instructions for four hashes, i.e. **901 instructions per
hash**. At the measured 936 cycles per digest that is **1.04 cycles per
instruction** - the EE issues one MMI operation per cycle and the round body is
straight-line, so it should be close to 1. It also means the solver runs
315,000 x 901 = 284 M instructions per second against the R5900's 294.9 M
instruction-per-second ceiling: 96 % of one issue slot, no dual-issue needed.
A per-lane instruction count (64 rounds x ~24 operations, the number a scalar
estimate produces) is four times too big, because every one of those operations
works on four nonces at once.

**Four lanes buy 2.3x, not 4x.** The MMI kernel packs four nonces into the
128-bit registers and runs one compression for the four (`paddw` for the adds,
`psllw`/`psrlw` + `por` for the rotates, `pxor`/`pand` for Ch and Maj). The
scalar core does a hash in ~2,160 cycles; the four-lane path does four in
~3,744, so 936 cycles a hash. The missing 1.7x is per-call overhead: a call is
only four hashes long, and every call reloads the 16 message vectors through
`lq`, rebuilds the nonce words in C, and pushes/pops eight state vectors. Batch
more nonces per call and that gap is where the next 1.5x lives, not in the
rounds.

The kernel also had two bugs that made it look broken rather than slow. Its
prologue aligned the stack with `andi $sp, $sp, 0xfff0`, which zero-extends and
truncates the pointer to 16 bits - the console took a TLB miss at `0xe530` in
its own self-test. And the C wrapper read the result buffer as `[lane][word]`
when the assembly stores `[word][lane]`, so every digest was four lanes
interleaved and the self-test never passed; the host stub made the same
assumption, which is why `make hosttest-mmi` agreed with itself and disagreed
with the hardware. Both are fixed, and the model now starts from a real EE stack
address and checks the frame's alignment, bounds and restore.

The console also verifies itself: X+O on the entry screen loads the built-in test
vector, and the solve screen compares the result against a hardcoded nonce and
response table for difficulties 1..32, refusing to report a pass it did not earn.

```bash
cd src/sony/ps2 && make hosttest       # the scalar core's known-answer vectors, on this machine
cd src/sony/ps2 && make hosttest-mmi   # the MMI wrapper + the generated asm in a 128-bit model
```

## SHA-256 on a Dream Multimedia DM500-S

The port lives in [`src/dreambox/`](src/dreambox/). It is a 2004 satellite
receiver, not a general-purpose computer: a freestanding PowerPC 405 binary
stops the Gemini/Enigma GUI, takes over the 720x576 8bpp vulcanfb with the PS1
port's screen, and serves the ESP32-S3 line protocol over TCP so a Python
client can send a challenge and receive the nonce and response.

| | |
|---|---:|
| SoC | IBM STBx25xx, PowerPC 405, 252 MHz (PLB 63 MHz) |
| RAM / flash | 32 MB / 8 MB |
| OS | Linux 2.6.9, Gemini 4.20; the solver is static and freestanding |
| display | vulcanfb 720x576, 8bpp pseudocolor |
| benchmark | six TCP `SCAN` runs at difficulty 32; the first 3 s warm-up is discarded; each counted run held the scanner for 5 s |
| rate | **59.30 kH/s mean**, 59.32 kH/s median, 59.22-59.34 kH/s range |
| efficiency | ~4,250 cycles per 64-byte-block digest at 252 MHz |
| implementation | portable C `sha256_soft`, one 64-byte block per nonce, no SHA extension, GPU or SIMD |
| known-answer | PS1 d12 vector -> nonce 1206 and the expected response; a d18 solve -> nonce 91880; both match `hashlib` |

The five counted runs took 293,888 / 290,816 / 292,864 / 291,840 / 303,104
tries in 4.953 / 4.911 / 4.937 / 4.923 / 5.108 s. The rate is flat to about
0.2% across the trials. Do not quote the server's per-250 ms `rate_hs` field
as the benchmark: it aliases the 1024-hash batch against the millisecond clock,
so its samples jump between roughly 64 kH/s, 68 kH/s and lower values.
`tries * 1000 / elapsed_ms` over the run is the stable number.

At 59.3 kH/s the mean times are 0.07 s at difficulty 12, 1.1 s at 16, 17.7 s
at 20, 4m43s at 24, and 20.1 h at 32. That is 15.6x the PS1's 3.8 kH/s and a
little over 2x its cycles-per-hash efficiency, on a 252 MHz PowerPC 405 with
no SHA extension.

Reproduce with [`src/dreambox/benchmark.py`](src/dreambox/benchmark.py) while
the solver is running on the box:

```bash
cd src/dreambox
python3 benchmark.py --host 192.168.1.64
```

## SHA-256 on an ESP32-S3 (the one-block hardware engine)

The ESP32-S3 port lives in [`src/espressif/s3/`](src/espressif/s3/): plain C on
ESP-IDF, a UART/USB line protocol, and the chip's SHA accelerator (TRM chapter
18) in Typical SHA mode. The Anubis `sha256` message is one 64-byte block, so
each nonce is one write of `SHA_M_0..15`, one `SHA_START`, a poll of
`SHA_BUSY`, and a read of `SHA_H_0` (difficulty ≤ 32 needs only the first
digest word).

| | |
|---|---:|
| board | ESP32-S3-DevKitC-1, ESP32-S3 QFN56 rev v0.2 |
| cores / clock | 2x Xtensa LX7, 240 MHz; crypto clock 160 MHz; APB 80 MHz |
| firmware | ESP-IDF v6.3.0, C |
| SHA-256 mode | Typical SHA, mode 2, one 64-byte block per nonce |
| scan rate, H0-only, 5 s sustained at difficulty 32 | **372,453 H/s** |
| `BENCH`, hardware, full 8-word digest | 237,326 / 237,332 / 237,333 H/s (3 runs) |
| `BENCH`, software C fallback | 44,683 H/s |
| hardware / software, full digest | **5.31x** |
| scan / software, H0-only | **8.34x** |
| live difficulty 16 solve | nonce 68362, 183 ms, 371,946 H/s |
| live difficulty 20 solve | nonce 345884, 936 ms, 369,342 H/s |

The 5-second scan produced 1,863,680 tries in 5.003 s; the per-second windows
were 372,597 / 372,507 / 372,477 / 372,462 / 372,453 H/s, so the rate is stable.
Both live responses were checked with `hashlib`. At 372.45 kH/s the expected
tier times are:

| tier | difficulty | expected hashes | expected time |
|---|---:|---:|---:|
| light | 8 | 256 | 0.7 ms |
| medium | 16 | 65,536 | 0.18 s |
| hard | 24 | 16,777,216 | 45.0 s |
| 32-bit nonce space | 32 | 4,294,967,296 | 3 h 12 m |

**Why the scan is faster than `BENCH`.** The scan only reads `SHA_H_0`; the
`BENCH` path reads all eight digest words so it can print a full digest for
both kernels. The difference is register traffic, not a different SHA engine:
237.3 vs 372.5 kH/s.

**Why it is not in the MH/s range.** This is not a SHA-NI instruction; it is a
block engine fed through APB. Every candidate pays 16 message-word writes, a
start, a poll, and at least one digest read, and the block engine itself has a
fixed per-block cost. The measured numbers above are the honest result. The
register interface is also little-endian while the SHA-256 block is big-endian;
the driver byte-swaps both sides. `SHADBG` prints the raw `H` words next to the
expected KAT digest if that ever regresses.

## `meatrider`: two compressions and a price tag

The Bitcoin-shaped tier ([README](README.md#meatrider-proof-of-work-priced-in-bitcoin))
is SHA-256, twice, over an 80-byte header. Header bytes 0..63 are fixed for a
challenge, so their midstate is compressed once and a hash costs **two**
compressions afterwards: the 16-byte block holding `time`, `nBits` and the nonce,
then the second SHA-256 over the 32-byte digest.

As of **2.85 "NyaNyaNyaNyaaaaNyaIMadeYouEatYourParents!2.0"** every kernel below has run on real hardware — a laptop, a
Colab T4, two Kaggle T4s, a Colab TPU and an Intel Iris Xe — and been checked
against an independent Python implementation of the header, not merely against
itself. That shape is the standard Bitcoin miner loop, so the tier carries one
kernel per optimisation the rest of this repository already has — and because
every kernel recomputes the same header, the table below is also the test:

| backend | hashes/second | vs portable C |
|---|---:|---:|
| portable C, one core (`src/meatrider/meatrider.c`) | **2.14 M** | 1x |
| SHA-NI, one core (`meatrider_shani.s`) | **6.27 M** | 2.9x |
| AVX2, 8 nonces per pass (`meatrider_avx2.s`) | **6.91 M** | 3.2x |
| AVX-512, 16 nonces per pass (`meatrider_avx512.s`) | not run here | this CPU has AVX-512 fused off; see the Colab table below |
| WebGPU (`webgpu/meatrider.wgsl`, Iris Xe) | **43-62 M** | 20-29x |
| Vulkan (`src/vulkan/spvasm/meatrider_comp.spvasm`, Iris Xe) | **89.4 M** | 42x |
| OpenCL (`src/meatrider/meatrider_opencl.cl`, Iris Xe) | **154-168 M** | 72-78x |
| wasm32, 4-lane SIMD128 (`wasm/meatrider_simd.wasm`) | **4.0-4.5 M** | 1.9x |
| wasm32, scalar (`wasm/meatrider_pow.wasm`) | **1.75-1.93 M** | — |
| pure JavaScript (browser fallback) | **0.12 M** | 0.05x |
| PTX (`src/meatrider/meatrider.ptx`) | 51 checks in the simulator | no NVIDIA device on this machine; see the Colab table below |
| Antminer S21 Pro, for scale | 234 T | 1.0e8x |

```bash
python3 tools/meatrider_backends.py            # every kernel, on the same header
node wasm/verify-meatrider-simd.mjs            # the 4-lane browser kernel, 1,993 checks
node wasm/verify-meatrider.mjs                 # the scalar browser kernel, 426 checks
deno run --allow-all tools/meatrider-webgpu.mjs  # WebGPU, 203 digest comparisons
python3 src/meatrider/test_meatrider_ptx.py    # the PTX kernel, in ptxsim
python3 src/nvidia/ptx/...                     # see "PTX: hand-written kernels, no nvcc"
```

`tools/meatrider_backends.py` is the one to run: it asks every available kernel
for the digest of the same nonces and compares against an independent Python
implementation of the header (`tools/meatrider_ref.py`), then makes each kernel
mine a real rung and re-verifies the winning nonce in C. The rates above are one
run on an i7-1260P with an Iris Xe, one thread, and are recorded in
[`results/meatrider-backends.json`](results/meatrider-backends.json); the
accelerators are measured on whole 2^22-nonce dispatches, which is why their
column moves in steps, and the same laptop gives ±10% between runs (Vulkan's
spread is wider because ANV recompiles the pipeline on some dispatches).

Four things are worth being precise about:

- **The kernel is byte-identical across the tier, the *driver* is not.** The
  SHA-256 compression in `src/cpu/x64/avx2.s` does not care which bytes it is
  compressing, so `tools/gen_meatrider_s.py` re-emits the `sha256` tier's
  assembly under `meatrider` symbols and `meatrider_simd.c` feeds it Bitcoin
  blocks. The two copies exist so the tiers can diverge — fusing both
  compressions of a Bitcoin hash into one kernel is a `meatrider` change.
- **Batching works here, and that used to be wrong.** The `sha256` tier appends
  the nonce to the message, which is why AVX2 can hash 8 candidates at once;
  `meatrider` puts the nonce *inside* the header, and an earlier version of this
  file claimed that made batching impossible. It does not: block 1 differs only
  in its fourth word and block 2 is built from the first digest, so the batch
  path runs the compression kernel twice per lane group. 8 lanes at 3.2x rather
  than 8x because the portable C reference keeps the whole message schedule in
  registers with a rolling window while the vector kernels spill it to a stack
  frame — the win is bounded by memory traffic, not by the rounds.
- **SHA-NI is now used, and the wasm module stays portable.** `2.9x` for the
  native path; `src/meatrider/meatrider.c` remains the single implementation the
  wasm module compiles, so the browser and the server still agree bit for bit.
  The native library picks the fastest kernel per call, `ANUBIS_MEATRIDER_BACKEND`
  overrides it, and `anubis_meatrider_backend_digest()` asks one kernel directly.
- **Small rungs stay on the CPU.** A dispatch costs ~60 ms; the AVX2 kernel does
  a 2^11 rung in a millisecond and 2^20 in 150 ms. The crossover at 6.9 MHash/s
  CPU against 154 MHash/s GPU is about 2^19, so `anubis_solve_meatrider()` keeps
  anything below 2^20 on the CPU unless `ANUBIS_MEATRIDER_MIN_WORK` says
  otherwise. On this machine's Intel GPU OpenCL measures about 2.5x Vulkan for
  this tier even though the dispatch order prefers Vulkan.
- **The ladder is priced for a browser, and a GPU laughs at it.** The `atom` rung
  is 2^28 hashes: 4 minutes for the browser column, 1.6 seconds for OpenCL on an
  integrated GPU. This was always true of SHA-256d — Bitcoin ASICs have done it in
  microseconds since 2013 — but the repository now contains the GPU path, so the
  number is measured rather than assumed. A gate that wants its rung to cost what
  it says has to price the client it is aimed at; a bot with a GPU pays 1/73rd of
  the browser column.

### On a Colab T4

A free Colab T4 is the NVIDIA hardware this project has run on, and its CPU turned
out to have the AVX-512 the Kaggle box did not:

| kernel | Colab T4 box | this laptop |
|---|---:|---:|
| portable C | 1.44 M | 2.14 M |
| AVX2 ×8 | 6.94 M | 6.91 M |
| AVX-512 ×16 | **8.7-10.8 M** | not run (fused off) |
| OpenCL (on the T4) | 654.6 M | 154-168 M (Iris Xe) |
| CUDA, the `.cu` kernel | **785.8 M** | — |
| PTX, driver-JITed | **994.7-1199.5 M** | — |

`python3 tools/meatrider_backends.py` after `make CUDA_ARCH=sm_75` gives the
first five rows; `python3 src/meatrider/test_meatrider_ptx_gpu.py` gives the last.
The whole run is [`colab/meatrider-colab.ipynb`](colab/meatrider-colab.ipynb), and
the digests were checked per kernel: 60/60 for cpu, avx2 and avx512, and a real
mine whose nonce the C reference re-derived for opencl, cuda and ptx.

Two things that run only there, and their numbers:

- **AVX-512 works.** The 16-lane kernel passes all 60 digest checks. Two runs on
  shared Colab CPUs read 8.69 and 10.82 MHash/s against 6.94 and 4.62 for AVX2 —
  1.25x and 2.3x — so the box is too noisy for a single ratio, but not for the
  conclusion: the lane count does not double the rate, because one hash is two
  compressions through a stack-spilled schedule.
- **The generated PTX is the fastest thing on a T4.** Both compressions are fully
  unrolled and the whole message schedule lives in registers, where nvcc keeps a
  loop. Two measurements, both correct, on the same box: the standalone script
  (`test_meatrider_ptx_gpu.py`, 5 solves at each of d=16/20/24) reads 994.7, and
  the rate harness at d=23 reads 1199.5 in the same kind of run where the `.cu`
  kernel reads 785.8 — so the apples-to-apples figure is **1.53x**, and 994.7 is
  what the same kernel does under a different difficulty mix. The driver JITs the
  checked-in `meatrider.ptx` directly (no nvcc, no ptxas, no cubin), and
  `ANUBIS_MEATRIDER_PTX=1` makes the library's CUDA slot use it.

### On Kaggle's two T4s

`src/meatrider/kaggle_meatrider/` measures the same tier with one T4 visible and
then with both. The generated PTX scales cleanly, and the numbers come from the
device's own dispatch count rather than an estimate:

| | one T4 | two T4 | scaling |
|---|---:|---:|---:|
| PTX, per device | 1,285.9 M | 1,285.9 M | wall time 26.1 -> 26.5 ms per solve |
| PTX, aggregate | 1,285.9 M | **2,534 M** | **1.97x** |

Eight chunk dispatches on the winning device in the same time on one device and on
two, so the second card is doing its own slice and not costing the first one
anything. The `.cu` kernel reads 1,217.8 M on one T4 against the PTX's 1,285.9
(1.06x for the generated kernel, the same direction Colab showed). Its two-device
row reads 1,295.6 M, i.e. 1.06x, which cannot both be true if the devices run in
parallel (the count doubles while the wall time is unchanged), so that row is
marked unresolved rather than published: settling it needs a dispatch counter in
`meatrider_cuda.cu` the way the PTX loader has one.

### On a Colab TPU

The tier's PJRT program (`build_module_meatrider()` in
`src/google/tpu/tpu_backend.c`) compiled and ran on a Colab TPU
(`TPU: PJRT 0.116, 1 device`): difficulty 12 and difficulty 20 both mined, and both
winning digests were re-derived in C and agreed
(`python3 src/meatrider/test_meatrider_tpu.py`, 12 checks). What is *not* measured
is throughput: the module is 857 KB / 12,682 lines of StableHLO for 8 lanes, the
first call on a challenge pays a compile, and the sustained rate is PJRT dispatch
per 8-lane window rather than arithmetic. `--bench` times repeated solves on one
cached executable; that row stays empty until someone runs it and writes the
number here.

### On Kaggle (2× Tesla T4)

`src/meatrider/kaggle_meatrider/` measures the same tier with one T4 and then with
both, and the CUDA backend splits the nonce space across the devices it can see:

| kernel | one T4 | two T4 | scaling |
|---|---:|---:|---:|
| CUDA, the `.cu` kernel | 1,217.8 M | not published | see below |
| PTX, per device | 1,285.9 M | 1,285.9 M | same wall time per solve |
| PTX, aggregate | 1,285.9 M | **2,534 M** | **1.97x** |
| OpenCL | 631.9 M | 574.5 M | 1x (the OpenCL backend uses one device) |
| AVX-512 ×16 | 14.27 M | 13.19 M | the Xeon's, not the GPU's |
| AVX2 ×8 | 7.47 M | 7.04 M | |
| portable C | 1.98 M | 1.97 M | |

Two T4s are worth **1.97x** on the PTX path: eight chunk dispatches on the winning
device in 26.1 ms with one card and in 26.5 ms with two, counted by the device
rather than estimated. The `.cu` kernel's one-T4 row is 1,217.8 M (the PTX is
1.06x ahead there); its two-T4 row read 1,295.6 M, which would mean it spends 1.9x
longer per solve with a second card, and that is not published until
`meatrider_cuda.cu` can count dispatches the way the PTX loader does. An earlier
revision of this table said **2.10x** for the `.cu` pair: that came from an
estimator that counted the winning slice's absolute nonce, so a device-1 hit
claimed 1000x the work it did. The digest checks pass on both GPUs (20/20) before
any of this is quoted.

**Kaggle's CPU is not one machine.** The CPU-only kernel (`kaggle_meatrider_cpu/`)
landed on an `Intel Xeon @ 2.20GHz` with `flags: avx2` only — no `avx512f`, no
`sha_ni`, so it exercised the portable C and AVX2 kernels (14 checks, 68 digests
correct). The GPU kernel landed on an `Intel Xeon @ 2.00GHz` with
`avx512f avx512vl avx512bw avx512dq`, where the 16-lane kernel runs at 14.27
MHash/s against 7.47 for AVX2 — **1.91x**, the cleanest measurement of that ratio
in the project (`7 solves at d=20`, one thread). So AVX-512 exists on some Kaggle
instances and not others, which is exactly why the table above names the CPU.

The browser column in the README ladder is at 1.0 M/s (the original scalar wasm
kernel). With the 4-lane SIMD kernel the gate now serves, those times shrink by
2.3x; the pure-JS fallback is 8x worse. The money column does not move at all —
it is `2^difficulty` hashes at the ASIC's price, whatever device does them.

## TPU: Argon2id, the chain is the wall

The `argon2id` tier is m=19456 KiB, t=2, p=1: 38,912 one-kilobyte block
computations per nonce, each one depending on the block before it. Unlike
`sha256` (independent messages) and `tensor` (a GEMM), there is no parallelism
*inside* a nonce, so
[`src/google/tpu/argon2_pjrt.c`](src/google/tpu/argon2_pjrt.c) parallelises the
only thing it can - nonces. The whole matrix is one int32 tensor
(`lanes * m * 256`, u64 as lo/hi pairs), a `stablehlo.while` walks the 38,912
steps, and every lane advances one block per iteration; `index_alpha` is i32
pairs with `mulhi32`, no divides and no unsigned compares, and pass 0's
data-independent address words are uploaded once because they depend only on
`(m, t)`.

Correctness came first, because a wrong fill also "runs fast". The device's
fill was compared with the host reference at one column round, one row round,
2 rounds, 4 rounds and the full 8+8 rounds - bit-identical at every truncation
- and the selftest passes at m=8/t=1 and m=64/t=2 (4 lanes). One real bug was
found this way and it was in the graph, not the device: the loop XORed `q` back
into a result that already contained it, so the first fill was right and every
later block was `rounds(t)` alone.

| | Argon2id, m=19456, t=2 |
|---|---:|
| 1 CPU thread, this machine | 35.3 H/s (28.3 ms/hash) |
| 2x Xeon E5-2680 v4, 28 threads | 411 H/s |
| **TPU v5e-1, 32 lanes** | **9.38 H/s** |

Measured with the executable deserialized (`--load`), so no compile is in the
loop, and with the first window discarded: 192 nonces in 6 windows, 20.5 s wall,
9.376 H/s, steady state 9.379 H/s. The per-window device time is 3411.6-3411.8
ms across all six windows - flat to 0.006%, which is what a latency-bound chain
looks like. That is 106.6 ms per nonce chain, or 87.7 us per block fill for all
32 lanes at once. Host cost is 4.1 ms of input blocks and 0.5 ms of tags per
window, 0.13% of the wall, and the 20.7 MB serialized executable compiles in
11.9 s once per `(m, t, lanes)`.

Why the 819 GB/s does not help: a block fill touches the previous block, the
reference block, the block being replaced and the write - ~4 KiB, so a window
of 32 nonces moves 4.86 GiB in 3.41 s, **1.42 GiB/s, or 0.19% of HBM**. To
saturate the HBM at this chain length you would need ~17,000 lanes, which is
330 GiB of matrix - 21x the chip's memory. The body is also only ~20k i32 ops
per fill; 87.7 us is ~140k cycles at 1.6 GHz, about 7 cycles per vector op,
i.e. the dependency chain, not issue rate or bandwidth.

So `argon2id` stays on the CPU. The honest summary is that the TPU is 3.8x
slower than **one** CPU core here and ~44x slower than the 28-thread Xeon,
and that this is the tier where the device's advantages (bandwidth, MXUs) are
structurally irrelevant. The obvious follow-up is a lane sweep: 32 lanes cost
637 MB of the 16 GB HBM and the per-window time was already sub-linear at 1 vs
4 lanes (166 vs 112 ms at m=64/t=2), so 128-256 lanes may still be free in time
- 128 lanes would be ~37 H/s, 256 lanes ~75 H/s, both below the CPU tier.

Raw data: [`results/argon2id-tpu-2026-11-21.json`](results/argon2id-tpu-2026-11-21.json).
Reproduce: `cc -O2 -I. -o argon2_pjrt argon2_pjrt.c -ldl` in
`src/google/tpu`, then
`./argon2_pjrt --lib $LIBTPU --run-matrix --selftest` for correctness and
`./argon2_pjrt --lib $LIBTPU --lanes 32 --difficulty 32 --stress 20 --json`
for the rate (add `--serialize F` once, `--load F` afterwards).

### No boost button, but there is a flag table

Before believing that a hidden switch could rescue this tier, the library was
read instead of guessed at. `libtpu.so` (451,904,656 bytes) carries 751,967
defined symbols, but only 83 dynamic exports - `GetPjrtApi`,
`GetLibtpuSdkApi`, `TpuTopology_*`, `TpuProfiler_*`, `TpuEmbeddingEngine_*`,
`TpuStatus_*`, the TF kernels. Nothing resembling "execute faster".

What it does carry is a flag table: 2,797 `FLAGS_*` variables, of which 1,079
are `xla_tpu_*` and 142 are `xla_jf_*`. The ones that could matter for one long
dependent chain are `xla_jf_critical_path_scheduler`, `xla_jf_vliw_scheduler`,
`xla_optimization_level` ("Numerical optimization level for the XLA compiler
backend"), and the code emitters `xla_llvm_isa_emitter{,_force,_bundles}`;
`xla_jf_naive_bundle_packer` only changes compile time. The channel is
`LIBTPU_INIT_ARGS` (a string in the image); `XLA_FLAGS` does not reach these -
the `xla_jf_*` ones are rejected there. That is the closest thing to a boost
button in this library. It was measured on a Colab v5e1 at a 4,194,304-lane
window, three interleaved rounds per set, same binary, only `LIBTPU_INIT_ARGS`
changing:

| flag set | median | min-max | vs baseline |
|---|---:|---:|---:|
| baseline | 662.8 MHash/s | 640.0-664.4 | - |
| `xla_jf_critical_path_scheduler=true` | 665.7 | 620.7-670.4 | +0.4% |
| `xla_jf_vliw_scheduler=true` | 669.8 | 649.9-670.5 | +1.1% |
| `xla_llvm_isa_emitter=true --xla_llvm_isa_emitter_force=true` | 657.9 | 622.4-668.4 | -0.7% |
| `xla_optimization_level=EFFORT_O1/O2/O3` | 663.1 / 631.4 / 654.4 | one run each | within noise |

Run-to-run spread on this VM is ~3-4% and the baseline drifted 630-669 across
sessions, so every one of those is noise. There is nothing for a scheduler flag
to win here: the module is elementwise vector ops and the pipeline already runs
at 98.7% of its asymptote (1.41 ns per lane). Separately,
`xla_optimization_level` takes the enum `EFFORT_O0..O3`, not an integer - `=3`
is rejected with a list of the legal values, which is how that row was found.

The scripts remain for other workloads:
[`src/google/tpu/colab_argon2_flags.sh`](src/google/tpu/colab_argon2_flags.sh)
runs the serialized Argon2id executable under each flag, and
[`src/google/tpu/colab_tpu_flags_all.sh`](src/google/tpu/colab_tpu_flags_all.sh)
does all five tiers at once, with argon2id recompiled per set so a codegen flag
is not silently ignored by `--load`.

There is no clock, voltage or power-limit flag: 17 of the 2,797 names match
clock/freq/throttle/power at all, and they point the other way -
`tpu_throttle_when_idle`, `tpu_throttle_idle_timer_duration`,
`tpu_throttle_when_continuation_queue_empty`. The power manager limits itself
for thermal and droop reasons and only reports it as counters
(`PWRMGR_*_THROTTLE_CORE_DEBUG_STATS_CLOCKS_SKIPPED`,
`THERMAL_THROTTLE_CLOCKS_SKIPPED`, `LDIDT_BRAKE_EVENTS`); nothing in the image
lets software raise that limit.

The "no XLA" door exists too, just not in `.dynsym`:
`tpu::EncodeProgram<pufferfish::isa::EncoderPfBarnaCoreSequencer, ...>` turns an
ISA program proto into a `TpuTypedHostDmaBuffer<unsigned char, 32>`, and
`deepsea::executor::DeepseaExecutor::LoadProgram` / `RunProgram` execute it. Using
those means calling internal C++ by base+offset and redoing it for every libtpu
release, in order to skip an 11.9 s compile that `--serialize`/`--load` already
skips. Not worth it, and it cannot move a chain that costs ~7 cycles per vector
op because of dependency latency rather than issue rate.

### Adding chips is free, lanes are not

A slice with eight addressable devices (v3-8, v5e-8) needs no sharding for this
tier: lanes are independent nonces, so one process per device is eight
independent problems. `--device-index K` selects the device and
[`src/google/tpu/colab_argon2_multidev.sh`](src/google/tpu/colab_argon2_multidev.sh)
starts one process per chip, sums the per-device steady rate and prints the
per-chip chain time. One chip measures 9.376-9.381 H/s with flat windows, so
eight chips should read ~75 H/s - still below the 28-thread Xeon's 411 H/s, and
the only way this tier wins is many lanes per chip, which is exactly the axis
the chain punishes. That sweep is the open question, not this one.

## TPU: the `sha256` tier, 700 MHash/s

The same PJRT client (`src/google/tpu/sha256_pjrt.c`) also runs the `sha256`
tier, and this is the one it is genuinely good at. A `sha256` challenge is many
independent 64-byte messages - one per nonce - so there is no chaining: iota
gives each lane its nonce, four byte-splices patch it into the 16 message words,
64 rounds of add/xor/rotate run over `tensor<Nxi32>`, and the device answers one
question per lane: is `H0 >> (32-difficulty)` zero? The host gets one byte per
lane, and re-derives the digest of the winning nonce on the CPU.

Window size is the whole tuning story, because the fixed cost per execute is a
launch plus a copy:

| window (lanes/execute) | rate | per window |
|---:|---:|---:|
| 8,192 | 18.0 MHash/s | 0.455 ms |
| 262,144 | 375.9 MHash/s | 0.70 ms |
| 524,288 | 476.9 MHash/s | 1.10 ms |
| 1,048,576 | 560.5 MHash/s | 1.87 ms |
| 2,097,152 | 633.1 MHash/s | 3.31 ms |
| 4,194,304 | 668.5 MHash/s | 6.27 ms |
| 16,777,216 | **700.2 MHash/s** | 23.96 ms |

The 343 MHash/s this section used to report was not the device: the client
refused `--window` above 262,144 lanes, and the curve was still climbing when
that assertion tripped. Raising our own cap to 16.7M lanes doubles the rate,
and the per-window time stays honest - 16.7M lanes is 16.7M hashes per execute
in 24 ms. A verified run at 4.19M lanes and difficulty 24 found nonce 29258703
(`000000cc4fb432e4...`), so the wider window is not a faster wrong answer.

Every row was verified: the program prints the winning nonce's digest and the
CPU recomputes it, and the same nonce (`740876`, digest `00000328…`) came out at
every window size because the scan order is deterministic. The knee is not
reached at 262k - the rate kept climbing to 16.7M, where it flattens at 700 M/s
is a floor for this configuration, not a ceiling.

For scale: the browser's four-wide wasm kernel is ~8 MHash/s and the engine's
AVX2 path ~8.3 MHash/s per core, so a single v5e chip is **~84x** either of
them. Compile is ~1.5 s once per challenge, the same trade the page makes when it
compiles a HashX program.

**What that means for the tier.** At 700 MHash/s, difficulty 24 (16.7M expected
hashes) is ~0.05 s on one chip, and difficulty 32 is ~12.5 s. `sha256` is
therefore a speed bump, not a wall, against anyone with TPU time - and unlike
the memory-hard tiers, the work is embarrassingly parallel on exactly the
hardware clouds sell cheaply. This is the argument for raising `sha256`'s
default difficulty on exposed sites, or steering high-value deployments to
`argon2id` (19,456 KiB per hash, so the same axis does not apply) or `hashx`
(program generation per challenge, which a batch compressor does not amortise).
It is also a reason to treat "the browser takes 2 s" as a statement about honest
browsers, not about attackers.

Limits, stated plainly: the device-side test looks at `H0` only, so difficulty
is capped at 32 bits; the client handles single-block messages (decoded
challenge up to 51 bytes, which is what Anubis issues); and the compile is per
challenge, so a solver that meets a fresh challenge every request pays 1.5 s
before it can start hashing.

Raw data: [`results/sha256-tpu-2026-11-15.json`](results/sha256-tpu-2026-11-15.json).
Reproduce: `make sha256_pjrt` then
`./sha256_pjrt --lib /path/libtpu.so --bench-hashes 4000000 --window 262144 --json`.

## Cost of GPU hit verification

Every accepted GPU hit is re-computed once on the CPU. On 2× T4 that is
13.7 ms for Argon2id and 0.08 ms for HashX, so `--no-verify-gpu`
(`ANUBIS_GPU_NO_VERIFY=1`) removes exactly one hash per hit:

| workload | verify | no-verify | saved |
|---|---:|---:|---:|
| Argon2id d6 | 128.2 ms | 114.7 ms | 10.5% |
| Argon2id d8 | 128.7 ms | 115.5 ms | 10.3% |
| HashX d24 | 71.3 ms | 71.8 ms | ~0% |

The saving shrinks as difficulty grows beyond one GPU batch. Digests remain
correct with verification off (checked against argon2-cffi); it is a
benchmarking switch, not a production default. Raw data:
[`results/gpu-verify-t4.json`](results/gpu-verify-t4.json).

## Hardware (the Verilog reference in `beyond/`)

`beyond/` solves both challenge families in simulation — see
[`beyond/README.md`](beyond/README.md). Everything here is **cycle-accurate
simulation, not silicon**, so read it as architecture: the cycle counts are
measured, the clock is assumed. No static timing analysis has been run, so
"1 GHz" is a plausible target rather than a verified one.

### Test setup

| | |
|---|---|
| RTL | `beyond/rtl/` — SHA-256 PoW, full Argon2id, full HashX, eight-stack HBM3e, and the 365-engine card top in `rtl/top/` |
| Simulator | Icarus Verilog 12.0 (function), Verilator 5.020 (single-hash speed) |
| Machine | 56-core Xeon, Ubuntu 24.04 |
| Run | `make -C beyond remote-sim`, `make -C beyond remote-mpipe`, 2026-11-12 |
| Raw data | [`results/chip-throughput-2026-11-12.json`](results/chip-throughput-2026-11-12.json), [`results/chip-fill-writeback-2026-11-12.json`](results/chip-fill-writeback-2026-11-12.json), [`results/hbm3e-x8-2026-11-12.json`](results/hbm3e-x8-2026-11-12.json) |

### One engine

| algorithm | cycles per hash | hashes/s @ 200 MHz | @ 1 GHz |
|---|---:|---:|---:|
| `fast` / `slow` / `sha256` (2-block message) | 128 | 1.56 M | 7.8 M |
| `hashx` (512-instruction program) | 533 | 375 k | 1.88 M |
| `argon2id` (m=19456, t=2) | 5,165,657 | 38.7 | 193.6 |

The SHA-256 and HashX cores are small enough to replicate: 100 HashX engines
at 1 GHz would be ~188 M hashes/s, which is 1.7× the measured 2× T4 pair
without any memory pressure. Argon2id is the opposite — 5.2 million cycles and
139 MB of traffic per hash, so one engine is nearly irrelevant.

### Making a block cheaper: the one-cycle write-back

A block used to cost 260 cycles: 128 for the permutation, then 128 more to
walk the 128 output words out one per cycle. All 128 words are final at the
same instant, so they are now written in a single cycle.

| | before | after |
|---|---:|---:|
| cycles per block | 260.2 | **132.8** |
| cycles per hash (m=19456, t=2) | 10,126,531 | **5,165,657** |
| hashes/s per engine @ 1 GHz | 98.8 | **193.6** |
| yosys generic cells | 261,685 | **186,594** |

The area fell too, which is the part that surprised me: indexing
`out[64*f +: 64]` with the register `f` made yosys build a 128-way 8,192-bit
mux, while a constant index leaves an XOR tree per word. 1.96× the work in
72% of the cells. Measured with `make vlreal` at the real m=19456, which also
solved a challenge on the way — nonce 25, 5 leading zero bits. Raw data:
[`results/chip-fill-writeback-2026-11-12.json`](results/chip-fill-writeback-2026-11-12.json).

None of this moves the memory ceiling, so on one HBM3 stack the win is that the
link saturates at ~30 engines instead of 59: half the die for the same
5,870 hashes/s.

### Scaling Argon2id: engines vs HBM3

The question for Argon2id is never the datapath, it is whether memory keeps
the engines fed. `beyond/rtl/argon2/argon2_mpipe.v` carries N engines with K
hashes each against `beyond/rtl/mem/hbm3_model.v` (819 B/cycle, 350-cycle
latency, byte-credit admission). `fill_block` is a 133-cycle counter there, so
this measures arbitration, occupancy and latency hiding.

A block costs `max(133, 350 / K)` engine cycles, because each hash in flight has
exactly one outstanding request. Two contexts per engine therefore floor at 175
cycles and three reach the datapath's 133:

| engines | contexts | link | hashes/s @ 1 GHz | cycles/engine/block |
|---:|---:|---:|---:|---:|
| 40 | 2 | 809.5 / 819 GB/s | 5,813 | 176.8 |
| 59 | 2 | 819 / 819 GB/s | 5,888 | 257.5 |

40 engines is where one stack runs out: 819 B/cycle is 0.229 blocks/cycle at
3,584 B per block, times 175 cycles per block. 59 buys nothing more, it just
sits idle — the write-back did not raise this ceiling, it lowered the engine
count that reaches it.

One caveat moves the ceiling more than any other. A random 1 KiB Argon2 block
costs a DRAM row activate, so the link does not achieve its headline bandwidth:

| link efficiency | effective link | ceiling @ 1 GHz |
|---:|---:|---:|
| 100% (ideal) | 819 GB/s | 5,888 |
| 75% (realistic) | 614 GB/s | 4,406 |
| 50% (pessimistic) | 409 GB/s | 2,935 |

So the honest range for a 1 GHz, single-HBM3 design is **4.4–5.9 k Argon2id
hashes/s**, and it is the memory that decides it, not the engines.

### Eight HBM3e stacks

HBM3e is 9.6 Gb/s/pin on a 1024-bit bus: 1,228.8 GB/s per stack, so eight of
them are 9.82 TB/s. `beyond/rtl/mem/hbm3e_mem.v` is that subsystem — eight
instances of the same per-stack link model (byte-credit admission and the
350-cycle pipeline, unchanged) behind a router that sends
`stack = block % 8`. Only the *selected* stack can backpressure a request; a
shared ready would serialise eight independent links behind the slowest one.

| | measured |
|---|---|
| per stack | 1,228.0 B/cycle ×8 |
| aggregate | **9,824 B/cycle = 9.82 TB/s** at 1 GHz |
| balance | 12.50% per stack |
| integrity | 0 responses reordered, 0 lost, 0 overflow |

**The wall is the request port, not the DRAM.** One request per cycle at
Argon2's 3,584-byte average block is 3,584 B/cycle, so a single-port design
uses 36% of the memory it paid for. Measured, with everything else wide open:

| request lanes | offered | used | hashes/s @ 1 GHz |
|---:|---:|---:|---:|
| 1 | 3,584 B/cycle | 3,575 (36%) | 25,699 |
| **3** | 10,752 B/cycle | **9,801 (99.8%)** | **70,426** |

Three lanes are enough because 9,824 / 3,584 = 2.74 requests per cycle fill the
memory. Lanes are per-engine (`lane = engine % 3`), each with its own rotating
arbiter, and responses stay id-tagged through a compaction network: at most one
response per stack per cycle, so three lanes can never lose one and the design
needs no queue at all.

And contexts, not engines, are what hide the latency — `max(133, 350/K)`:

| contexts | cycles/engine/block | engines to fill 9.82 TB/s |
|---:|---:|---:|
| 1 | 387 | ~1,060 |
| 2 | 176.5 | 484 |
| **3** | **133** (the datapath) | **365** |

The last third of the engine count is bought with DRAM (19 MiB of extra hash in
flight) rather than silicon, which is the cheapest trade in this document.

**365 engines is the most this memory can feed.** Measured sweep, eight HBM3e
stacks, 3 request lanes, 1 GHz, 10,000-cycle window:

| engines | contexts | cycles/engine/block | memory used | hashes/s @ 1 GHz |
|---:|---:|---:|---:|---:|
| 177 | 2, one lane | 177.0 | 3,575 / 9,824 (36%) | 25,699 |
| 240 | 3 | 135.6 | 6,378 / 9,824 (65%) | 45,500 |
| **365** | **3** | **133.2** | **9,801 / 9,824 (99.8%)** | **70,426** |
| 550 | 3 | 200.4 | 9,799 / 9,824 (99.8%) | 70,518 |

Past 365 the extra engines have nothing to do: 550 of them — 50% more
silicon — add **0.13%**. The engines are no longer the limit at that point; at
133.2 cycles per block each engine is running at exactly the datapath's own
cost, and the link is at 99.8%.

Capacity is not a consideration at this scale: 365 engines x 3 contexts is
1,095 hashes in flight, 20.8 GiB of a 128 GiB memory. All 6,894 hashes that
would fit could be resident at once — the memory is bought for bandwidth, and
bandwidth is what runs out.

With a realistic DRAM derate the same design gives:

| link efficiency | memory used | hashes/s @ 1 GHz |
|---:|---:|---:|
| 100% (ideal) | 9,801 B/cycle | **70,426** |
| 75% (realistic) | 6,454 B/cycle | **46,582** |

So the honest range for a 1 GHz, 365-engine, eight-HBM3e design is
**46.6–70.4 k hashes/s** — 8–12× the single-HBM3 design and 26–40× the measured
2x T4 pair.

### The card: 365 engines

`beyond/rtl/top/anubis_argon2_card.v` is that design point as a single Verilog
top: the 365-engine array, the three request lanes, the eight HBM3e stacks, the
PCIe BAR0 register block and the UART console, wired together.
`make -C beyond card-argon2-max` builds it and drives it through BAR0 the way a
host would.

```
card: NENG=365 x KCTX=3 = 1095 hashes in flight, 8 HBM3e stacks, 3 lanes
  BAR0 ID=a0b15c01, busy=1 done=0, console started
  400 cycles: 773 blocks, 1094 requests (2.735/cycle), 9779.2 B/cycle of 9824
  throughput: 70122 hashes/s at 1 GHz, collisions=642 overflow=0
```

| | |
|---|---|
| engines | 365 x 3 contexts = 1,095 hashes in flight |
| memory | 8 x 1,228 B/cycle = **9.82 TB/s** |
| measured | **9,779 B/cycle (99.5%), 2.735 requests/cycle** |
| throughput | **70,122 hashes/s at 1 GHz**; 46,582 at a 75% DRAM derate |
| block cost | 133 cycles — the measured cost of `argon2_fill` |
| datapath area | 365 x 186,594 = **68.1 M generic yosys cells**, 6.0 M flops of block registers |
| die estimate | 12–25 mm² of logic at 12 nm, before the eight HBM PHYs |

One caveat, stated plainly: the engine array in that top is `argon2_mpipe`,
which charges each block the measured 133 cycles rather than instantiating 365
copies of `argon2_fill` — 68 M cells, which no simulator here will take. The
wiring and the cycle budget are therefore proven at 365 engines, while the
arithmetic is proven separately: per block against the reference, per hash
against argon2-cffi, and once end to end by `make vlreal` solving a real
challenge.

### One die, three machines

The three Anubis families want three different machines, so
`beyond/rtl/top/anubis_tri_chip.v` puts the right machine next to each other
instead of forcing one datapath to be three things. Only the host interface and
the board are shared.

| sub-chip | machine | why that shape | rate @ 1 GHz | cells |
|---|---|---|---:|---:|
| **A2I** | 365 engines x 3 contexts + 8 HBM3e stacks | the permutation is 133 cycles and the HBM link is the wall | **70,122 h/s** | 68.1 M |
| **HX** | `hashx_pool`, 128 lanes of `hashx_top` | a 533-cycle *serial* VM: latency-bound, so throughput is lanes | **240 M h/s** | 7.5 M+ |
| **SHA** | `sha256_pool`, 128 x `anubis_pow` | 128 cycles and ~8.5k cells: pure ALU, so throughput is lanes | **1.0 Ghash/s** | 1.1 M |

Roughly **77 M generic cells** (the HX figure counts only `hashx_exec` per lane, so it is a floor), and the Argon2 array is 88% of it — which is the
whole point: the two cheap algorithms cost almost nothing next to the memory
machine, so there is no reason to compromise any of the three.

Measured per lane (these are the numbers the pool sizes multiply):
1.88 M h/s for one HashX lane, 7.81 M h/s for one SHA-256 lane, and the Argon2id
array is the measured 70,122 h/s at 365 engines.

**Why not one universal core.** SHA-256's round is a wide combinational network:
on a general register ALU it is ~12 micro-operations, i.e. **6x slower** than the
hardwired 128-cycle core. HashX genuinely is a sequence of register ops, so it
runs natively on an ALU. Argon2id is a 128 x 64-bit permutation gated by DRAM.
Unifying the datapath would slow SHA-256 down to save at most 67 k cells against
a 68.1 M-cell array — a bad trade by three orders of magnitude.

**Where sharing *is* right:** the HashX program. It is up to 512 instructions
(8 KiB) and fixed for every nonce of a challenge, so all 128 HX lanes read one
copy. That is the only genuinely shareable resource in the design.

**And the honest note on the SHA-256 block:** replication is not the area-optimal
form of it. A fully unrolled, 64-stage pipelined SHA-256 reaches 1 hash/cycle for
~100 k cells, where 128 replicated scanners cost ~1.1 M for the same 1 Ghash/s.
PoW has no latency requirement, so the pipeline is the right answer — it just
isn't written yet, and the pooled version is built from a core that is already
verified against known vectors.

`make -C beyond tri-chip` runs all three on one die and checks each against its
reference: HashX must find nonce 228 (9 leading zero bits, the C reference's
first hit), SHA-256 must find nonce 83 with digest `008fa7f1...`, and the
Argon2id array's traffic must match its engine count and block cost.

### Talking to it, and asking it to check itself

A Raspberry Pi or an ESP32 reaches the chip over **SPI, QSPI or OSPI**: one
`spi_slave` block with `LANES = 1, 2, 4 or 8`, so the same RTL covers a Pi's
plain SPI, a Pi's QSPI and an ESP32-S3's OSPI. Measured: a byte in and a byte
out in 8, 2 or 1 SCLK cycles respectively, all three checked by `tb_spi`.

Writing the command byte **0x01** — over SPI or over UART, both decode into the
same signal — makes the chip test itself. It resets the Argon2 array first (it
loses its work, which is the point of a doctor request) and then runs:

| test | what it proves |
|---|---|
| **ARGON** | one real `argon2_fill` on a fixed block, XOR-folded over all 128 output words |
| **SHA** | one real `sha256_core` on a fixed block against a digest computed offline |
| **SIP** | one real `SipRound` on a fixed state, the HashX ALU's core operation |
| **MEM** | 64 requests spread over all 8 HBM3e stacks: every response must arrive exactly once with a valid id |
| **LIVE** | a counter the host polls — a dead clock cannot be detected by logic running on that clock |

The result comes back as a status byte on the SPI pads and on the status pins:
`{pass, done, busy, fail[3:0], 0}`.

**The checker is proven able to fail.** With `fault_inject` set the doctor
reports `fail_mask = 4'b0111`, and `tb_doctor` requires exactly that — a checker
that cannot fail proves nothing.

Two limits, so a PASS is not over-read: it tests one instance of each datapath
rather than all 365 Argon2 engines (they have identical layout, so a systematic
fault is caught but a single defective engine is not), and **MEM tests the
controller and id path, not DRAM cells** — the memory model here has no data
path, so a stuck bit inside a DRAM cell is outside what it can see.

### Benchmark: all three at once

`make -C beyond bench` runs the three sub-chips together with the difficulty set
impossible, so every lane hashes flat out and what is measured is the machine
rather than the size of a search:

```
bench: 24 A2I engines, 8 HX lanes, 8 SHA lanes, 8000-cycle window
  A2I : 1453 blocks, 649 B/cycle -> 4654 hashes/s at 24 engines
  HX  : 112 hashes of a 512-instruction program -> 571.43 cycles/hash,
        1.75 M h/s per lane, 224 M h/s at 128 lanes
  SHA : 968 hashes -> 66.12 cycles/hash, 15.12 M h/s per lane, 1936 M h/s at 128 lanes
```

| algorithm | measured per lane | design point @ 1 GHz |
|---|---|---|
| SHA-256 (1-block message) | 66.1 cycles/hash, 15.12 M h/s | 128 lanes -> **1.94 G h/s** |
| HashX (512 instructions) | 571.4 cycles/hash, 1.75 M h/s | 128 lanes -> **224 M h/s** |
| Argon2id | 649 B/cycle at 24 engines | 365 engines, 9,801 B/cycle -> **70,122 h/s** |

SHA-256 and HashX scale exactly with lane count, so a rate measured on 8 lanes
is the rate on 128. Argon2id does not: it is memory-bound, so the 24-engine
point above is compute-bound at 4,654 h/s and the design point is the 365-engine
measurement from `make card-argon2-max`.

Two footnotes so these numbers are not over-read. The HashX figure is 571.4
cycles per hash rather than the 533 that `tb_hashx` reports, because this counts
the search loop around each hash (scan, compare, next nonce) - that is what a
deployment actually pays. And the SHA-256 message here is one block; the
two-block case that `tb_pow` exercises costs 128 cycles.

Against the 2x Tesla T4 pair measured earlier: Argon2id **40x** (70,122 vs
1,759) and HashX **2.1x** (224 M vs 108.5 M). A Pi 5 reaches ~10.1 MH/s of
SHA-256 on its NEON/SHA-2 path, so 128 lanes are ~190x that.

### WebAssembly: HashX compiled to WAT

The HashX verifier is a 512-instruction VM, and its program is fixed for a whole
challenge — so it does not have to be interpreted. `tools/gen_hashx_wat.py` emits
the program as straight-line WAT (`wasm/hashx_jit.wat`, 1,171 lines, 10,232-byte
module) and `wat2wasm` assembles it. Same challenge, 2,000,000 hashes, Node 26:

| module | size | hashes/s | vs compiled WAT |
|---|---:|---:|---:|
| **hashx_jit.wasm** (compiled WAT) | **10,232 B** | **2,060,938** | — |
| baseline/hashx.wasm (official Anubis) | 35,983 B | 329,083 | 6.26x slower |
| simd128/hashx.wasm (official Anubis) | 35,863 B | 350,914 | 5.87x slower |

For scale, the C engine is ~571 cycles/hash: ~1.75 M hashes/s per core lane at
1 GHz. The compiled-WAT module lands in the same range as native C per lane,
which is the interesting result — hand-emitted WAT with no optimiser behind it,
against a Rust-compiled interpreter.

That was a build-time artifact for one challenge. The shipped version is the
same idea at run time: `wasm/hashx_jit.mjs` derives the program and emits the
module bytes in JavaScript, so `betterAnusbis`'s page and `tools/anubis_fetch.js`
compile whatever challenge they are handed, with no toolchain and no server round
trip. Same challenge, difficulty 20, 479,623 counted hashes, warm, one process:

| path | hashes/s | per hash | size |
|---|---:|---:|---:|
| **compiled in the page** | **2.90-3.18 M** | 0.31-0.34 us | 10,380 B |
| `hashx_pow.wasm` (our interpreter) | 0.43-0.46 M | 2.19-2.31 us | 15,237 B |
| official Anubis baseline | 0.37-0.39 M | 2.54-2.73 us | 35,983 B |
| official Anubis simd128 | 0.37-0.39 M | 2.54-2.72 us | 35,863 B |

So the runtime compiler is 6.7-7.0x the interpreter and 7.9-8.1x the module
Anubis ships, and all four agree on the nonce and the digest. The compile itself
costs ~6 ms per challenge, which is why the browser does it unconditionally and
why a threshold would be the refinement if very low difficulties ever mattered:
below about difficulty 12 the build is a larger cost than the search.

### Pure JavaScript: the sha256 fallback

The page can solve `sha256` with no WebAssembly at all: it happens
automatically when `WebAssembly` is missing or refuses the module, and
`#pure-js` on the challenge URL forces it. `fast` and `slow` have no wasm
module in the first place, so this JavaScript SHA-256 is their only browser
implementation.

This path was wrong until 2026-11-15: JavaScript masks shift counts to five
bits, so `bits>>>(8*i)` for `i>=4` repeated the low word, the 64-bit length was
written twice, and every digest was wrong. The numbers below are from the fixed
implementation, verified against `node:crypto` and the C engine's
`anubis_verify_bits` by `betterAnusbis/tests_js_sha256.mjs`.

Method: one fixed challenge (`9f2c1b4a...5c4b`), difficulty 20 (1,048,576
expected hashes), warm, best of three, Chrome 154 headless on the same
i7-1260P. The 4-wide wasm kernel ran in the same page and the JS rows never call
WebAssembly; both found nonce 5,133,809 with digest `00000dcaf513...79a7` — the
correctness cross-check, not an assumption. Node 26 on the same machine agrees
within ~15% (0.81-0.89 M/s reused, 7.59-8.31 M/s wasm) and the same two numbers
come out of `node betterAnusbis/bench-js-sha256.mjs --wasm`. The governor is
`powersave`, so
the ranges are run-to-run, not error bars; the first Chrome run was 2.5x slower
than the next two (cold start) and is kept in the raw data but not quoted here.

| path | hashes/s | per hash | note |
|---|---:|---:|---|
| **4-wide wasm kernel, same page** | **7.95-8.05 M** | 0.124-0.126 us | `sha256_pow_batch.wasm`, the fast path |
| **pure JS, reused padded block** | **0.87-0.91 M** | 1.10-1.15 us | the `sha256` fallback; ~9x slower |
| pure JS, fresh block per candidate | 0.34-0.38 M | 2.6-2.9 us | `fast`/`slow`; `sha256bytes()` |
| native C engine, one core | ~8.0 M | 0.125 us | for scale; the wasm kernel matches it |

Expected solve time at Anubis's tiers, from those rates:

| tier | difficulty | expected hashes | wasm | pure JS |
|---|---:|---:|---:|---:|
| light | 8 | 256 | 0.1 ms | 0.29 ms |
| medium | 16 | 65,536 | 8.7 ms | 74 ms |
| hard | 24 | 16,777,216 | 2.10 s | 18.8 s |

For `fast`/`slow` (nibbles, JavaScript only), the same one-shot rate gives
0.71 ms at light (d2), 0.18 s at medium (d4) and 47 s at hard (d6).

The fallback is enough for the light and medium tiers, which is what it exists
for. A hard `sha256` tier costs 19 seconds instead of 2, and a hard nibble tier
costs 47 seconds against 2 on the native path — that is the price of a browser
with WebAssembly disabled. The solver is single-threaded and a browser tab will
not use more cores, so the only lever is the wasm kernel (or WebGPU, which the
gate does not use).

Reproduce: `node betterAnusbis/bench-js-sha256.mjs --wasm` for the Node numbers;
the browser column is the challenge page loaded with `#pure-js`. Raw data:
[`results/js-sha256-2026-11-15.json`](results/js-sha256-2026-11-15.json).

### HashX in pure JavaScript

`hashx` has a JavaScript fallback too. When WebAssembly is unavailable, or
`#pure-js` is set, the page derives the challenge's program with the same
generator the wasm path uses and interprets its 512 instructions with 64-bit
BigInt arithmetic: the same opcodes, guarded backward branch and finalisation
as `hashx.c`. No wasm, no WebGPU.

Method: one fixed challenge, 500 hashes after one program derivation, warm,
best of three, Chrome 154 headless and Node 26 on the same i7-1260P. Derivation
is a per-challenge cost, so the tier table below adds it.

| path | hashes/s | per hash | note |
|---|---:|---:|---|
| program compiled to wasm in the page | ~3.2 M | 0.31 us | the fast path |
| `hashx_pow.wasm` interpreter | ~0.46 M | 2.2 us | the wasm fallback |
| **pure JS interpreter (BigInt)** | **12.8-15.3 k** | 65-78 us | no wasm; derivation 9-17 ms once |

At the tiers, derivation included:

| tier | difficulty | expected hashes | wasm (compiled) | pure JS |
|---|---:|---:|---:|---:|
| light | 7 | 128 | 0.04 ms | ~24 ms |
| medium | 15 | 32,768 | 10.3 ms | 2.44 s |
| hard | 20 | 1,048,576 | 330 ms | 78 s |

That is ~34x the wasm interpreter and ~240x the compiled program, which is what
512 instructions of 64-bit BigInt work per hash costs. The fallback is a
light-tier solution; medium is a couple of seconds and hard is over a minute.
Correctness is not assumed: `betterAnusbis/tests_js_hashx.mjs` runs solved
challenges through `hashx_pow.wasm` and the C engine's `anubis_verify_hashx`
and requires identical digests.

Reproduce: `node betterAnusbis/bench-js-hashx.mjs`; raw data:
[`results/js-hashx-2026-11-15.json`](results/js-hashx-2026-11-15.json).

### Argon2id in pure JavaScript

The last fallback. When WebAssembly is unavailable, or `#pure-js` is set, the
page runs Argon2id v1.3 with Anubis's parameters (m = 19456 KiB, t = 2, p = 1,
32-byte tag) in JavaScript: the reference fill from `third_party/argon2/ref.c`
ported to 32-bit `(lo, hi)` pairs, plus the WebGPU demo's BLAKE2b/H0/H'/tag
host code. It allocates one 19.9 MiB `Uint32Array` and reuses it for every
nonce, so a tab pays ~20 MiB while it solves.

Method: one hash (nonce 0) after warm-up, best of two or three, Chrome 154
headless and Node 26 on the same i7-1260P. This one is dominated by the
38,912 block fills, and the laptop's `powersave` drift is visible in it:

| path | ms/hash | hashes/s | note |
|---|---:|---:|---|
| wasm module (`argon2id_pow.wasm`) | 64.6-74.8 | 13-15 | the fast path |
| wasm module, same-session check | 85.9 | 12 | warm laptop |
| **pure JS, quiet run** | **620-735** | **1.4-1.6** | best measured |
| pure JS, warm laptop | 1050-1460 | 0.7-1.0 | later runs |

That is roughly **9-16x the wasm module** depending on which side of the drift
the runs land; the ratio within one warm session was 14.6x. At Anubis's tiers
(4/16/64 hashes expected), using the quiet 0.7 s/hash run:

| tier | difficulty | expected hashes | wasm | pure JS |
|---|---:|---:|---:|---:|
| light | 2 | 4 | 260 ms | 2.8 s |
| medium | 4 | 16 | 1.03 s | 11.2 s |
| hard | 6 | 64 | 4.1 s | 44.8 s |

A warm laptop roughly doubles those. This is the least practical of the three
JavaScript fallbacks — the wasm module is the right path whenever it loads —
but a browser with WebAssembly disabled can still clear a light Argon2id
challenge in a few seconds instead of being locked out. Correctness: the tag is
checked against `argon2id_pow.wasm` and the C engine's
`anubis_verify_argon2id` by `betterAnusbis/tests_js_argon2id.mjs`.

Reproduce: `node betterAnusbis/bench-js-argon2id.mjs`; the wasm comparison is
`node wasm/bench-a2i.mjs`. Raw data:
[`results/js-argon2id-2026-11-15.json`](results/js-argon2id-2026-11-15.json).

### `tensor`: one integer GEMM, and why WebNN is its real target

The three Anubis tiers all scale with integer/bit throughput, which is the axis
a CPU with wide SIMD is already good at and a GPU is often *worse* at. The
natural accelerated primitive is a matrix product, so `tensor` makes the work
exactly that:

```
raw    = hex_decode(randomData)
seed   = SHA256(raw)
stream = concat SHA256(seed || u32le(counter)) for counter = 0, 1, 2, ...
A[i]   = stream[i] & 0x7f                  uint8, N x N, row-major
B[i]   = int8(stream[N*N + i])             int8,  N x N, row-major
C      = A * B, exact int32
proof  = SHA256(C as N*N little-endian int32)
N      = 64 * clamp(difficulty, 2, 16)
```

Three details are load-bearing.

**It has to be integer.** Float addition reassociates, so a float GEMM gives a
different sum for every tiling, vector width and backend. The digest would then
depend on which kernel computed it and the server could not verify anything.
Integer accumulation in a fixed order is exact everywhere: the wasm kernel, the
JavaScript GEMM, WebNN and the C verifier produce identical bytes, and a digest
mismatch is a real failure, not rounding. WebNN is the one exception in form —
its `gemm()` is float-only — but the page widens to float32, where every
partial sum below 2^24 is still exact (see below).

**A is masked to seven bits.** A pair of products then always fits an i16
(2 x 127 x 127 = 32,258 < 32,767), which is what allows the wasm
`i16x8` dot and the x86 `maddubs`/`madd` kernels to use widening multiply-add
without saturation. Seven bits per byte is still 7/8 of the entropy, and the
stream is expanded from a SHA-256 seed, so nothing is lost.

**Verification costs one solve, not a search.** The digest covers every output
element, so a client cannot produce it without producing `C`, and the server
recomputes one GEMM per accepted pass: 20 ms at difficulty 8, 130 ms at 16.
That is a different cost model from the hash tiers, where verification is one
hash and the client pays `2^difficulty`; it is the price of making the tier a
real proof of compute rather than a lottery.

The page runs a **WebNN** `gemm` when `navigator.ml` exists, then the
wasm kernel, then the pure-JavaScript GEMM (also forced by `#pure-js`). WebNN
is the tier's real target: it is a JavaScript API that reaches NPUs and
integrated GPUs where a WebGPU dispatch is either slow or absent, and its
result is checked before it is trusted — the page recomputes two output rows in
JavaScript (0.4% of the work) and rejects the whole path if they disagree.
That check exists because backend `gemm` support is uneven; a backend that
returns nonsense, saturates, or silently drops to a wrong precision must not
be able to produce a digest the server would reject anyway.

The spec's `gemm()` only accepts float32/float16/bfloat16, so the page widens
the integer matrices to float32. That is still exact: every partial sum is an
integer bounded by `1024 * 127 * 128 < 2^24`, and float32 represents every
integer up to 2^24. The output is narrowed back to int32 after the read.

Correctness: the wasm kernel is checked in 48 cases against an independent
Node reference (`wasm/verify-tensor.mjs`, including all-127 and all--128
inputs), the page's JavaScript against `node:crypto` and an independent GEMM
(`betterAnusbis/tests_js_tensor.mjs`, including the WebNN reject path), and the
C verifier against a NumPy reference at every difficulty
(`anubis_tensor_digest`). The three implementations agree on the same
cross-check vectors.

Reproduce: `node betterAnusbis/bench-js-tensor.mjs --wasm` for the JS-vs-wasm
comparison on the same challenge, `node wasm/bench-tensor.mjs` for kernel-only
rates. Raw data:
[`results/js-tensor-2026-11-15.json`](results/js-tensor-2026-11-15.json).

### `tensor-v`: the same GEMM, a sampled server check

The 1:1 cost model above is the one thing about `tensor` that does not scale:
at difficulty 16 the gate spends 130 ms of CPU per accepted pass. `tensor-v`
keeps the client's work and makes the check proportional to the *output size*
rather than to the product:

```
BT[j][k] = int8(stream[N*N + j*N + k])   // B transposed: rows are contiguous
C[i][j]  = sum_k A[i][k] * BT[j][k]
leaf[b]  = SHA256("ANUBIS-TENSOR-VL" || chal || u32le(b) || C[b*32 .. b*32+31])
root     = binary Merkle root over the leaves, odd last duplicated
sample   = k blocks and one element per block, from SHA256(secret || challenge || root)
```

The client sends the root, receives the sample, and opens those blocks with
Merkle proofs. The server hashes each opened block to the root and recomputes
the one sampled element with a length-`N` dot product: `O(k*N)`, no GEMM.
Because the sample is chosen after the root and from a secret the client cannot
predict, a client that computed a fraction `f` of the elements passes with
probability `f^k` (`k = 96` → 4e-5 at `f = 0.9`).

Measured on the same machine (16-thread C client, single-thread verifier):

| difficulty | N | client root + tree | wasm client (`tv_solve`) | server audit | ratio |
|---|---|---|---|---|---|
| 8 | 512 | 18 ms | 82 ms | 2.4 ms | 1:34 |
| 12 | 768 | 32 ms | 269 ms | 3.0 ms | 1:90 |
| 16 | 1024 | 69 ms | 538 ms | 3.6 ms | 1:150 |

The transposed layout is what makes a sampled element check cheap: one column
of B is one contiguous row, so fetching `BT[j][*]` is `N/32` hashes instead of
`N` separate stream seeks. The server's ~3 ms at difficulty 16 is mostly those
stream hashes and the 15-level proofs; the dot products are noise.

Reproduce: `python3 tools/bench_tensor_v.py` (C client and verifier) and the
wasm timing in that section's `node` one-liner; the JSON is
[`results/tensor-v-2026-11-19.json`](results/tensor-v-2026-11-19.json).

The same benchmark on a Kaggle CPU kernel (2 Xeon cores at 2.20 GHz — a slower
box than the one above, so the client side stretches and the server side does
not) gives 2.6x at difficulty 2, 23x at 8 and **79.5x at 16**: 331 ms of client
work against 4.2 ms of server check. The ratio is the property that matters,
not the absolute number, and it moves with the client's machine because the
server's work is `O(k*N)` either way. That run is also the portability check for
this tier: it clones the `unstable` branch, builds, and passes
`test_tensor_v.py`, `test_tensor_v_gate.py`, the wasm cross-check and one real
challenge through the gate. Reproduce with
`kaggle kernels push -p src/core/kaggle_tensor_v`; the JSON is
[`results/tensor-v-kaggle-2026-11-20.json`](results/tensor-v-kaggle-2026-11-20.json).

The browser builds the tree in the wasm kernel (`tv_solve`, `tv_make_witness`);
the pure-JavaScript fallback (`tvTree`, `tvWitnessJS` in the page) is the same
tree written with the page's SHA-256, and `wasm/verify-tensor-v.mjs` +
`tests/test_tensor_v.py` pin that the two produce the same root and witness
bytes as the C core. The gate side is `tests/test_tensor_v_gate.py`: a real
backend, a real gate, an honest audit, a replay, a tampered block, and a
witness for a different sample.

The page's `tensor-v` path is: WebNN GEMM (when `navigator.ml` exists) into
the wasm `C` buffer, then `tv_solve_from_c` for the tree and `tv_make_witness`
for the sample. The same wasm module is the fallback GEMM. Without WebAssembly
the page builds the tree in JavaScript over whichever `C` it has (WebNN or its
own GEMM), so a browser with WebNN but no wasm still works. The WebNN result is
checked against two JavaScript rows before the tree sees it, and the tree/wasm
integration is exercised by `betterAnusbis/tests_js_tensor_v.mjs` with a fake
backend (bTranspose path, explicit-transpose retry, and a garbage matrix).

### WebGPU: three algorithms, three different verdicts

All three Anubis algorithms are now compiled to WGSL and run from the browser's
GPU (`webgpu/`). The point of putting them in one table is that "is WebGPU faster"
has three different answers:

| algorithm | WebGPU, Intel Iris Xe | WebAssembly, same browser | ratio | digests on the GPU | engine actually used |
|---|---:|---:|---:|---|---|
| **`sha256`** | **86.7 M hashes/s** | 2.53 M (4-wide) | **34x faster** | exact | **WebGPU** |
| `hashx` | 41.6 M hashes/s | 2.78 M | 15x faster | **wrong** | WebAssembly |
| `argon2id` | 3.6 hashes/s (278 ms/hash) | 13.2 (76 ms) | **0.27x, i.e. slower** | exact | WebGPU, against its own interest |

Measured back to back in one window on 2026-11-13 (load average 1.4-1.8, so the
desktop was idle), Chrome 145, Intel Iris Xe `gen-12lp` over Vulkan, each page
comparing itself against `wasm/*.wasm` in the same process. One window matters: the
same three figures move by 2-20x when the host is busy, and on this machine an iGPU
degrades far more than the CPU does because it shares memory bandwidth and needs the
CPU to submit work.

Two rows need their caveat attached rather than a footnote:

- **`hashx` is fastest-looking and unusable.** 41.6 M hashes/s against 2.78 M is a
  15x win, on digests that are wrong. The page's self-check refuses it and falls
  back to WebAssembly, so the number in the "GPU" column is the price of a
  backend that cannot be trusted, not a result.
- **`argon2id` works and loses.** 3.6 h/s against 13.2 is not a kernel bug: one
  hash needs 19,456 KiB, WebGPU caps a storage binding at 128 MiB, and six
  concurrent hashes cannot fill a GPU. The native Vulkan backend on the same
  hardware, with 64 concurrent hashes and 1.24 GB, gets 326 h/s. The limit, not the
  algorithm, is the story.

The rest of this section is the detail per algorithm.

#### HashX on WebGPU: the fastest wrong answer here

`tools/gen_hashx_wgsl.py` compiles the challenge's program to a WGSL compute shader
and the browser runs it on the GPU, one invocation per nonce. WGSL has no 64-bit
integers, so a `u64` is a `vec2<u32>` with the multiplies built from 16-bit limbs.
Hits are counted with an `atomicAdd` inside the shader, so a dispatch costs one
readback, not one per hash.

| engine | hashes/s | per hash | digests | |
|---|---:|---:|---|---|
| WebGPU, Intel Iris Xe (`gen-12lp`, Vulkan) | 41.6 M | 24 ns | **wrong** | 15x the wasm, and unusable |
| WebAssembly, this repo | 2.78 M | 360 ns | exact | the reference |
| WebGPU on SwiftShader, Xeon 56c box | 0.89 M | 1.1 µs | **exact** | a CPU emulator; wasm does 5.99 M there |

Same browser, same process, same program, 1,048,576 nonces per dispatch at
difficulty 255. Earlier runs of the same kernel measured 11.5-47.2 M depending on
load; the 41.6 M above is from the quiet window.

So the answer to "would WebGPU be faster for HashX" is **yes, by 15x on an
integrated GPU** — but from this machine that is a measurement of the same
instructions computing the wrong thing, so it does not go in the headline tables.
What it establishes is that the idea is worth the work, not that it works.

The wrong digest is identical across three different control-flow encodings
(nested loops with `continue`, a dispatch loop, and a build with all branch
handling removed), while the PRF, the u64 helpers and the first 113 VM
instructions are bit-exact on that GPU when dumped individually — so it is the
same wrong arithmetic, not a wrong jump. Two independent software backends
(SwiftShader on two machines) produce exact digests, which puts the burden of
proof on the Intel Vulkan compiler rather than on the WGSL.

**The page verifies before it trusts.** `webgpu/hashx.html` hashes eight known
nonces, compares them against the WebAssembly module, and only uses the GPU if
they all match; otherwise it says so and runs on WebAssembly. That is the same
rule the C engine applies to every GPU hit - a backend that cannot reproduce the
reference digest is not used, however fast it is - applied in the one place a
browser can apply it: up front.

| backend | self-check | engine used |
|---|---|---|
| Intel Iris Xe | fails: wrong digests | WebAssembly |
| SwiftShader (either machine) | passes | WebGPU |
| no WebGPU adapter at all | unavailable | WebAssembly |

`webgpu/README.md` has the backend matrix, the debug flags (`--dump-after`,
`--truncate`, `--no-branch`) and the four isolated probe pages used to reduce
this. `webgpu/run.sh` runs it; without
`--enable-features=Vulkan --use-angle=vulkan --use-vulkan=native` Chrome hands out
SwiftShader and every number measured is a CPU emulator's.

#### Argon2id on WebGPU: correct, and slower

`webgpu/argon2id.wgsl` does the same for Argon2id (m=19456 KiB, t=2, p=1,
32-byte tag) and the digest is bit-exact against `wasm/argon2id_pow.wasm` - nonce 0
of the committed challenge is `99d43e7d...` from both, and the self-check passes
4/4 on the Intel backend as well as on SwiftShader. It is also **3.7x slower than
the WebAssembly module** (0.27x), for a structural reason:

| engine | ms/hash | hashes/s | concurrency |
|---|---:|---:|---:|
| **WebGPU, Intel Iris Xe** | **278** | **3.6** | 6 |
| WebAssembly, same browser | 76 | 13.2 | 1 |
| native C, one core | 13 | 75 | 1 |

One hash needs 19,456 KiB and WebGPU caps a storage binding at 128 MiB here, so at
most **six** hashes fit. Six hashes cannot fill a GPU. The native Vulkan backend
on the same GPU reaches 326 h/s at d8 (8.6x the CPU) with **64** concurrent hashes
and 1.24 GB of working set - memory that WebGPU will not hand out. Binding several
storage buffers would raise the ceiling, but the per-hash cost is a serial chain of
38,912 block fills, so it would still trail the native path and would not beat the
wasm module.

The useful side effect is a diagnostic: Argon2id passes on Intel while HashX does
not. Argon2id uses add/sub/xor/rotate, `blamka` (32x32->64 `mulhi32`) and the whole
fill, but never a full 64x64 multiply - so the Intel miscompile is pinned to
`umulh64`/`mul64`, not to the u64 emulation as a whole.

#### SHA-256 on WebGPU: the one that wins

`webgpu/sha256.wgsl` is compute-bound, needs no memory, and SHA-256 is entirely
32-bit, so `vec4<u32>` gives four nonces per invocation with no u64 emulation. It
self-checks 8/8 on both backends (including nonzero nonces on both nonce byte
orders, which a nonce-0 check cannot distinguish) and it is the first WebGPU kernel
here that beats the wasm module by a wide margin:

| window | GPU | wasm 4-wide | ratio |
|---|---:|---:|---:|
| quiet machine | **86.7 MH/s** | 2.53 MH/s | **34x** |
| quiet, earlier window | 68.0 MH/s | 2.03 MH/s | 33x |
| moderate load | 23-39 MH/s | 0.79-1.15 MH/s | 29-39x |
| desktop busy (load 10-11) | 3.5 MH/s | 0.93 MH/s | 3.7x |
| SwiftShader (CPU backend) | 0.51 MH/s | 2.48 MH/s | 0.2x |

The ratio is the result and the absolute is the host: an iGPU shares memory
bandwidth and needs the CPU to submit, so a busy desktop hurts it far more than it
hurts wasm. 68 MH/s is about half the native Vulkan/Level Zero 137 MH/s on the same
iGPU, which is the expected gap for a shader with less scheduling freedom, and
17-23x wasm using this repo's 3.0-3.9 M/s baseline.

Measured kernel shapes, same load, same digests: the shipped 64-round loop with
`w[i & 15]` and K in a private array won; a 4x16 unrolled form with constant
indices - the obvious optimisation - was 2-3x slower (register pressure and lost
occupancy); fully unrolling killed SwiftShader's JIT outright with
`VK_ERROR_DEVICE_LOST`.

And the diagnostic is now closed from both sides: SHA-256 (pure 32-bit vector
arithmetic) **passes** on Intel, Argon2id passes, and only HashX fails. 32-bit
scalar and `vec4` arithmetic, rotates, shifts and the whole Argon2 fill are all
compiled correctly there; the wrongness is confined to the 64x64 multiply's high
half, `umulh64`/`mul64`.

Correctness is not assumed: `wasm/verify.mjs` makes both engines solve the same
difficulty-16 challenge, and they return the **same nonce (180078) and the same
digest** — the official module is 7-9x slower on the same work. Three
implementations (our C engine, our WAT, Anubis's Rust) agreeing is the evidence.

### WebAssembly: Argon2id, six implementations

The Argon2id fill core, ported six ways and checked bit-exact against vectors
compiled from the vendored C reference. Interleaved rounds, median of five:

| implementation | cache-resident | memory-bound | size |
|---|---:|---:|---:|
| WAT, scalar (generated) | 1.53 us | 1.70 us | 26,859 B |
| clang C, -O3 | 1.53 us | 1.76 us | 3,683 B |
| rustc, scalar | 1.55 us | 1.77 us | 3,742 B |
| WAT, v128 hand-written (rewritten, separate run) | 1.21 us | 1.53 us | 39,887 B |
| rustc, +simd128 | 1.97 us | 2.21 us | 5,784 B |
| clang C, -O3 -msimd128 | 2.02 us | 2.32 us | 6,173 B |
| official Anubis baseline | - | 1.81-1.97 us | 35,813 B |

Three conclusions, all measured rather than argued:

- **write C**: within 4% of hand-written WAT (inside the noise) and 7x smaller.
- **`-msimd128` hurts**, in clang and in rustc. Their auto-vectoriser loses to
  plain scalar on this kernel.
- **hand-written v128 loses too**: in its own interleaved run it is 1.53 us
  memory-bound against the scalar module's 1.59, a tie, which is why it is
  marked as a separate run above. The round costs 1.31-1.49x the scalar round
  because the
  unsigned 32x32->64 multiply fBlaMka needs is not `vpmuludq` in wasm SIMD - it
  multiplies adjacent i32 lanes, so each operand needs a shuffle to gather the
  two low halves first, and V8 then lowers the extmul with two more. Four
  shuffle-port uops per fBlaMka, 1,472 shuffle uops per block on a CPU with one
  shuffle port. `wasm/README.md` has the instruction counts.

The parallel lever is real and elsewhere: p=1 is fixed by the challenge, so
threads go across nonces - 2.11x on 2 workers, 3.75x on 4.

Hand-written WAT paid for HashX because a challenge-defined program must be
interpreted or code-generated, and removing the interpreter was the whole 7x.
Where there is no interpreter, use a compiler.

### Argon2id in wasm: why it was 2x slower, and what fixed it

The verdict flipped twice here, so the whole sequence is worth recording. Both
times the artifact under test changed, and both times I stated a result that was
true of one artifact and false of another.

**Final numbers**, one process, all modules interleaved over five rounds, warm,
median, hashes counted from the nonce the search returned rather than from the
number of calls (m=19456 KiB, t=2, p=1 is 38,912 block fills per hash):

| module | ms/hash | µs/block | note |
|---|---:|---:|---|
| **`argon2id_pow.wasm`** (now) | **64.6 - 74.8** | **1.66 - 1.92** | `argon2_fill_fast.c`, clang `-O3` |
| Anubis `baseline/argon2id.wasm` | 67.8 - 76.0 | 1.74 - 1.95 | their scalar build |
| Anubis `simd128/argon2id.wasm` | 69.9 - 78.8 | 1.80 - 2.02 | their shipped SIMD build |
| `argon2id_pow.wasm` (previous) | 131.5 - 162.6 | 3.38 - 4.18 | what v1.14.0 and v1.14.1 shipped |

The ranges are two runs on the same machine at different times, not error bars on
one measurement: this laptop drifts by 30% with load and governor. So the claim
is the ratio within a run, which is stable at **1.02-1.05x faster than Anubis's
module** and **2.03-2.17x faster than the binary we were shipping**. Two
independent causes, in this order of size:

**1. The build was miscompiled by one flag.** The old `argon2id_pow.wasm`
contains 73 `call $memcpy` sites and no `memory.copy`; the same sources built
without `-ffreestanding` contain `memory.copy` and none of those calls.
`-ffreestanding` (and `-mcpu=mvp`, which does the same thing for a different
reason) disables the compiler's builtin `memcpy`, so each 1 KiB `copy_block` and
`xor_block` inside `fill_block` became a call to the byte-at-a-time shim in
`wasm_string.c`. Reproduced from clean sources:

| build | ms/hash | `call $memcpy` |
|---|---:|---:|
| `-O3 -ffreestanding` | 161.8 | 73 |
| `-O3` (default `-mcpu`) | 86.6 | 0 |
| `-O3 -msimd128` | 99.2 | 0 |
| `-O2` | 81.3 | 0 |

That is a 1.9x loss from a flag that looks like it belongs in a `-nostdlib` build
and does nothing useful. This is why the previous version of this section blamed
the reference implementation: the 161 ms I measured was real, but it was 80 ms of
reference code and 80 ms of my flag.

**2. Half of the rest was the reference block function.** `ref.c` expands
`BLAKE2_ROUND_NOMSG` over a block-wide `uint64_t v[128]` inside a
`for (i = 0; i < 8; ++i)` loop, so the 16 words of a round are indexed by a loop
variable and never leave memory. `wasm/argon2_fill_fast.c` gathers each round
into a 16-word local with constant indices, rounds it in registers, and scatters
it back: 32 loads and 32 stores per round instead of 128 of each. The rest of the
driver (H0, H′, `index_alpha`, the passes) is still the reference package, which
is why the digests still match byte for byte.

**What did not work**, tested rather than assumed: `-msimd128` is 8-15% slower
here (LLVM's auto-vectorised BLAKE2 round beats scalar in instruction count and
loses in practice), and Anubis's own `simd128` module is also slower than its
`baseline` one, so this is a property of the toolchain and not of our code.
`-funroll-loops` was neutral to worse. A "skip the saved-XOR array on pass 0"
rewrite measured 1.02x better and was **wrong** — with `with_xor` clear the
saved value is `ref ^ prev`, not zero — so it is not in the tree; the module test
caught it before it shipped.

The claim to be careful about is the one about the *block function*. An earlier
version of this file said "parity" while the tables around it were talking about
the whole module. `argon2_fill_c.wasm` really is at parity with their block
function (1.73-1.90 µs against 1.81-1.97, and that number moved with the machine
every time I re-measured it). The module is where the money is, and the module is
now ahead.

Reproduce with `cd wasm && make verify-module`, which runs ten random challenges
through our module and then hands each digest to the official Anubis module's own
`anubis_validate`. Both speeds and both digests are in the same script:
`node wasm/bench-a2i.mjs` for the block, `node wasm/verify-a2i-module.mjs` for the
whole hash.

### What uses less RAM, and what uses less CPU

Same two servers, same three clients, read from `/proc` (the kernel's numbers, not
an estimate). Servers serving 300 challenge pages and 40 full pass-challenge
exchanges each:

| server | idle RSS | threads | CPU per challenge page | CPU per verification |
|---|---:|---:|---:|---:|
| Anubis v1.28.3 (Go) | **44-46 MB** | 17-19 | 870-900 µs | 2.3-2.8 ms |
| **betterAnusbis (C)** | **2.1 MB** | **1** | **470-500 µs** | **1.25 ms** |

**betterAnusbis uses ~21-22x less RAM and about half the CPU.** Neither grows under
load: RSS after 300 pages equals idle RSS, and peak RSS (`VmHWM`) never moved, so
neither server leaks per request. Anubis's 45.7 MB is its Go runtime and the
machinery around it — six wasm modules are only ~200 KB of that, so this is the cost
of the runtime, not the challenges. betterAnusbis's 2.1 MB is the process: 32-byte
secret, a 4096-entry honeypot table (~96 KB), and one thread per connection.

The verification row is where the engines differ: Anubis re-checks each answer
through its wasm module via wazero (2.75 ms), betterAnusbis calls
`libanubis_solver.so` (1.25 ms).

Clients, per hash of SHA-256 work:

| client | memory | CPU per hash | implied rate |
|---|---:|---:|---:|
| Anubis `sha256.wasm` | 1.06 MiB linear | 637 ns | 1.57 M/s |
| **our wasm, 4 nonces wide** | **0.13 MiB linear** | **364 ns** | 2.74 M/s |
| **native `.so`, 1 thread** | 36.3 MB process RSS | **194 ns** | 5.15 M/s |

The wasm numbers are the whole cost of the page's solver: linear memory is what the
wasm instance allocates, and it is single-threaded so CPU time and wall time are the
same. **Our kernel is 8x smaller in memory and 1.75x cheaper per hash** than the
module Anubis ships — the 4-wide batching keeps one 64-byte block and a hand-rolled
schedule, where the official module carries a general-purpose SHA-256 with more
working state.

The native row is a different shape of cost and is labelled as such: it is a separate
process the user opted into, its RSS is mostly CPython (~30 MB of the 36.3 MB), and
it uses the SHA-NI kernel. 194 ns is *one* thread; the default is four, which is
where the ~20 M hashes/s wall-clock figure comes from. A native host written in C
rather than Python would drop that RSS to a few MB — it is the one number in this
document that is clearly left on the table.

### The wall, end to end: two servers x three clients

The combinations asked for, both against a real backend on the same machine, all
six verified by the protected page coming back (`node tools/bench-endtoend.mjs`,
difficulty 20, 6 runs per cell):

| server | client | server + network (6 runs) | client throughput |
|---|---|---:|---:|
| Anubis v1.28.3 | Anubis's own wasm | 7.5 ms | 1.67 M hashes/s |
| Anubis v1.28.3 | our wasm, 4 nonces wide | 7.0 ms | 3.04 M hashes/s |
| Anubis v1.28.3 | **native `.so`** (Firefox) | 7.3 ms | **19.73 M hashes/s** |
| betterAnusbis (C) | Anubis's own wasm | 7.9 ms | 1.67 M hashes/s |
| betterAnusbis (C) | our wasm, 4 nonces wide | 7.2 ms | 3.04 M hashes/s |
| betterAnusbis (C) | **native `.so`** (Firefox) | 7.5 ms | **19.73 M hashes/s** |

**The server is not the differentiator.** Every cell pays 7.0-7.9 ms for one round
trip, the server's verification and the redirect — Anubis and a ~1,000-line C server
are indistinguishable. The 400 ms that separate the slowest combination from the
fastest belong entirely to the client.

Client throughput is measured in isolation (difficulty 21, warm, total hashes over
total time) because a *cell* measurement is luck: the nonce that satisfies a fixed
difficulty is exponentially distributed, so with six samples the median swings by
2-3x. That is not a shortcut — the first version of this table reported the same
client at 899 kH/s against one server and 1571 kH/s against the other, which is
impossible and was the measurement, not the server.

Put the two measured halves together and the expected time to the page is
`2^difficulty / rate + overhead`:

| difficulty | Anubis wasm | our wasm (4-wide) | native `.so` |
|---|---:|---:|---:|
| 12 (4 k hashes) | 10.5 ms | 9.3 ms | **8.2 ms** |
| 16 (65 k hashes) | 47 ms | 30 ms | **11 ms** |
| 20 (1.0 M hashes) | 636 ms | 353 ms | **61 ms** |

At difficulty 12 the wall is the HTTP round trip and nothing else: every client is
within 2 ms. The client only starts to matter around difficulty 16, and by
difficulty 20 the native path is **10x ahead** of Anubis's own wasm. That is the
whole argument for the Firefox extension and for using the library instead of the
browser.

Anubis's server-side verification is itself wasm (its Go server runs the same module
through wazero), which is why its overhead is not lower than a C server's; the two
are indistinguishable here.

### Tesla T4 (sm_75): the SHA-256 kernel and its SASS

`src/nvidia/sass/nvidiaT4_sha256.sass` is the shipped `src/nvidia/cuda/cuda_sha256.cu` kernel
compiled for `sm_75` and disassembled with `nvdisasm -c`;
`src/nvidia/sass/nvidiaT4_sha256_opt.sass` is the same algorithm with the block assembly moved
out of local memory. Built and run by `src/nvidia/sass/kaggle_t4_sass.py` on a Tesla
T4 (40 SMs, 1590 MHz, CUDA 13.0).

| kernel | instruction lines | stack frame | registers | MH/s |
|---|---:|---:|---:|---:|
| shipped | 2,024 | 96 B | 64 | 1,348 – 1,749 |
| **optimised** | 1,436 / hash | **0 B** | 40 | **2,390 – 2,412** |

Both kernels are verified word-for-word against a CPU compression before timing
(difficulty 0, so every nonce is a hit). 33.5 M nonces x 5 reps.

The shipped kernel builds the message block in an `unsigned char[64]`: zero 64
bytes, write the nonce, patch the length, then read all 16 words back through
`load_be32`. That is **96 bytes of local memory per thread**. The optimised one
builds `W[0..15]` in registers — for the `sha256` family (u32 nonce, one tail
block) `W1 = 0x80000000`, `W2..W14 = 0` and `W15` = bit length are constant per
challenge and are not rebuilt. Result: **1.4–1.8x**, and the run-to-run variance
goes away with the local traffic.

**ILP is a measured negative.** One, two and four nonces per thread measure
2,390 / 2,412 / 2,407 MH/s. The SM is issue-throughput-bound, not latency-bound,
so ILP buys nothing — and ILP=1 uses 40 registers instead of 64 or 128, i.e.
full occupancy. The right choice is no ILP at all.

Both kernels also ship fully annotated, one comment per instruction:
`nvidiaT4_sha256.annotated.sass` (2,024 instructions) and
`nvidiaT4_sha256_opt.annotated.sass` (2,872). The instruction stream in those is
byte-for-byte the SASS above - only trailing comments were added, and stripping
them restores the originals exactly. They name the operands, the SHA-256 term each
line implements, and the SASS modifiers that carry meaning (`.HI` funnel shifts,
`.X` carry chains, LOP3 truth tables - 0x96 is a three-way xor here, 0xE8 Maj,
0xB8 Ch).

Scope: the shipped kernel serves both the decimal-nonce (`fast`/`slow`) and
u32-nonce (`sha256`) families through a runtime branch; this optimisation is the
`sha256` family. The decimal path can be specialised the same way, but its digit
conversion still costs, so it is not claimed here.

### Tesla T4 (sm_75): HashX, and what an interpreter costs

Same treatment as SHA-256, and the answer is much bigger.
`src/nvidia/sass/nvidiaT4_hashx.sass` is the shipped `src/nvidia/cuda/cuda_hashx.cu` kernel for
`sm_75`; `_opt` pins the register file; `_jit` is the challenge program compiled
to straight-line code. All three reproduce the repo's own HashX vector
(`beyond/vectors/hx_vectors.hex` case 0, nonce 0) exactly.

| kernel | what it does | LDL/STL | regs | MH/s | vs shipped |
|---|---|---|---:|---:|---:|
| shipped | interpreter, program in global memory | 20 / 19 | 56 | 62.7 | 1.0x |
| `_opt` | register file pinned by a switch, program in `__constant__` | 1 / 2 | 50 | 87.3 | **1.39x** |
| `_jit` | **the program emitted as 512 straight-line statements** | 1 / 2 | 48 | **1,244** | **19.9x** |

At ILP 4 the JIT reaches **1,400 MH/s, 22.4x**.

The reason is arithmetic. An interpreter charges one constant fetch, one 11-way
dispatch and two local-memory accesses **per VM instruction**; the instruction
itself is one 64-bit op. Over 512 instructions that overhead is roughly 20x the
useful work — which is exactly the measured ratio. The HashX program is fixed for
a whole challenge, so there is no reason to interpret it at all: a real backend
generates this code host-side from `hashx_export`, and the only control flow that
survives is the program's single taken branch, which becomes one label and one
`goto`.

ILP is a measured negative in both variants, for opposite reasons: the
interpreter variant spills the register file (0.82x at 2, 0.36x at 4), and the
JIT is already issue-bound at 48 registers.

### Tesla T4 (sm_75): Argon2id, and the block copy

`src/nvidia/sass/nvidiaT4_argon2id.sass` is the shipped `src/nvidia/cuda/cuda_argon2.cu` kernel
for `sm_75`. The device source is sliced straight out of the shipped file, so the
baseline really is the baseline; only the block copy is swapped for `_opt`.

| variant | what changed | H/s on one T4 | vs shipped |
|---|---|---:|---:|
| shipped | 8-byte scalar copies, `prev`/`ref` read twice | 714.98 | 1.00x |
| **`_opt`** | 16-byte `uint4` copies, `prev^ref` kept in shared | **960.22** | **1.34x** |

m=19456, t=2, p=1 (the real parameters), 64 concurrent hashes (1.19 GiB
resident) x 8 reps. Both variants produce the **identical 32-byte tag**, checked
before timing.

The permutation is byte-identical in both — it is the algorithm, and it was
already cooperative (one block per CUDA block, 64 threads, shared `sR`). Only
the traffic around it changed:

1. **16-byte vectors instead of 8-byte scalars.** 64 threads cover a 1 KiB block
   in one iteration instead of two, and a warp request becomes 512 B instead of
   256 B.
2. **`prev^ref` is kept in a second shared array**, so the final xor does not
   re-read `prev` and `ref`. The shipped form reads 2 KiB and then re-reads the
   same 2 KiB; on a random-access workload that second read is L2 traffic, and it
   is now gone.

Where the time goes: 38,912 blocks per hash x 3 KiB of random traffic is 139 MB
per hash, so at 715 H/s the T4 is moving ~102 GB/s of random 1 KiB accesses on a
320 GB/s part. The copy was costing about a quarter of the run.

Two things this did **not** fix, both visible in the ptxas report: the kernel is
at the **255-register wall** and already spills 6 bytes, which caps occupancy on
a memory-latency-bound kernel; and only 32 of the 64 threads do G work in each
half-phase. The real remaining lever is the warp-cooperative `fill_block` — 32
threads, the whole block in registers, `__syncwarp` instead of `__syncthreads` —
which is a rewrite of that function rather than a copy-path change.

### Against the GPUs

| machine | argon2id hashes/s | hashx hashes/s |
|---|---:|---:|
| 1 CPU thread (i7-1260P) | 73 | 8.8 M |
| 2× Tesla T4 (measured) | 1,759 | 108.5 M |
| 59 chip engines @ 1 GHz + HBM3 | 5,888 | 188 M (100 engines) |
| 365 chip engines @ 1 GHz + 8× HBM3e | **46.6–70.4 k** | — |
| RTX 4090 (estimate, bandwidth-bound) | ~7,000 | — |
| H100 (estimate, bandwidth-bound) | ~20,000 | — |

Argon2id: one HBM3 stack beats the 2× T4 pair by **3.4×** and roughly matches a
4090 — it is a pure DRAM-bandwidth contest at that point, and 819 GB/s buys about
what a 4090's 1,008 GB/s buys. Eight HBM3e stacks change the character of the
argument: 70,426 hashes/s is 40× the T4 pair and 3.5× a (bandwidth-extrapolated)
H100, because 9.82 TB/s is more bandwidth than any single GPU has.
HashX: 100 engines beat the T4 pair by 1.7×, which is the one place custom
silicon genuinely wins, because the core has no memory to wait on.

### Caveats

- **The memory is the machine.** 40 engines are ~7.5 M generic yosys cells and
  already saturate one HBM3 stack; the stack and its PHY cost far more than the
  logic does. The eight-stack design needs 365 engines (68.1 M cells, and eight
  PHYs) to use its 9.82 TB/s. That is Argon2id working as designed.
- **The eight-stack number depends on K=3.** At two contexts per engine the
  floor is 175 cycles/block and the same 9.82 TB/s needs 484 engines instead of
  365, for the same 70,426 hashes/s. Nothing else in the design changes.
- **Area, not throughput, is where a core is big.** `argon2_fill` synthesises
  to 186,594 generic cells against `sha256_core`'s 8,477 and `hashx_exec`'s
  58,654 — roughly 10× a CUDA core, because it holds a 128 × 64-bit block and
  its 4-read/4-write port network. Those are generic cells, not standard
  cells; a real synthesis run would replace the mux network with a banked
  memory and cut it substantially.
- **Sweeps belong on the server.** Eight configurations, 8 × 12,000 blocks of
  simulation, take 97 s wall / 10 min CPU on 56 cores versus roughly a quarter
  of an hour on the 16-core laptop. `make -C beyond remote-mpipe` and friends
  rsync the tree and run there.

## hwfarm: 1,024 challenges in flight (throughput, not latency)

Everything above asks how fast **one** challenge can be solved. [`hwfarm/`](hwfarm/)
asks the other question: given 1,024 different Anubis challenges queued up, how
many can be in flight at once, and what does that cost in silicon and in watts?
Each core owns one challenge and searches its own nonce range with a fully
pipelined SHA-256 datapath that takes **one candidate per clock, per lane** —
there is no search loop and no compare on the critical path, just a block in and
a digest out 64 cycles later.

Same caveat as the hardware section: **cycle-accurate simulation, not silicon**.
The cycles and the area are measured; the clocks are design targets, and no
static timing analysis has been run.

### Test setup

| | |
|---|---|
| RTL | `hwfarm/rtl/` — `sha256_pipe` (64 unrolled stages), `pow_lane`, `solver_core`, `anubis_farm` |
| Simulators | Icarus Verilog 12.0 (function and small farms), Verilator 5.055 (throughput runs) |
| Machine | desktop Linux, 32 cores, Ubuntu 24.04 |
| Run | `make -C hwfarm sim`; `make -C hwfarm vsim SIM_CORES=32 SIM_LANES=2 VJOBS=4`, 2026-12-05 |

One protocol detail decides whether this is possible at all. Anubis hashes the
nonce **string** (`h.Write([]byte(nonceStr))`) and only runs `strconv.Atoi` as a
format check, so a zero-padded fixed-width nonce is accepted. The decimal text
then sits at a fixed offset in a fixed 64-byte block, the counter behind it is
packed BCD, and the variable part of the message costs no logic at all.

### Throughput

One lane is one hash per clock; a core is `LANES` lanes; the farm is `N_CORES`
cores, so the rate is just `LANES x clock x cores`.

| lanes/core | clock | per core | 1,024 cores |
|---|---:|---:|---:|
| 4 | 375 MHz | 1.50 GH/s | 1.54 TH/s |
| 5 | 300 MHz | 1.50 GH/s | 1.54 TH/s |
| 6 | 250 MHz | 1.50 GH/s | 1.54 TH/s |
| 8 | 200 MHz | 1.60 GH/s | 1.64 TH/s |

`LANES` is a parameter: the first row is the smallest area at the toughest
clock, the last is the reverse. That is the same trade `beyond/` makes with its
`HOLD_MID` midstate option.

### What the simulation measured

| build | challenges | cycles | note |
|---|---:|---:|---|
| 1 core x 1 lane (Icarus) | 4 | — | 3 concurrent solves plus an exhausted range |
| 4 cores x 2 lanes (Verilator) | 64 | 31,248 | 16 dispatch waves |
| 32 cores x 2 lanes (Verilator) | 64 | 8,512 | 2 dispatch waves |

Both Verilator runs decode the same 64-challenge vector set and assert every
nonce and digests, so the difference between them is only how many cores the
work is spread over. The bench checks the full digest against an independent
Python SHA-256 and the exact first valid nonce, so a pass means the hardware
solved the challenge rather than produced a plausible-looking nonce; a range
that contains no solution must report `status=0`, and does.

### Cost in silicon

Yosys (`make -C hwfarm area`, `synth` + ABC, generic library), one lane:

```
$_DFFE_PP_   49152     datapath flops, 768 per stage x 64 stages
$_SDFF_PN0_     64     valid pipeline
total cells 193820     ~144k combinational cells for the 64 rounds
```

49,152 flops per lane is 768 per stage: 256 bits of working state plus a 512-bit
message-schedule window. `HOLD_MID=1` saves another 16k by reusing the live
midstate instead of carrying it down all 64 stages.

| | flops | generic cells |
|---|---:|---:|
| one lane | 49,152 | ~194 k |
| one 4-lane core | ~197 k | ~775 k |
| 1,024 cores | ~202 M | ~794 M |

That is the real constraint on the 1,024-core figure, and it is the same one
`beyond/` documents for 365 Argon2id engines: a large FPGA holds a few cores, not
1,024. At ~40k LUTs per 4-lane core the full farm is roughly 100+ large devices.
The RTL is parameterised so one board can carry 1–16 cores today and scale out;
an ASIC changes the operating point (one lane per core at ~1.5 GHz already meets
1.5 GH/s, a quarter of the flops), and that is where the full configuration
belongs.

### Power

There is no silicon and no vendor power tool in this tree, so this is analytical,
anchored on published efficiency; the inputs that *are* measured are the flop and
cell counts above.

| build | one core | 1,024 cores | per hash |
|---|---:|---:|---:|
| FPGA, 4 lanes @ 375 MHz (~150 devices) | ~40–50 W | ~45–55 kW | ~30 nJ |
| ASIC, 1 lane @ 1.5 GHz | ~45–90 mW | ~50–100 W | ~40 pJ |

The FPGA row assumes ~10–12 W per lane, which is what a fully utilised
UltraScale+ fabric costs at ~0.15–0.2 mW per LUT. The ASIC row allows 3–6x the
~10 pJ per compression a purpose-built Bitcoin SHA-256 round achieves, because
this round is 49k flops rather than 10–20k gates. The ratio between the rows is
the point: the same RTL is roughly a thousand times more energy-efficient as a
die than as a farm.

### Is 1.54 TH/s useful here?

No, and it is worth being blunt about it. A difficulty-4 Anubis challenge needs
~65k hashes on average, so one 1.5 GH/s core solves it in about 44 µs and would
drain the whole 1,024-challenge queue in under 50 ms. The design is a throughput
exercise: at default difficulty a single core is already more than a deployment
needs, and 1,024 of them exist to answer "what would it take", not "what is
required".

Reproduce any row above:

```bash
make -C hwfarm sim                                   # Icarus: the three testbenches
make -C hwfarm vsim SIM_CORES=32 SIM_LANES=2 VJOBS=4  # Verilator: 64 challenges
make -C hwfarm area                                  # Yosys: flops and cells
python3 hwfarm/tools/mkjob.py --challenge <hex> --digits 8 --difficulty 5
```

## hxfarm: HashX has no dumb core

`hwfarm/` above works because SHA-256 is a fixed function — 64 identical rounds,
so the farm is one datapath replicated. HashX is the opposite. The challenge
*generates a program* of up to 512 instructions over eight 64-bit registers
(`hashx_export` in `src/hashx/hashx.c`), and it differs for every challenge.
There is no `sha256_round` to copy 512 times; a HashX core is an interpreter with
its own program store.

[`hxfarm/`](hxfarm/) is that machine: **512 cores, one challenge each, one
router**. Each core is an 8 KiB program store plus `anubis_hashx_solve` from
`beyond/rtl/hashx/` (SipHash-2-4 PRF, the VM, the finalisation, the leading-zero
count). The router pops a job descriptor, picks the lowest free core, streams the
program in eight instructions per cycle, pulses start, and pushes
`{job_id, nonce, tag, tries, lz, status}` when the core finishes.

Same caveat as every hardware section here: **cycle-accurate simulation, not
silicon**. The cycles and the cells are measured; the clocks are design targets.

### Test setup

| | |
|---|---|
| RTL | `hxfarm/rtl/` (core wrapper, program store, router) plus `beyond/rtl/hashx/` |
| Simulators | Icarus Verilog 12.0 (function), Verilator 5.055 (the big runs) |
| Machine | desktop Linux, 32 cores, Ubuntu 24.04 |
| Run | `make -C hxfarm sim`, `make -C hxfarm vsim SIM_CORES=128 VSIM_JOBS=128`, 2026-12-05 |

### Throughput

One hash is ~571 cycles of serial interpreter: 10 for the PRF, 512 for the
program, the rest for finalisation and the search loop. Nothing pipelines across
nonces, so the rate is just cores / 571 per cycle:

| cores | clock | hashes/s | note |
|---:|---:|---:|---|
| 512 | 200 MHz | 179 M | a modest FPGA clock |
| 512 | 250 MHz | 224 M | same rate as 128 `beyond/` lanes at 1 GHz |
| 512 | 1 GHz | 897 M | ASIC territory |

Against the 2× Tesla T4 pair measured earlier (108.5 M HashX/s): 512 cores at
250 MHz is ~2×, at 1 GHz ~8×. HashX is ALU-and-register work with a
data-dependent branch, so there is no memory wall to win here — and no 40× like
Argon2id either, because a GPU is a perfectly good interpreter.

### What the simulation measured

| build | challenges | cycles |
|---|---:|---:|
| 2 cores, 3 challenges incl. an exhausted range (Icarus) | 3 | — |
| 4 cores, 9 challenges incl. a 64-bit nonce base (Icarus) | 9 | — |
| 4 cores | 9 | 305,861 |
| 64 cores | 64 | 323,137 |
| 128 cores | 128 | 323,137 |

Each result is checked against a digest computed by `src/hashx/hashx.c`: the
status, the nonce, the leading-zero count and all 32 bytes of the tag. A range
with no solution must report `status=0`, and does. The 64- and 128-core runs take
the same number of cycles because both are a single dispatch wave, so the cycle
count is set by the hardest challenge in the batch, not by the core count.

### Cost in silicon

Yosys (`make -C hxfarm area`, `synth -flatten`, generic library), one core:

```
anubis_hashx_solve   61,047 cells   interpreter, PRF, finalisation (~3,960 flops)
hx_prog_ram         131,555 cells   8 KiB store from flops + muxes
                                    (65,536 flops, 65,408 muxes)
```

At ~2.5 generic cells per LUT6 that is **~24k LUTs per core**, plus 65,536 bits
of storage — two BRAM36s in a real flow. So:

| | per core | 512 cores |
|---|---|---|
| FPGA (~24k LUTs, 2 BRAM36) | ~24k LUTs | **~10–12 large devices** |
| ASIC | ~61k cells, 8 KiB | **~31M cells, 4 MiB SRAM** |

The honest reading: 512 HashX cores is not one chip's worth of FPGA, but it is
also not the 100-device figure that 1024 pipelined SHA-256 cores reach. The
program store is only 4 MiB; the logic is what costs.

### Power

Analytical, anchored on the measured cells and ~0.15 mW/LUT for a fully utilised
fabric.

| build | one core | 512 cores | per hash |
|---|---:|---:|---:|
| FPGA, 250 MHz (~10–12 devices) | ~2.5 W | **~1.2 kW** | ~5 µJ |
| ASIC, 1 GHz | ~25–40 mW | **~15–20 W** | ~20 nJ |

The per-hash numbers are the interesting ones: a 2× T4 pair does HashX at
~1.3 µJ per hash, so the FPGA farm is **~4× worse per joule** and the same logic
as a die is ~60× better. This is the opposite of the Argon2id result earlier in
this file, and it is the right way round: an interpreter is what CPUs and GPUs
are for, so a custom HashX farm only pays off as a die, and only by a factor of
tens — not by the 40× that Argon2id's memory wall hands to HBM.

Reproduce:

```bash
make -C hxfarm vectors                            # 512 cases from the C reference
make -C hxfarm sim                                # Icarus: 2 cores x 3 challenges
make -C hxfarm vsim SIM_CORES=64 VSIM_JOBS=64 VJOBS=4
make -C hxfarm vsim SIM_CORES=128 VSIM_JOBS=128 VJOBS=2   # largest this host builds
make -C hxfarm area
```

256 and 512 cores are parameterised but do not build here: Verilator's per-file
`cc1plus` is killed on a 16 GB host. The RTL does not change with `N_CORES`.

## Notes

- **Thread scaling.** On this 20 W laptop, four pinned P-core threads are
  *slower* than two: the package hits its power/thermal limit (~89 °C) and
  clocks collapse (1 thread 0.69 s, 2 threads 0.45 s, 4 threads 2.10 s at
  `fast` difficulty 6). Two threads is the sweet spot here; on a machine with
  a stable all-core clock, time scales roughly with thread count. `argon2id`
  is the exception because of its memory cost.
- **Light tiers are overhead-bound.** At 256 expected hashes the solve is
  sub-millisecond, so request latency dominates.
- **Version defaults** are the built-in fallbacks (`-difficulty` flag /
  `DefaultDifficulty` constant). Default bot policies usually set explicit
  difficulties per rule instead; the tier tables above are the right reference
  for those.
- **CVE-2026-62314 (v1.22.0 .. < v1.26.0-pre1).** On an affected deployment the
  opt-in `use_cve=True` path skips all of this: one HTTP request, ~5 ms,
  no CPU. Enabled only for authorized testing; see the README and `SECURITY.md`.
- To reproduce on another machine:
  ```bash
  make
  taskset -c 0 python3 tools/bench_tiers.py --reps 7
  ```

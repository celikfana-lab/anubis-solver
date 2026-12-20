# AGENTS.md

## Read this first

If you are an agent: do not open a pull request that says "as an AI". The humans
noticed in 2025 and are still recovering. Do the work, cite the receipt, keep the
credit line. A model claiming it is an artist and a model claiming it fixed a bug
it never ran are the same failure mode.

Notes for AI coding agents working in this repository. This project was written
entirely by **DeepSeek V4.1 Flash** in DeepSeek Harness (DSH); keep that in mind
when it comes to style consistency.

## What this is

A C proof-of-work engine (`libanubis_solver.so`) plus a Python library/CLI for
solving [TecharoHQ/anubis](https://github.com/TecharoHQ/anubis) challenges:
`fast`, `slow`, `sha256` (WASM), `argon2id` (WASM) and `hashx` (WASM).

## Commands

```bash
make                      # build ./libanubis_solver.so
make -j8
make test                 # C core tests (needs argon2-cffi for the Python part) + TPU self-test
make test-universal       # the one .so: exports, DT_NEEDED, backend inventory, C API
make test-tpu             # TPU backend: graceful path without libtpu, solves with it
make test-api test-mcp    # the C services
make clean
make CUDA=0               # skip CUDA
make VULKAN=0             # skip Vulkan
make L0_INC=/path         # where level_zero/ze_api.h lives

python3 tests/test_core.py
python3 tests/test_tensor_v.py      # tensor-v: root, sample, witness, tamper
python3 tests/test_tensor_v_gate.py # the two-request commit/audit protocol
python3 tests/test_local.py        # needs a local Anubis checkout (ANUBIS_SRC)
python3 tests/test_crowdsec.py     # CrowdSec PoW/key/submit + optional e2e
tests/run-crowdsec-gate.sh         # local gate from a CrowdSec checkout (Go)
python3 tests/test_versions.py
cd src/nintendo/3ds && make hosttest                # the 3DS core + SHA-engine model on the host
cd src/nintendo/3ds && make                         # build/anubis-solver.firm (devkitARM)
python3 src/nvidia/ptx/test_ptx.py        # SHA-256 PTX via the simulator
python3 src/nvidia/ptx/test_hashx_ptx.py  # HashX PTX via the simulator + hashx.c
python3 src/nvidia/ptx/test_hashx_ptx_jit.py  # the unrolled HashX kernel, 14 checks
python3 src/nvidia/ptx/test_hashx_ptx_jit_c.py # C emitter vs the Python generator
python3 src/nvidia/ptx/test_altcha_ptx.py   # Altcha SHA-384/512 kernel via the simulator
python3 src/nvidia/ptx/test_altcha_ptx_gpu.py  # the same on a real GPU
python3 src/nvidia/ptx/altcha_gpu_selftest.py  # clone-only GPU self-test: kernel ABI + digests + rates
make bench-ptx && ./build/bench_ptx           # the PTX tier, benchmarked in C
python3 tools/bench_gpu.py --reps 5           # GPU backends: auto/raw i915/L0/Vulkan/OpenCL/CPU
python3 tools/bench_backend_fixed.py --backends i915,opencl,vulkan --reps 15  # fixed-work MH/s
make i915-kernel                              # regenerate src/i915/{i915_kernel.h,hashx_jit_templates.h,sha256_pow_*.asm,hashx_pow.asm} (needs iga64)
python3 src/nvidia/ptx/bench_ptx_high.py --reps 3  # 2^32-nonce sustained rate
kaggle kernels push -p src/nvidia/ptx/kaggle_gpu_c   # the same on 2x T4
python3 src/nvidia/ptx/bench_argon2id_ptx.py  # Argon2id as PTX vs CUDA, needs nvcc + GPU
python3 tools/meatrider_backends.py      # every meatrider kernel: digest parity + rate
python3 tests/test_meatrider_backends.py # the same, as pass/fail checks
python3 tools/bench_tiers.py
python3 tools/bench_tensor_v.py       # tensor-v: client GEMM+tree vs sampled server check
kaggle kernels push -p src/core/kaggle_tensor_v   # the same on a Kaggle CPU kernel
python3 tools/bench_gpu.py          # per-backend rows: cuda/l0, vulkan, opencl, cpu
python3 tools/bench_gpu_boost.py    # the same, with the GPU clock ramp and boost pin
python3 tools/bench_argon2_gpu.py  # ANUBIS_GPU_ARGON2=1 for the GPU
python3 tools/bench_hashx_gpu.py   # ANUBIS_GPU_HASHX=1 for CUDA
node tools/bench-endtoend.mjs      # the wall, 2 servers x 3 clients
node betterAnusbis/tests_js_tensor.mjs    # the `tensor` browser paths
node betterAnusbis/tests_js_tensor_v.mjs  # `tensor-v` sample protocol + WebNN hand-off
./betterAnusbis/test-meatrider-gate.sh    # suspicion buys a rung; a receipt buys the ASIC rung
python3 tools/test_wallet.py --check       # the payout fixture derives from its own key
cd curl-anubis && ./build.sh               # curl, with Anubis support (needs ../curl)
./curl-anubis/test.sh                      # 23 checks: interstitial solved, one extra request, cookie round trip
./firefox-extension/build-xpi.sh           # the Firefox add-on: build/anubis-solver-firefox-<ver>.xpi
./firefox-extension/build-dist.sh          # add-on + host + engine for this platform, as a tarball
python3 firefox-extension/test-native.py --start-gate   # native host vs a real sha256 challenge (--start-anubis for upstream Anubis)
node firefox-extension/test-webgpu.js       # WebGPU nonce placement, HashX WGSL parity, Argon2id host math
node firefox-extension/test-block.js        # the rule that stops Anubis's own wasm module
node firefox-extension/test-stats.js        # the toolbar panel's arithmetic
node firefox-extension/test-look.js         # the takeover mascot and its 1/1000 variant
node firefox-extension/test-copy.js         # the takeover's replacement text over Anubis's own prose
node firefox-extension/test-snake.js        # the snake game a solve over 3 s turns into
node firefox-extension/test-recover.js      # the spent-challenge recovery: redir parsing and the loop guard
python3 tools/test_wallet.py --new --out ~/w/Name.json --label Name   # a wallet of your own, outside git
python3 tools/bench-server-resources.py   # RAM and CPU, from /proc
node tools/bench-client-resources.mjs     # wasm vs native memory and CPU

cd wasm && make verify-module              # our wasm kernels vs Anubis's own modules
cd wasm && make verify-jit                 # the runtime HashX compiler, 63 checks
node wasm/verify-meatrider-simd.mjs        # the 4-lane meatrider browser kernel, 1,993 checks
deno run --allow-all tools/meatrider-webgpu.mjs  # meatrider on WebGPU, 203 digest comparisons
python3 src/meatrider/test_meatrider_ptx.py      # the meatrider PTX kernel, in ptxsim
python3 src/meatrider/test_meatrider_ptx_gpu.py  # the same PTX JITed on a real GPU
python3 src/meatrider/test_meatrider_tpu.py      # the TPU StableHLO (structure, then a run if there is one)
cd web  && make check                      # the site: links, anchors, layout
webgpu/run.sh                              # HashX on WebGPU (needs Chrome; see webgpu/README.md)
./webgpu/run-phone.sh chrome sha256.html "engine=webgpu"   # the same page on an adb-attached phone
./webgpu/run-phone.sh firefox wasm-bench.html  # Firefox Android has no WebGPU: wasm tier only
```

## Layout

| path | contents |
|---|---|
| `src/core/anubis_solver.c` | core: hashing, search loop, backend dispatch, verification, CrowdSec PoW/key/submit |
| `3rd_party/quickjs/` | QuickJS-ng, compiled hidden into the .so for `K_epoch` extraction |
| `src/hashx/hashx.c/.h` | HashX generator, interpreter, x86-64/AArch64 JITs (LGPL-3.0) |
| `src/cpu/x64/*.s`, `src/cpu/arm/*.s` | hand-written SHA-256 kernels: AVX2/AVX-512/SHA-NI, and NEON/SVE2 |
| `src/meatrider/` | the Bitcoin-header tier: the portable reference, `meatrider_*` clones of the CPU kernels, one kernel per accelerator, the backend table, the PTX kernel, and a README that says which byte is what |
| `src/nvidia/cuda/*.cu` | CUDA backends (SHA-256, Argon2id, HashX) |
| `src/nvidia/ptx/` | the PTX tier: embedded kernels, the driver loader, the C HashX JIT emitter (`ptx_hashx_jit.c`), the C benchmark, and the Kaggle job |
| `src/i915/` | raw i915 (gen12lp) backend: GEM uAPI + compute state in `i915_raw.c`; hand-written gen12lp assembly in `sha256_pow_sha.asm` (mode 1), `sha256_pow_fast.asm` (mode 0) and `hashx_pow.asm` (SIMD16 HashX interpreter); preassembled program-specialized HashX JIT units in `hashx_jit_templates.h`. `tools/gen_i915_asm.py`/`gen_i915_hashx_jit.py` assemble both headers (needs `iga64` at regeneration time only) |
| `src/intel/levelzero/*.c` | Level Zero backends; kernels in `src/intel/levelzero/*.cl` |
| `src/intel/levelzero/level_zero/` | vendored `ze_api.h`, so the one `.so` builds without `libze-dev` |
| `src/google/tpu/` | Google TPU through the PJRT C API, `sha256` tier; `libtpu.so` is `dlopen`ed |
| `src/vulkan/vulkan.c` | Vulkan backends; kernels are raw SPIR-V assembly in `src/vulkan/spvasm/*.spvasm` (the `.comp` files are the original GLSL reference) |
| `src/opencl/` | portable OpenCL host, wired for SHA-256; its own `sha256_pow.cl` |
| `src/sony/ps1/` | the solver on a PlayStation 1: PSn00bSDK, pad UI with the analog sticks via an SPI driver (`spi_pad.c` is MPL-2.0, from the SDK example), one-block SHA-256, `make hosttest` runs the KATs on the host |
| `src/sony/ps2/` | the solver on a PlayStation 2: ps2sdk, libpad input, a PS1-style 640x448 libdraw UI (coloured keypad, seven-segment digits, bars; double buffered), scalar SHA-256 plus a generated four-lane MMI kernel (self-tested against the scalar core at boot), an X+O built-in test vector with a hardcoded known-answer table for difficulties 1..32, builds `anubis-solver.elf`; `make hosttest` / `hosttest-mmi` run the checks on the host |
| `src/sega/md/` | the solver on a Sega Mega Drive / Genesis: SGDK, a 4x4 pad keypad, four drawn BG_B screens, a ten-digit big-number font, Z80 XGM2 music (MIDI -> VGM -> XGC), one-block SHA-256, `make hosttest` runs the KATs on the host |
| `src/ms-dos/` | the solver on MS-DOS: 16-bit real mode, VGA mode 13h, the PS1/PS2 320-wide UI (coloured keypad, seven-segment digits, bars), one-block SHA-256, built with Open Watcom 2.0 into `ANUBIS.EXE`; `make hosttest` runs the KATs on the host |
| `src/nintendo/3ds/` | the solver on a Nintendo 3DS as a bare-metal FIRM (GodMode9-style, no libctru/Luma): ARM9 drives the `0x1000A000` SHA engine and the odd-nonce worker, ARM11 brings up the LCD/PDC/MCU, draws the UI and runs the even-nonce software worker; AXI WRAM mailbox; devkitARM build, `tools/mkfirm.py`; `make hosttest` runs the core and SHA-engine model on the host; first hardware boot (older UI) reported 92,766 H/s total on an Old 3DS XL, the current build reports 181,001 H/s on the same console, mascot/bottom-keyboard UI newer |
| `src/espressif/s3/` | the solver on an ESP32-S3: ESP-IDF, UART line protocol, the SHA accelerator in Typical SHA mode, progress logs and a full solved-challenge JSON; `make hosttest` runs the core KATs on the host |
| `src/malbolge/` | SHA-256 in the Malbolge20 C subset plus `fast20`, an x86-64 Malbolge20 engine; `make check` runs the native known answers, `make bench` compares against the vendored reference interpreter in `3rd_party/malbolge20-interpreter/` |
| `src/brainfuck/` | SHA-256 as a generated Brainfuck program plus `fastbf`, a run-length engine with an Anubis nonce search; `make check` verifies digests and searches against hashlib |
| `src/dna/` | SHA-256 as a DNA strand-displacement threshold circuit (`gen_dna.py`, 661,996 gates over unique 20-nt domains) plus `simdna`, a 64-lane in-silico test-tube simulator with an Anubis nonce search; `make check` verifies domains, digests and searches against hashlib |
| `src/python/` | the solver as raw CPython 3.15 bytecode: a sourceless `anubis315.pyc` assembled by `asm315.py` from generated opcodes (no solver `.py`), with SHA-256/fast/slow/meatrider (64-lane big-int packing), HashX (BLAKE2b + SipHash + generated 512-instruction VM) and Argon2id (BLAKE2b + BlaMka fill) from scratch; `make check` needs CPython 3.15 and verifies against hashlib/the C library |
| `include/anubis-solver.h` | public C/C++ header — keep in sync with exports |
| `anubis_solver.py` | Python library, requests client, CLI |
| `docs/` | user and developer documentation |
| `HUMAN.md` | the other side of the art argument, in its own words |
| `results/` | committed benchmark JSON |
| `wasm/` | WebAssembly kernels (HashX interpreter and a runtime compiler, SHA-256 4-wide, Argon2id fill) + benchmarks + the module tests |
| `web/` | the static documentation site: beginner guide, algorithms, comparison, benchmarks. `cd web && make check` |
| `webgpu/` | HashX, Argon2id, SHA-256 and meatrider compiled to WGSL and run on WebGPU; SHA-256 is 33x wasm, Argon2id is slower than wasm, HashX is wrong on the Intel backend — see its README before quoting any number from it. Also the phone harness (`run-phone.sh`, `phone-serve.py`, `wasm-bench.html`) |
| `betterAnusbis/` | an Anubis-compatible PoW gate in one C file; links this library |
| `colab/` | the Colab notebooks: every meatrider kernel on a T4, and the TPU program's first run |
| `firefox-extension/` | native messaging host so the browser uses `libanubis_solver.so`, plus a WebGPU and a wasm engine, and Anubis's progress bar taken over |
| `beyond/`, `card/` | the hardware half: RTL, testbenches, QEMU PCI device + driver |

## Conventions

- **C**: 4 spaces, `ANUBIS_EXPORT` from `src/core/anubis_solver.c` on public symbols,
  `ANUBIS_OK`/`ANUBIS_ERR_*` return codes, no new dependencies without a license
  note in `THIRD_PARTY_NOTICES.md`.
- **Python**: 3.9+, type hints, ruff (`pyproject.toml`, line length 100).
- **ASM/GLSL/OpenCL C**: generated files are checked in; regenerate with the
  `tools/` scripts rather than editing `.spv`/`.spv.h` by hand.
- **Docs**: when a feature changes, update `README.md`, the relevant
  `docs/*.md`, and `BEGINNER.md` if the quick start changes.
- **Licensing**: original code is MIT (see `LICENSE`). Keep the license and
  copyright headers intact. Third-party components keep their own licenses; do
  not relicense them, and add a note to `THIRD_PARTY_NOTICES.md` for any new
  dependency.

## Backend rules (important)

- GPU use is **opt-in** for Argon2id/HashX (`ANUBIS_GPU_ARGON2`,
  `ANUBIS_GPU_HASHX`, `ANUBIS_I915_HASHX`, `ANUBIS_L0_HASHX`,
  `ANUBIS_VULKAN_HASHX`) and threshold gated for SHA-256. The CPU is always
  built and always the fallback.
- Dispatch order: **CUDA → PTX → raw i915 → Level Zero → Vulkan → OpenCL →
  CPU**. The PTX tier is part of the NVIDIA path: `ANUBIS_PTX=1` forces SHA-256
  onto it, and the HashX JIT runs whenever `ANUBIS_GPU_HASHX`/`ANUBIS_PTX_HASHX`
  opts into the GPU. `ANUBIS_PTX_HASHX_JIT=0` selects the interpreter. The
  raw i915 backend is Intel gen12lp-only and runs the hand-written gen12lp
  assembly kernels in `src/i915/` with no Mesa/OpenCL/NEO at run time; its
  HashX path uses the runtime JIT by default, and `ANUBIS_I915_HASHX_JIT=0`
  selects the interpreter. Unsupported programs fall back to the interpreter.
- **Every GPU hit must be re-verified** with the `anubis_verify_*` reference in
  the core before being accepted; on mismatch fall through to the CPU search.
  The TPU has its own knob (`anubis_set_tpu_verify(0)` /
  `ANUBIS_TPU_NO_VERIFY=1`) that skips only the core's second reference hash;
  `anubis_tpu_solve()` always derives the winning digest itself.
- A new solve function returns `0` hit, `1` exhausted, `-1` backend failure.

## Generated files

| file | regenerate with |
|---|---|
| `src/vulkan/sha256_comp.spv(.h)` | `tools/build_vulkan_spvasm.sh` (source: `src/vulkan/spvasm/sha256_comp.spvasm`) |
| `src/intel/levelzero/sha256_pow.spv(.h)` | `tools/build_l0_shader.sh` + `tools/embed_l0_spv.py` |
| `src/intel/levelzero/argon2id_l0.spv(.h)` | `tools/build_l0_argon2.sh` |
| `src/vulkan/argon2id.spv(.h)` | `tools/build_vulkan_spvasm.sh` (source: `src/vulkan/spvasm/argon2id.spvasm`) |
| `src/vulkan/hashx.spv(.h)` | `tools/build_vulkan_spvasm.sh` (source: `src/vulkan/spvasm/hashx.spvasm`) |
| `src/intel/levelzero/hashx_l0.spv(.h)` | clang/llvm-spirv (see `docs/development.md`) |
| `src/opencl/opencl_kernels.h` | `python3 tools/embed_opencl_kernels.py` |
| `src/i915/i915_kernel.h`, `src/i915/hashx_jit_templates.h`, `src/i915/sha256_pow_{sha,fast}.asm`, `src/i915/hashx_pow.asm` | `make i915-kernel` (`tools/gen_i915_asm.py` and `tools/gen_i915_hashx_jit.py`; needs `iga64` from libigc2-tools) |
| `src/cpu/x64/avx2.s`, `src/cpu/x64/avx512.s` | `tools/gen_avx2_s.py`, `tools/gen_avx512_s.py` |
| `src/meatrider/meatrider_{avx2,avx512,shani}.s` | `python3 tools/gen_meatrider_s.py` (re-emits the `sha256` tier's kernels under meatrider symbols; `--check` fails when stale) |
| `src/vulkan/meatrider_comp.spv(.h)` | `tools/build_vulkan_spvasm.sh` (source: `src/vulkan/spvasm/meatrider_comp.spvasm`) |
| `src/meatrider/meatrider.ptx` | `python3 tools/gen_meatrider_ptx.py --ilp 1` |
| `src/nvidia/ptx/ptx_embedded.h` | `python3 tools/embed_ptx.py` (from the checked-in `.ptx` files **and** `cubin/*.cubin`) |
| `beyond/rtl/periph/deepseek_egg.v`, `beyond/vectors/deepseek_egg.txt`, `beyond/vectors/deepseek_egg_alt.txt` | `python3 beyond/tools/gen_deepseek_egg.py` (both messages are in the generator) |
| `mascot/deepseek-maid-bubble.png` | `python3 tools/make_maid_bubble.py` (see `MAID.md`) |
| `src/nvidia/ptx/hashx_interp.ptx` | `python3 src/nvidia/ptx/gen_hashx_ptx.py` |
| `src/nvidia/ptx/altcha_sha512.ptx` | `python3 src/nvidia/ptx/gen_altcha_ptx.py` |
| `src/nvidia/ptx/altcha_sha256.ptx` | `python3 src/nvidia/ptx/gen_altcha_ptx.py --algo sha256` |
| `src/sony/ps1/sha256_ps1_rounds.h` | `python3 tools/gen_ps1_sha256.py` |
| `src/sony/ps2/sha256_mmi.S` | `python3 tools/gen_ps2_sha256_mmi.py` |
| `src/ms-dos/font8x8.h` | `python3 tools/gen_dos_font.py` (from a Linux console PSF font) |
| `src/sega/md/res/ui/*.png` | `python3 tools/gen_md_ui.py` |
| `src/sega/md/res/music/candyland.vgm` | `python3 tools/midi2vgm_md.py <midi> src/sega/md/res/music/candyland.vgm` |
| `sassasm/hass_tables.inc` | offline generator (not checked in): CuAssembler SM75 repository + real SM75 cubins; check with `make -C sassasm selftest` |

## Pitfalls we hit

- Level Zero rejects SPIR-V newer than 1.2: always
  `llvm-spirv --spirv-max-version=1.2`.
- GLSL has no 64-bit ints: use `uvec2` emulation; the vector type is `uvec4`,
  and `in` is a reserved keyword.
- CUDA host APIs in `.cu` files need `extern "C"` (otherwise C++ mangling makes
  the Python `ctypes` load fail).
- The Makefile uses `-MMD -MP`; header-only changes (e.g. a new `.spv.h`) must
  trigger a rebuild. If in doubt, `make clean`.
- Mesa `rusticl` needs `RUSTICL_ENABLE=iris` and is extremely slow to compile
  the Argon2id kernel; prefer vendor ICDs (Intel NEO, NVIDIA, AMD).
- Mesa `V3DV` (Raspberry Pi 5) loads but does not produce verified results with
  these kernels — everything falls back to the CPU there.
- `ptxsim` never checked that a register was declared: a kernel using an
  undeclared `%rt2` ran fine in the simulator and failed in `ptxas` with
  "Arguments mismatch for instruction 'shr'". It now rejects undeclared
  registers, but assemble a new kernel with
  `ptxas -arch=sm_75 -v kernel.ptx` before believing the simulator.
- `ld.const` needs the const-space address: `cvta.const.u64 %rd, sym` hands it a
  generic one, and a Tesla T4 then read all 80 Altcha round constants as zero
  (wrong digests, green simulator). `mov.u64 %rd, sym` is the correct form;
  `altcha_sha512.ptx` dumps `K[0..3]` so `altcha_gpu_selftest.py` catches it.
- The PTX tier embeds the kernel text (`ptx_embedded.h`, ~380 KB of C string).
  Change a `.ptx` and run `tools/embed_ptx.py`; a stale header is a silent
  test against yesterday's kernel. `gen_hashx_ptx_jit.py` and
  `ptx_hashx_jit.c` are the same emitter twice; change both and run
  `test_hashx_ptx_jit_c.py`.
- Raw i915: the execbuffer out-fence does **not** wait for the asynchronous
  GPGPU walker. `i915_raw.c` ends each batch with a `PIPE_CONTROL` post-sync
  store and polls it; it also primes a fresh VM with a no-op on a separate GEM
  object. Without `STATE_COMPUTE_MODE` (0x61050000/0x00180010) the walker's
  global-id derivation is wrong. Gen12 also has no register scoreboard: the
  HashX JIT units carry explicit SWSB annotations, and each unit's first
  instruction has its RegDist normalized for the cross-unit handoff. The
  hand-written gen12lp kernels and JIT units are generated with
  `make i915-kernel` and need IGA (`iga64`) only at regeneration time; see
  `src/i915/README.md`.

## Safety

Authorized use only. The CVE-2026-62314 fast path is opt-in and refuses
non-loopback targets unless explicitly allowed. Do not remove those guards.

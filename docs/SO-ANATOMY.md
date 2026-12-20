# What is inside `libanubis_solver.so`

A byte-by-byte map of where the size goes, and what the embedded GPU payloads are made of —
raw and with the optional `make LZ4=1` blob compression.

Both builds are the same source (`GCC 15.2.0`, `-O3 -fPIC -march=native`, no CUDA, backends
`ptx i915 levelzero vulkan opencl tpu fetch cpu`):

- raw: `sha256 = 0940adc6a79c07fb7fbacd17aa6f6bed334119ae4e1e032cbb6d43e683d29b5d`, 4,918,080 bytes (4.69 MiB)
- LZ4: `sha256 = c89ccca809cfeb8212f05060798abe5a60d6bc9e46ce6a641311cc8178b921b4`, 3,263,248 bytes (3.11 MiB)

![libanubis_solver.so composition, raw and LZ4](img/so-anatomy.png)

## Headline numbers

| Metric | Raw | `make LZ4=1` | Change |
|---|---:|---:|---:|
| File size | 4,918,080 B (4.69 MiB) | **3,263,248 B (3.11 MiB)** | **−1,654,832 B (−33.6%)** |
| Embedded GPU payloads (`.rodata`) | 2,725,484 B (55.4% of file) | 1,068,884 B (32.8% of file) | −1,656,600 B (−60.8%) |
| `.text` machine code | 1,592,184 B (32.4%) | 1,593,208 B (48.8%) | +1,024 B (blob registry) |
| Other `.rodata` (strings, tables, constants) | 161,196 B (3.3%) | 161,316 B (4.9%) | +120 B |
| ELF metadata + writable data | 439,216 B (8.9%) | 439,840 B (13.5%) | +624 B |
| Blob payloads raw→LZ4 | 2,725,484 B | 1,068,884 B | **39.2% of raw** |

## Where the bytes go

| Part | Raw bytes | Raw % of `.so` | LZ4 bytes | LZ4 % of `.so` |
|---|---:|---:|---:|---:|
| Embedded GPU payloads | 2,725,484 | 55.4% | 1,068,884 | 32.8% |
| Machine code (`.text`) | 1,592,184 | 32.4% | 1,593,208 | 48.8% |
| ELF metadata / writable | 439,216 | 8.9% | 439,840 | 13.5% |
| Other `.rodata` | 161,196 | 3.3% | 161,316 | 4.9% |

The four circles:

- **Top-left** — whole .so, raw: GPU payloads 55.4%, `.text` 32.4%, ELF metadata/writable 8.9%, other `.rodata` 3.3%.
- **Top-right** — whole .so, `LZ4=1`: GPU payloads 32.8%, `.text` 48.8%, ELF metadata/writable 13.5%, other `.rodata` 4.9%.
- **Bottom-left** — the 2.60 MiB of raw GPU payloads by ISA.
- **Bottom-right** — the same payloads after LZ4: 1.02 MiB, 39.2% of the raw payload bytes.

## Embedded GPU payloads by ISA

Raw total: **2,725,484 bytes** (2.60 MiB) = 55.4% of the raw `.so`.  
LZ4 total: **1,068,884 bytes** (1.02 MiB) = 32.8% of the LZ4 `.so`, 39.2% of the raw payloads.

| Kind | Blobs | Raw bytes | Raw MiB | Raw % of payloads | LZ4 bytes | LZ4 MiB | LZ4 % of payloads | Compressed to |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SPIR-V | 8 | 1,496,300 | 1.427 | 54.9% | 812,499 | 0.775 | 76.0% | 54.3% |
| PTX | 7 | 576,786 | 0.550 | 21.2% | 69,585 | 0.066 | 6.5% | 12.1% |
| i915 | 7 | 395,320 | 0.377 | 14.5% | 54,548 | 0.052 | 5.1% | 13.8% |
| CUBIN | 5 | 174,856 | 0.167 | 6.4% | 92,573 | 0.088 | 8.7% | 52.9% |
| OpenCL C | 4 | 34,054 | 0.032 | 1.2% | 16,707 | 0.016 | 1.6% | 49.1% |
| meatrider cubin | 1 | 48,168 | 0.046 | 1.8% | 22,972 | 0.022 | 2.1% | 47.7% |
| **Total** | **32** | **2,725,484** | **2.60** | **100%** | **1,068,884** | **1.02** | **100%** | **39.2%** |

## Per-blob sizes

Share columns are relative to the payload total of the same build. The number of lines is the
line count of the embedded text (PTX and OpenCL C), or of the matching i915 asm source for the
three preassembled i915 kernels. `—` means bytecode/machine code rather than text.

| Symbol | Kind | Raw bytes | Raw % | LZ4 bytes | LZ4 % | Compressed to | Lines |
|---|---|---:|---:|---:|---:|---:|---:|
| `argon2id_spv` | SPIR-V | 1,037,780 | 38.1% | 566,343 | 53.0% | 54.6% | — |
| `anubis_i915_jit_blob` | i915 | 344,192 | 12.6% | 37,750 | 3.5% | 11.0% | — |
| `ANUBIS_PTX_sha256_opt_imad` | PTX | 177,888 | 6.5% | 16,085 | 1.5% | 9.0% | 5,811 |
| `ANUBIS_PTX_sha256_opt_loop` | PTX | 167,646 | 6.2% | 15,114 | 1.4% | 9.0% | 5,823 |
| `ANUBIS_PTX_sha256_opt` | PTX | 167,145 | 6.1% | 14,792 | 1.4% | 8.8% | 5,808 |
| `meatrider_comp_spv` | SPIR-V | 147,516 | 5.4% | 77,801 | 7.3% | 52.7% | — |
| `sha256_comp_spv` | SPIR-V | 80,064 | 2.9% | 42,414 | 4.0% | 53.0% | — |
| `ocl_sha256_spirv` | SPIR-V | 69,960 | 2.6% | 37,137 | 3.5% | 53.1% | — |
| `sha256_pow_spv` | SPIR-V | 68,764 | 2.5% | 36,350 | 3.4% | 52.9% | — |
| `ANUBIS_CUBIN_sha256_opt_imad` | CUBIN | 55,592 | 2.0% | 28,855 | 2.7% | 51.9% | — |
| `ANUBIS_CUBIN_sha256_opt_loop` | CUBIN | 48,168 | 1.8% | 25,247 | 2.4% | 52.4% | — |
| `ANUBIS_CUBIN_sha256_opt` | CUBIN | 47,912 | 1.8% | 25,377 | 2.4% | 53.0% | — |
| `argon2id_l0_spv` | SPIR-V | 44,504 | 1.6% | 25,671 | 2.4% | 57.7% | — |
| `hashx_spv` | SPIR-V | 30,680 | 1.1% | 17,219 | 1.6% | 56.1% | — |
| `ANUBIS_PTX_hashx_interp` | PTX | 22,673 | 0.8% | 4,326 | 0.4% | 19.1% | 828 |
| `hashx_l0_spv` | SPIR-V | 17,032 | 0.6% | 9,564 | 0.9% | 56.2% | — |
| `ocl_argon2_src` | OpenCL C | 16,616 | 0.6% | 6,852 | 0.6% | 41.2% | 511 |
| `ANUBIS_PTX_altcha_sha512` | PTX | 15,937 | 0.6% | 7,624 | 0.7% | 47.8% | 550 |
| `anubis_i915_kernel_hashx_text` | i915 | 14,704 | 0.5% | 4,524 | 0.4% | 30.8% | 1,198 |
| `anubis_i915_kernel_fast_text` | i915 | 14,440 | 0.5% | 4,237 | 0.4% | 29.3% | 1,289 |
| `ANUBIS_PTX_sha256_pow` | PTX | 14,399 | 0.5% | 6,608 | 0.6% | 45.9% | 498 |
| `ANUBIS_CUBIN_hashx_interp` | CUBIN | 13,096 | 0.5% | 7,483 | 0.7% | 57.1% | — |
| `anubis_i915_kernel_sha_text` | i915 | 12,512 | 0.5% | 3,615 | 0.3% | 28.9% | 1,158 |
| `ANUBIS_PTX_altcha_sha256` | PTX | 11,098 | 0.4% | 5,036 | 0.5% | 45.4% | 414 |
| `ANUBIS_CUBIN_sha256_pow` | CUBIN | 10,088 | 0.4% | 5,611 | 0.5% | 55.6% | — |
| `ocl_meatrider_src` | OpenCL C | 6,649 | 0.2% | 3,992 | 0.4% | 60.0% | 193 |
| `ocl_sha256_src` | OpenCL C | 6,236 | 0.2% | 3,677 | 0.3% | 59.0% | 197 |
| `anubis_i915_jit_unit_main` | i915 | 4,608 | 0.2% | 2,082 | 0.2% | 45.2% | — |
| `anubis_i915_jit_unit_pred` | i915 | 4,608 | 0.2% | 2,084 | 0.2% | 45.2% | — |
| `ocl_hashx_src` | OpenCL C | 4,553 | 0.2% | 2,186 | 0.2% | 48.0% | 167 |
| `anubis_i915_kernel_const` | i915 | 256 | 0.0% | 256 | 0.0% | 100.0% | — |
| `anubis_meatrider_cubin` | meatrider cubin | 48,168 | 1.8% | 22,972 | 2.1% | 47.7% | — |

Only one blob is stored raw: `anubis_i915_kernel_const` (256 bytes) is already incompressible,
so `lz4_pack` writes it as-is and the runtime does a `memcpy` instead of a decode.

## Lines of kernel code

| Source form | Where | Lines |
|---|---|---:|
| PTX (NVIDIA virtual ISA, text) | 7 embedded kernels | 19,732 |
| i915 gen12lp assembly | 3 kernels (embedded as preassembled machine code) | 3,645 |
| OpenCL C | 4 kernels (embedded as text strings) | 1,068 |
| **Total embedded kernel source text** | | **24,445** |

Separately, the runtime SASS JIT lives in C, not in the `.so` as data: `src/nvidia/sass/sass_jit.c`
is 3,416 lines and emits SM75 SASS machine-code bytes at run time (`anubis_sha256_sass_generate`,
a single 0x4cf5-byte / ~19.7 KB function).

## Build both forms

```bash
make          # raw blobs: 4.69 MiB
make LZ4=1    # LZ4 blocks in the .so: 3.11 MiB, decompressed on first use
```

`make LZ4=1` compiles `tools/lz4_pack.c` (plain C) to produce `build/anubis_blobs_lz4.h`;
`src/core/anubis_blob.c` decompresses each blob the first time `anubis_blob_get()` asks for it and
caches the result. No liblz4 and no Python are involved at build or run time.

## Small print

- Sizes come from the ELF section headers and the `.symtab` symbol table (`nm -S --defined-only`);
  percentages are computed against the whole file and against the payload total.
- Raw build: 4,918,080 bytes, `sha256 0940adc6…`; LZ4 build: 3,263,248 bytes, `sha256 c89ccca8…`.
- LZ4 sizes are the compressed lengths written by `tools/lz4_pack.c` into
  `build/anubis_blobs_lz4.h` (32 blobs; 2,725,484 → 1,068,884 bytes, 39.2%).
- Values are rounded to one decimal; tables may sum to 100.1%.

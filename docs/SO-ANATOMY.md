# What is inside `libanubis_solver.so`

A byte-by-byte map of where the size goes, and what the embedded GPU payloads are made of.

Built on the no-CUDA machine: `GCC 15.2.0`, `-O3 -fPIC -march=native`, backends `ptx i915 levelzero vulkan opencl tpu fetch cpu`.  
`sha256(libanubis_solver.so) = dd14006a6a16df443eb8af83173f54e7bae88624d5d95f3a5d95cd3f6019ce6f`

![libanubis_solver.so composition](img/so-anatomy.png)

## Headline numbers

| Metric | Value |
|---|---|
| File size | **4,913,576 bytes** (4.69 MiB) |
| `.text` machine code | 1,591,544 bytes (32.4% of file) |
| Embedded GPU payloads (in `.rodata`) | **2,677,316 bytes** (54.5% of file) |
| Other `.rodata` (strings, tables, constants) | 208,852 bytes (4.3% of file) |
| ELF metadata + writable data | 435,864 bytes (8.9% of file) |
| Functions (Ghidra) | 3,056 |
| Symbols in `.symtab` / `.dynsym` | 3,049 / 430 exported (218 `anubis_*`) |

## Whole-file composition

| Part | Bytes | MiB | % of `.so` |
|---|---:|---:|---:|
| Embedded GPU payloads | 2,677,316 | 2.55 | 54.5% |
| Machine code (`.text`) | 1,591,544 | 1.52 | 32.4% |
| ELF metadata / writable | 435,864 | 0.42 | 8.9% |
| Other `.rodata` | 208,852 | 0.20 | 4.3% |

The two circles:

- **Left**: whole-file use: GPU payloads 54.5%, `.text` 32.4%, ELF metadata/writable 8.9%, other `.rodata` 4.3%.
- **Right**: what the 2.55 MiB of embedded GPU payloads are made of (SPIR-V 55.9%, PTX 21.5%, i915 14.8%, CUBIN 6.5%, OpenCL C 1.3%).

## Embedded GPU payloads by ISA

Total: **2,677,316 bytes** = **2.55 MiB** = 54.5% of the file and 92.8% of `.rodata`.

| Symbol | Kind | Bytes | MiB | % of payloads | % of `.so` | Lines |
|---|---|---:|---:|---:|---:|---:|
| `argon2id_spv` | SPIR-V | 1,037,780 | 0.990 | 38.8% | 21.1% | — |
| `anubis_i915_jit_blob` | i915 | 344,192 | 0.328 | 12.9% | 7.0% | — |
| `ANUBIS_PTX_sha256_opt_imad` | PTX | 177,888 | 0.170 | 6.6% | 3.6% | 5,811 |
| `ANUBIS_PTX_sha256_opt_loop` | PTX | 167,646 | 0.160 | 6.3% | 3.4% | 5,823 |
| `ANUBIS_PTX_sha256_opt` | PTX | 167,145 | 0.159 | 6.2% | 3.4% | 5,808 |
| `meatrider_comp_spv` | SPIR-V | 147,516 | 0.141 | 5.5% | 3.0% | — |
| `sha256_comp_spv` | SPIR-V | 80,064 | 0.076 | 3.0% | 1.6% | — |
| `ocl_sha256_spirv` | SPIR-V | 69,960 | 0.067 | 2.6% | 1.4% | — |
| `sha256_pow_spv` | SPIR-V | 68,764 | 0.066 | 2.6% | 1.4% | — |
| `ANUBIS_CUBIN_sha256_opt_imad` | CUBIN | 55,592 | 0.053 | 2.1% | 1.1% | — |
| `ANUBIS_CUBIN_sha256_opt_loop` | CUBIN | 48,168 | 0.046 | 1.8% | 1.0% | — |
| `ANUBIS_CUBIN_sha256_opt` | CUBIN | 47,912 | 0.046 | 1.8% | 1.0% | — |
| `argon2id_l0_spv` | SPIR-V | 44,504 | 0.042 | 1.7% | 0.9% | — |
| `hashx_spv` | SPIR-V | 30,680 | 0.029 | 1.1% | 0.6% | — |
| `ANUBIS_PTX_hashx_interp` | PTX | 22,673 | 0.022 | 0.8% | 0.5% | 828 |
| `hashx_l0_spv` | SPIR-V | 17,032 | 0.016 | 0.6% | 0.3% | — |
| `ocl_argon2_src` | OpenCL C | 16,616 | 0.016 | 0.6% | 0.3% | 511 |
| `ANUBIS_PTX_altcha_sha512` | PTX | 15,937 | 0.015 | 0.6% | 0.3% | 550 |
| `anubis_i915_kernel_hashx_text` | i915 | 14,704 | 0.014 | 0.5% | 0.3% | 1,198 |
| `anubis_i915_kernel_fast_text` | i915 | 14,440 | 0.014 | 0.5% | 0.3% | 1,289 |
| `ANUBIS_PTX_sha256_pow` | PTX | 14,399 | 0.014 | 0.5% | 0.3% | 498 |
| `ANUBIS_CUBIN_hashx_interp` | CUBIN | 13,096 | 0.012 | 0.5% | 0.3% | — |
| `anubis_i915_kernel_sha_text` | i915 | 12,512 | 0.012 | 0.5% | 0.3% | 1,158 |
| `ANUBIS_PTX_altcha_sha256` | PTX | 11,098 | 0.011 | 0.4% | 0.2% | 414 |
| `ANUBIS_CUBIN_sha256_pow` | CUBIN | 10,088 | 0.010 | 0.4% | 0.2% | — |
| `ocl_meatrider_src` | OpenCL C | 6,649 | 0.006 | 0.2% | 0.1% | 193 |
| `ocl_sha256_src` | OpenCL C | 6,236 | 0.006 | 0.2% | 0.1% | 197 |
| `anubis_i915_jit_unit_main` | i915 | 4,608 | 0.004 | 0.2% | 0.1% | — |
| `anubis_i915_jit_unit_pred` | i915 | 4,608 | 0.004 | 0.2% | 0.1% | — |
| `ocl_hashx_src` | OpenCL C | 4,553 | 0.004 | 0.2% | 0.1% | 167 |
| `anubis_i915_kernel_const` | i915 | 256 | 0.000 | 0.0% | 0.0% | — |

`Lines` is the actual line count of the embedded text (PTX and OpenCL C), or of the matching i915 asm source for the three preassembled i915 kernels. `—` means the payload is bytecode/machine code (SPIR-V, CUBIN, i915 JIT templates) rather than text.

### Per-kind totals

| Kind | Blobs | Bytes | MiB | % of payloads | % of `.so` |
|---|---:|---:|---:|---:|---:|
| SPIR-V | 8 | 1,496,300 | 1.427 | 55.9% | 30.5% |
| PTX | 7 | 576,786 | 0.550 | 21.5% | 11.7% |
| i915 | 7 | 395,320 | 0.377 | 14.8% | 8.0% |
| CUBIN | 5 | 174,856 | 0.167 | 6.5% | 3.6% |
| OpenCL C | 4 | 34,054 | 0.032 | 1.3% | 0.7% |

## Lines of kernel code

| Source form | Where | Lines |
|---|---|---:|
| PTX (NVIDIA virtual ISA, text) | 7 embedded kernels | 19,732 |
| i915 gen12lp assembly | 3 kernels (embedded as preassembled machine code) | 3,645 |
| OpenCL C | 4 kernels (embedded as text strings) | 1,068 |
| **Total embedded kernel source text** | | **24,445** |

Separately, the runtime SASS JIT lives in C, not in the `.so` as data: `src/nvidia/sass/sass_jit.c` is 3,416 lines and emits SM75 SASS machine-code bytes at run time (`anubis_sha256_sass_generate`, a single 0x4cf5-byte / ~19.7 KB function).

## Small print

- Sizes come from the ELF section headers and the `.symtab` symbol table (`nm -S --defined-only`); percentages are computed against the whole file and against the `.rodata` section.
- This build has no CUDA backend (no `nvcc`), but it still carries the NVIDIA PTX tier and the direct RM/UVM client, so the NVIDIA bytecode and a userspace driver path are present.
- The `%.1f` values are rounded; tables may sum to 100.1%.

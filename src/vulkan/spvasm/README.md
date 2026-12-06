# Raw SPIR-V assembly for the Vulkan kernels

`sha256_comp.spvasm`, `meatrider_comp.spvasm`, `hashx.spvasm` and
`argon2id.spvasm` are the **source of truth** for the four Vulkan compute
kernels.  They are textual SPIR-V (`spirv-as` input) written by the generators
in `tools/spvasm/`, and were ported from the glslang-built `.comp` files in the
parent directory.  The `.comp` files are kept as the readable reference but are
no longer built.

Why assembly: the glslang output is correct but leaves 64-trip loops, local
arrays, and a function call per compression in the hot path.  The assembly keeps
the hot paths in SSA, unrolls them, and selects the opcodes that match the
algorithm (`OpIAddCarry`/`OpISubBorrow` for 64-bit carry chains,
`OpUMulExtended` for limb multiplies, `OpSwitch` for the HashX dispatch,
`OpExtInst` GLSL.std.450 `UMin`/`UMax` for the clamped digest shift).  The full
inventory of all 899 SPIR-V opcodes, with the before/after usage counts and the
reasons for each choice, is in `docs/vulkan-spirv-opcodes.md`.

## Regenerate

```sh
# needs spirv-as + spirv-val from SPIRV-Tools on PATH, or:
#   cmake -S SPIRV-Tools -B SPIRV-Tools/build -G Ninja -DSPIRV_SKIP_TESTS=ON
#   ninja -C SPIRV-Tools/build spirv-as spirv-dis spirv-val
export SPIRV_AS=/path/to/spirv-as SPIRV_VAL=/path/to/spirv-val

tools/build_vulkan_spvasm.sh                 # write .spv and .spv.h
tools/build_vulkan_spvasm.sh --generate-asm  # re-run the generators first
tools/build_vulkan_spvasm.sh --check         # fail if anything is stale
```

`tools/build_vulkan_spvasm.sh` runs `spirv-val --target-env vulkan1.1` on every
blob before embedding it.

## Parity

`tools/spvasm/test_parity.py` compares every kernel against an independent
reference: `hashlib` for SHA-256, the CPU `meatrider_hash`, the CPU `hashx_hash`,
and the C Argon2id reference (`anubis_verify_argon2id`).  It exercises both
SHA-256 message modes and both nonce byte orders, HashX digests at several
nonces, and Argon2id at several nonces and both endiannesses:

```sh
python3 tools/spvasm/test_parity.py
```

The CPU paths are always the reference; the Vulkan kernels are opt-in and every
GPU hit is re-verified by the core before it is accepted, so a kernel bug cannot
produce a false proof.

## Opcode inventory

```sh
# once, from the pre-port glslang blobs:
SPIRV_DIS=/path/to/spirv-dis python3 tools/spvasm/opcode_survey.py \
    --write-baseline --baseline-dir DIR_WITH_OLD_SPV
# then:
SPIRV_DIS=/path/to/spirv-dis python3 tools/spvasm/opcode_survey.py
```

The baseline opcode counts are committed in
`docs/vulkan-spirv-baseline-opcodes.json`, so the comparison reproduces without
the old binaries.

## Measured

One run on the Intel Iris Xe (ADL GT2, Mesa 25.2), treating the CPU Vulkan
(llvmpipe) result only as a correctness oracle, using
`tools/spvasm/bench_kernels.py`:

| kernel | glslang baseline | raw assembly |
|---|---:|---:|
| sha256 | 96.1 Mhash/s | 141.6 Mhash/s |
| meatrider | 48.6 Mhash/s | 89.4 Mhash/s |
| hashx | 9.46 Mhash/s | 8.85 Mhash/s |
| argon2id | 133 hash/s | 148 hash/s |

The HashX baseline number is not a fair comparison: the glslang kernel had
two bugs (a truncated 64-bit multiply-high and a rotate that dropped the
cross-word bits), so it was fast and wrong.  The assembly kernel matches the
CPU interpreter at every tested nonce.  The other three were correct before
and are 1.1x–1.8x faster after unrolling and replacing the 64-bit carry idiom.

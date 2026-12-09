# PTX Kernels for Anubis SHA-256

This directory contains **hand-writable PTX** (Parallel Thread Execution) kernels for the Anubis SHA-256 proof-of-work. PTX is NVIDIA's documented, stable intermediate ISA — unlike SASS, it can be assembled by `ptxas` into SASS/cubin.

## Files

| File | Description |
|------|-------------|
| `sha256_pow.ptx` | Original kernel (handles mode 0 + mode 1), ~2,024 SASS insns, 64 regs, 96B local mem |
| `sha256_opt.ptx` | Optimized kernel (mode 1 only), register-only, ILP, ~1,436 SASS insns, 40-64 regs, 0 local mem |
| `build_ptx.sh` | Compiles `.ptx` → `.cubin` using `ptxas` |
| `ptx_loader.c` | Runtime loader using `cuModuleLoadData` (loads pre-built cubins) |

## Building

```bash
# Requires CUDA toolkit (ptxas, nvdisasm)
export PATH="/path/to/cuda/bin:$PATH"

cd src/nvidia/ptx
./build_ptx.sh sm_75 2    # Build for T4 (sm_75), ILP=2
# Output: cubin/sha256_pow.cubin, cubin/sha256_opt_ilp2.cubin
```

## Using the Cubins

### Option 1: Runtime loader (ptx_loader.c)
Compile into your app:
```bash
gcc -O2 -shared -o libanubis_ptx.so ptx_loader.c -lcuda -ldl
```
Then call `anubis_ptx_solve()` — it loads the cubins via `cuModuleLoadData`.

### Option 2: Embed in libanubis_solver.so
Add to `src/nvidia/cuda/Makefile` or main Makefile:
```make
# Compile PTX to cubin at build time, embed as hex array
PTX_CUBIN_OBJ := build/ptx_cubin.o
$(PTX_CUBIN_OBJ): src/nvidia/ptx/cubin/sha256_opt_ilp2.cubin
    objcopy -I binary -O elf64-x86-64 -B i386:x86-64 $< $@
```
Then load with `cuModuleLoadData` from the embedded bytes.

## Why PTX instead of SASS?

| Aspect | SASS | PTX |
|--------|------|-----|
| **Documented** | ❌ No | ✅ Yes (PTX ISA doc) |
| **Assemblable** | ❌ No official tool | ✅ `ptxas` |
| **Stable across arch** | ❌ Per-SM | ✅ Forward-compatible |
| **Hand-writable** | Extremely hard | ✅ Reasonable |
| **Control word** | Manual (scheduler) | Auto (ptxas schedules) |

The optimized kernel in `sha256_opt.ptx` uses:
- **Register-only message schedule** (no local memory)
- **Pre-computed constants**: `W1=0x80`, `W2..W14=0`, `W15=bitlen`
- **ILP (Instruction-Level Parallelism)**: multiple nonces per thread
- **Funnel-shift rotations**: `__funnelshift_r` → `ROTR` in SASS

## Verifying Output

```bash
# Disassemble compiled cubin
nvdisasm -c cubin/sha256_opt_ilp2.cubin | head -100

# Compare with reference SASS
diff -u <(strip src/nvidia/sass/nvidiaT4_sha256_opt.sass) \
        <(strip <(nvdisasm -c cubin/sha256_opt_ilp2.cubin))
```

## Integration with libanubis_solver.so

The C++ CUDA kernels in `../cuda/cuda_sha256.cu` already compile to equivalent PTX/SASS via `nvcc`. This PTX directory exists for:

1. **Auditability** — readable PTX instead of opaque `.cu`
2. **Hand-tuning** — modify PTX directly, rebuild with `ptxas` only
3. **No nvcc at runtime** — deploy cubins, load via driver API
4. **Cross-arch** — same PTX compiles to sm_75, sm_80, sm_86, sm_90

## Environment Variables

| Variable | Default | Effect |
|----------|---------|--------|
| `ANUBIS_PTX_KERNEL` | `auto` | `orig`, `opt`, `auto` |
| `ANUBIS_PTX_ILP` | `2` | Compile-time ILP (1, 2, 4) |

## Performance (Tesla T4, sm_75)

| Kernel | Throughput | Regs | Local Mem |
|--------|------------|------|-----------|
| Original (CUDA/PTX) | 1.3–1.7 GH/s | 64 | 96 B |
| Optimized (PTX, ILP=2) | **2.4 GH/s** | 64 | **0 B** |

Matches the hand-optimized SASS in `../sass/nvidiaT4_sha256_opt.sass`.
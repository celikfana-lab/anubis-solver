# Direct SM75 SASS HashX JIT

This directory is the C-only direct-SASS counterpart to `src/nvidia/ptx`.
The old analysis dumps, Python Kaggle jobs and CUDA kernel copies that used to
live here were removed; what remains is the assembler/emitter the library
actually uses.

| file | purpose |
|---|---|
| `sass_jit.c` | SM75 SASS assembler, dependency-aware control-word scheduler, HashX kernel generator and minimal CUDA ELF cubin writer |
| `sass_jit.h` | `anubis_hashx_sass_generate()` / `anubis_hashx_sass_free()` |

The generator was ported from the TorSolve direct-SASS backend.  The SASS
instruction stream keeps the same micro-optimizations: in-place 64-bit rotates
(PRMT for 16/32-bit rotations), `IMAD.WIDE` for low products, the negated
`IADD3`/`IADD3.X` sign correction for `SMULH`, `LOP3` immediate constants,
predicate-only branch tests, BSSY/BSYNC branch replay, the compact temp map
(high-water R39) and the 48-register declaration headroom SM75 requires.

## Kernel and ABI

The emitted entry point is `hashx_kernel` and has the same ten-argument ABI as
the PTX JIT kernel:

```c
hashx_kernel(uint64_t k0, k1, k2, k3,
             uint64_t prog_ptr, uint32_t code_size, uint32_t difficulty,
             uint32_t base, uint32_t count, uint64_t results_ptr)
```

`prog_ptr` and `code_size` are accepted but ignored: the HashX program is baked
into the instruction stream.  Keys, difficulty, base/count and the results
pointer are loaded from the kernel parameter constant bank, so the same cubin
serves every nonce range.  The results layout is the same 304-byte
`ptx_results` structure used by the PTX loader.

The Anubis finalization is included in SASS: the four 64-bit halves are XORed,
each 32-bit word is byte-swapped into eight big-endian digest words, leading
zeros are found with `FLO.U32` plus `31 - FLO`, and the kernel exits early on
the first word for the common non-hit case.  A hit atomically claims one of
eight slots and stores the nonce and eight digest words.  The digest stores are
scalar 32-bit stores: a 128-bit vector form was observed to trigger a rare
`CUDA_ERROR_MISALIGNED_ADDRESS` under repeated launches on a T4 even with
aligned addresses/register groups, while the same stores split into scalars are
stable.  This path runs only on a hit.

## Scheduling model

`schedule_code()` keeps the instruction order fixed and rewrites only the
stall/yield control fields.  Its model (all verified on a T4) is:

- normal ALU result: 6 cycles
- `MOV` (register, immediate or constant-bank): 12 cycles
- `IMAD.WIDE` result: 8 cycles
- predicate result: 4 cycles for predicate/ALU inputs, 12 for an ALU guard,
  14 for a branch/exit guard
- WAW tracking on GPR and predicate destinations
- `S2R`, `FLO.U32` and `ATOMG` are variable-latency and use scoreboards; the
  first consumer carries the matching wait bit.  `ATOMG` uses scoreboard 2 with
  a four-cycle minimum gap before its consumer, matching ptxas.

The MOV latency is deliberately 12: a 1000-program stress run on a T4 still
failed rarely at 11 and was clean at 12.  Diagnostic overrides are
`ANUBIS_SASS_*` (`DISABLE`, `ALU_LAT`, `MOVREG_LAT`, `WIDE_LAT`, `PRED_LAT`,
`GUARD_LAT`, `BRANCH_LAT`, `S2R_GAP`, `MIN_STALL`, `WAW`, ...).

## Integration

`src/nvidia/ptx/ptx_backend.c` tries the direct-SASS generator first on SM75 and
loads the result with `anubis_ptx_hashx_load_cubin()`.  If generation or loading
fails, or on a non-SM75 device, it falls back to the PTX emitter and the driver
JIT, and finally to the interpreter.  `ANUBIS_SASS_HASHX_JIT=0` disables the
SASS path.  `ptx_loader.c` exposes `anubis_ptx_hashx_load_cubin()` and keeps the
`hashx_kernel` entry point unchanged.

`Makefile` compiles `sass_jit.c` into `libanubis_solver.so` next to the PTX
loader; there is no Python and no `ptxas` at solve time.

## Validation

On a Tesla T4, with the library built from this tree:

- the 8-bit hit digests and the fixed-work HashX benchmark verify against the
  CPU hash (`hashx_hash`);
- 1000 deterministic HashX programs at difficulties 8/16/20 solved and verified
  against the CPU;
- a fixed program ran 20,000 launches without a CUDA error, and three thousand
  alternating program reloads (two different programs, one module replacement
  per launch) also completed cleanly;
- the public `anubis_solve_hashx()` path uses the SASS kernel and returns the
  same nonce/digest as the CPU.

`make test` runs the repository's Python checks; the SASS changes do not add
any Python to this directory.

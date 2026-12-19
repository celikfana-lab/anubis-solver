# Direct SM75 SASS JIT: HashX and SHA-256

This directory is the C-only direct-SASS counterpart to `src/nvidia/ptx`.
The old analysis dumps, Python Kaggle jobs and CUDA kernel copies that used to
live here were removed; what remains is the assembler/emitter the library
actually uses for two SM75 kernels: the program-specialized HashX kernel and
the fixed SHA-256 mode-1 kernel.

| file | purpose |
|---|---|
| `sass_jit.c` | SM75 SASS assembler, dependency-aware control-word scheduler, HashX and SHA-256 kernel generators and minimal CUDA ELF cubin writer |
| `sass_jit.h` | `anubis_hashx_sass_generate()` / `_free()` and `anubis_sha256_sass_generate()` / `_free()` |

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

## SHA-256 kernel and ABI

`anubis_sha256_sass_generate()` emits `sha256_opt_kernel` with the same
17-parameter layout as the PTX IMAD kernel:

```c
sha256_opt_kernel(uint32_t mid[8], uint32_t prefix_len, uint32_t mode,
                  uint32_t use_le, uint32_t difficulty, uint32_t check_bits,
                  uint32_t base, uint32_t count, uint32_t one,
                  uint64_t results_ptr)
```

It implements mode 1 (fixed 32-bit nonce) only.  `one` is the constant-bank
multiplier used by the IMAD-add form, matching the PTX `--imad-add` kernel.
The 304-byte `ptx_results` layout is the same as HashX's; a hit atomically
claims one of eight slots and stores the nonce and eight digest words.  The
kernel supports `use_le=0/1`, any 64-byte-multiple prefix, and both the
<=32-bit fast check (first digest word via `FLO`) and the >32-bit slow check
(all eight words).

The hot loop uses `SHF.R.W.U32` for single-instruction rotates, `LOP3` for Ch,
Maj and the three-input XORs, and IMAD adds on the FMA pipe.  Register adds use
the kernel's constant-bank `one` parameter, exactly as ptxas's IMAD-add
variant; immediate adds keep a register `one`.  The message schedule is
computed one round ahead (round i computes w[i+1]) so the next schedule's sigma
work is independent of the current state and can fill the long t1 IMAD chain.
Ch and Maj are hoisted into dedicated temporaries before the sigma finishes.  A
register permutation reduces source bank conflicts; the stream declares 56
registers for SM75 headroom and uses up to R49.

The hit path uses two address pairs: R46:R47 for the hash stores and R48:R49
for the nonce store.  Reusing R46 for the nonce address is a WAR hazard: under
a full-warp store the eighth hash STG can read the overwritten address,
scattering the eighth digest word.  This only appeared at difficulty 0, where
every lane stores; it was found with the test in `tests/test_sha_sass.c` and
fixed by the second pair.

### Why it is slightly slower than the PTX IMAD ILP=2 cubin

Per hash, the two kernels are almost identical in instruction count: 1,624
SASS instructions (about 1,037 ALU and 562 FMA) against 1,648 for ptxas (about
1,028 ALU and 572 FMA).  Our average stall is 2.028 against 1.988.  The
decisive difference is ILP: ptxas interleaves two independent nonces per thread
(ILP=2), giving two independent t1 chains and two message schedules.  This
kernel is ILP 1 per nonce, using schedule lookahead to create a second
independent chain within one hash.  That took the average stall from 3.15 in
the first version down to 2.03.  On a locked 1200 MHz T4 the SASS kernel
reaches ~2.57 GH/s versus ~2.71 GH/s for ptxas IMAD ILP=2, while matching the
plain PTX ILP=2 kernel (~2.56 GH/s).  Uniform-datapath usage and simple
source-bank-conflict counts do not explain the remainder.

We also evaluated operand reuse hints (the 4-bit reuse field ptxas populates on
about 20% of its instructions).  Naive forward reuse is not a hint: marking a
source register that the same instruction also writes makes the next instruction
read the old value and corrupts results.  A safe next-instruction, same-position
heuristic (excluding destination overlap) was correct but did not improve
throughput, so the SHA generator leaves reuse bits clear.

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

The scheduler tracks RAW and WAW dependencies, not WAR across memory
instructions.  The SHA hit path therefore avoids overwriting an address
register while a store is still reading it (see the two address pairs above).

The MOV latency is deliberately 12: a 1000-program stress run on a T4 still
failed rarely at 11 and was clean at 12.  Diagnostic overrides are
`ANUBIS_SASS_*` (`DISABLE`, `ALU_LAT`, `MOVREG_LAT`, `WIDE_LAT`, `PRED_LAT`,
`GUARD_LAT`, `BRANCH_LAT`, `S2R_GAP`, `MIN_STALL`, `WAW`, ...).  The SHA generator
has `ANUBIS_SASS_SHA_YIELD_MAX` (0..11, default 0); HashX keeps its 11-cycle
yield policy.

## Integration

`src/nvidia/ptx/ptx_backend.c` tries the direct-SASS generator first on SM75 and
loads the result with `anubis_ptx_hashx_load_cubin()`.  If generation or loading
fails, or on a non-SM75 device, it falls back to the PTX emitter and the driver
JIT, and finally to the interpreter.  `ANUBIS_SASS_HASHX_JIT=0` disables the
SASS path.  `ptx_loader.c` exposes `anubis_ptx_hashx_load_cubin()` and keeps the
`hashx_kernel` entry point unchanged.

For SHA-256, `ptx_loader.c` generates and swaps in the direct-SASS mode-1 kernel
on an all-SM75 machine during backend initialization; `ANUBIS_SASS_SHA256=0`
disables the override.  The loader passes the 17-parameter IMAD ABI and sets
ILP=1 for this kernel.  Non-SM75 devices, generation failures and mode 0 stay
on the PTX/cubin path.

`Makefile` compiles `sass_jit.c` into `libanubis_solver.so` next to the PTX
loader; there is no Python and no `ptxas` at solve time.

## Validation

On a Tesla T4, with the library built from this tree:

- the 8-bit hit digests and the fixed-work HashX benchmark verify against the
  CPU hash (`hashx_hash`);
- `tests/test_sha_sass.c` verifies the direct-SASS SHA-256 backend against
  OpenSSL for prefix lengths 0/64/128/192, both nonce endiannesses, difficulties
  0/8/12/16/20/24, the >32-bit no-hit path and sweep minimality; repeated runs
  on a T4 passed (the test also guards the WAR fix and the hit path at
  difficulty 0);
- `bench_ptx` reports `verified: true` for the `sha-sass` backend, and the
  locked-1200 MHz fixed-work kernel rate is ~2.57 GH/s against ~2.71 GH/s for
  the PTX IMAD ILP=2 cubin;
- 1000 deterministic HashX programs at difficulties 8/16/20 solved and verified
  against the CPU;
- a fixed program ran 20,000 launches without a CUDA error, and three thousand
  alternating program reloads (two different programs, one module replacement
  per launch) also completed cleanly;
- the public `anubis_solve_hashx()` path uses the SASS kernel and returns the
  same nonce/digest as the CPU.

`make test` runs the repository's Python checks; the SASS changes do not add
any Python to this directory.

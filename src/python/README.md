# `src/python/` — the solver as raw CPython 3.15 bytecode

This is the Python tier: the solver is a **sourceless `.pyc`** whose code
objects are assembled directly as CPython 3.15 bytecode. There is no solver
`.py`: `anubis315.pyc` is imported as `anubis315` by a stock 3.15 interpreter,
and every solver function runs from opcodes, inline caches, `EXTENDED_ARG`s
and constant tables built here.

The algorithms are implemented from scratch, not delegated to `hashlib` or
`libanubis_solver.so`:

| algorithm | implementation in the `.pyc` |
|---|---|
| `sha256` / `wasm-sha256` | SHA-256, 64 candidate nonces per batch packed into one Python big-int with 36-bit lanes; 64 rounds unrolled |
| `fast` / `slow` | SHA-256 over `challenge_ascii ‖ decimal_nonce`, leading-zero-nibble rule |
| `meatrider` | SHA-256d over the 80-byte Bitcoin header, also 64-lane packed, display-order leading-zero-bit rule |
| `hashx` | BLAKE2b-512 seed derivation, SipHash-2-4 / SipHash-1-3 RNG, the full 512-instruction HashX program generator, SipHash counter-mode register init, the 11-opcode VM and finalization |
| `argon2id` | BLAKE2b, Argon2's `blake2b_long` (`H'`), the 19 MiB memory fill with BlaMka rounds, data-independent addressing in pass 0 slices 0–1 and data-dependent addressing for the rest, final tag |

The exported entry points are:

```python
import anubis315 as a

nonce, digest = a.sha256_solve(data, difficulty, start, count)
nonce, digest = a.fast_solve(challenge, difficulty, start, count)
nonce, digest = a.slow_solve(challenge, difficulty, start, count)
nonce, digest = a.meatrider_solve(random_data_32, difficulty, start, count)
nonce, digest = a.hashx_solve(data, difficulty, start, count)
nonce, digest = a.argon2id_solve(data, difficulty, start, count)
nonce, digest = a.solve("argon2id", data, difficulty, start, count)
```

Also exported: `sha256_hash`, `wasm_sha256_hash/solve`, `fast_hash`,
`slow_hash`, `meatrider_hash`, `hashx_hash`, `argon2id_hash`, `_hashx_init`,
`_hashx_hash_state`, `blake2b_hash`, `blake2b_hashx`. A miss returns `(-1, b"")`.
`data` for `sha256`/`hashx`/`argon2id` is the hex-decoded `randomData` (normally
32 bytes; SHA-256 uses the 64-byte form as in the core), `challenge` for
`fast`/`slow` is the ASCII challenge string, and `meatrider` takes the 32-byte
`randomData`.

## Build and run

```sh
make PYTHON=/path/to/cpython315/python     # writes anubis315.pyc
make check PYTHON=/path/to/cpython315/python
make bench PYTHON=/path/to/cpython315/python
```

Only the build tool needs 3.15; the generated `.pyc` has 3.15's magic number
and 3.15 opcodes and is not portable to other Python versions.

## Raw bytecode vs normal Python source

`pysrc/anubis_pure.py` is a readable, loop-based pure-Python implementation of
the same algorithms (scalar words, no 64-lane packing). `pysrc/anubis_text.py`
is the exact optimized source the bytecode was assembled from, compiled by
CPython's own compiler. `bench_compare.py` runs all three (it takes about 1.5
minutes because Argon2id is hashed once in each implementation):

```
make compare PYTHON=/path/to/cpython315/python
```

One measured run (hashes/s, best of 3 interleaved repetitions for the short
workloads):

| workload | bytecode | text-py | pure-py | bytecode vs pure | bytecode vs text |
|---|---:|---:|---:|---:|---:|
| `sha256_hash` | 1,754 | 1,757 | 1,503 | 1.17x | 1.00x |
| `sha256_solve` (64-lane, 4096 nonces) | 110,667 | 109,996 | 1,376 | **80.4x** | 1.01x |
| `fast_hash` | 3,235 | 3,057 | 2,582 | 1.25x | 1.06x |
| `meatrider_hash` | 810 | 812 | 656 | 1.24x | 1.00x |
| `hashx_hash` | 2,997 | 2,713 | 2,867 | 1.05x | 1.10x |
| `argon2id` (one hash) | 18.7 s | 18.6 s | 28.8 s | 1.54x | 0.99x |

The result to be honest about: the hand-built 3.15 bytecode is **not** faster
than CPython's own compiler on the same source - it is roughly at parity
(0.99-1.10x, within measurement noise). Its real speed advantage is the
64-lane packed SHA-256/SHA-256d, which is ~80x faster than the readable
scalar Python version. The readable Python version is closer for HashX and
Argon2id because those are already dominated by Python-level loops, and the
bytecode tier uses the same algorithm there.

## What is in here

| file | what |
|---|---|
| `asm315.py` | raw bytecode assembler (opcodes, inline-cache slots, `EXTENDED_ARG`, relative jumps, `co_code` validation through `types.CodeType`) plus a tiny compiler for the restricted source used only at build time |
| `gen_algos.py` | SHA-256 compression (scalar and 64-lane packed), fast/slow, meatrider |
| `gen_more.py` | BLAKE2b, SipHash, the HashX generator/VM, Argon2id |
| `build.py` | concatenates the generated source, assembles it, writes `anubis315.pyc` with marshal |
| `anubis315.pyc` | the deliverable: raw 3.15 bytecode, checked in; rebuild with `build.py` |
| `check.py` | vectors against `hashlib`, `tools/meatrider_ref.py`, and the C library's HashX/Argon2id |
| `bench.py` | rough hash rates |
| `bench_compare.py` | bytecode vs `pysrc/anubis_text.py` vs `pysrc/anubis_pure.py` |
| `pysrc/anubis_pure.py` | readable loop-based pure-Python implementation of all algorithms |
| `pysrc/anubis_text.py` | the generated optimized source as ordinary Python (CPython-compiled control) |
| `Makefile` | `all`, `check`, `bench`, `compare`, `clean` |

## Bytecode notes (3.15-specific)

* Instructions are two bytes; the arg is high-byte first via `EXTENDED_ARG`.
  Relative jump deltas count code units from the end of the instruction
  *including* its inline cache slots. `asm315` lays the function out to a fixed
  point so `EXTENDED_ARG` growth cannot invalidate a jump.
* Inline caches are zero-filled in the exact sizes 3.15 asks for
  (`LOAD_GLOBAL` 4, `LOAD_ATTR` 9, `BINARY_OP` 5, `CALL` 3, `RESUME` 1, …).
  The interpreter overwrites them with specialization data after the first
  executions.
* `LOAD_SMALL_INT` (0–255) and `LOAD_COMMON_CONSTANT` (`None`, `True`, `False`,
  `""`, `-1`) are used instead of constant-table loads where possible.
* 64-lane SHA-256/SHA-256d packs each 32-bit word across 64 candidates into one
  big integer with a 36-bit stride (4 guard bits so a five-term round addition
  cannot carry into the next lane). Rotations and logical shifts use per-lane
  masks; one compression hashes 64 nonces at once.
* A round writes the new `a` into the dead `h` slot and the new `e` into the
  dead `d` slot, and roles rotate at generation time, so the seven register
  copies per SHA round are gone.
* HashX's program is generated once per challenge and kept as a 512-instruction
  list; each nonce runs the SipHash counter PRF, the 512-instruction VM and the
  final SipRounds.
* Argon2id is the slow tier here: one hash is about 20 s of pure bytecode on
  this laptop (the memory fill is 38,912 BlaMka block compressions). It is
  correct and bytecode-only, not competitive with the native tier. A
  difficulty-16 challenge would not finish in a human lifetime; this tier
  exists for the same reason the Brainfuck and DNA tiers do.

MIT, like the rest of the original code here.

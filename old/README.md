# `old/` — the flixbrute Anubis solver, archived and benchmarked

This directory is a byte-for-byte snapshot of the Anubis proof-of-work solver
that shipped inside `flixbrute`, plus a harness that runs it head-to-head
against the current `libanubis_solver.so` on the same challenges.

It exists because the story in [`../EVOLUTION.md`](../EVOLUTION.md) starts
there: a C hashing loop in a small pirate tool, 0.30 s against the page's own
31 s. The question this answers is what the last ~500 commits actually bought
on the CPU, and what they bought elsewhere.

## Piret

<img src="mascot/piret.png" width="320" alt="Piret, the flixbrute mascot: a pirate budgie in a skull-and-crossbones tricorn, red bandana and eyepatch, grinning">

Piret is the mascot of the old solver: a pirate budgie in a
skull-and-crossbones tricorn, a red bandana, an eyepatch and a grin that has
seen things. The old tree did not name it; this archive does.

## Provenance

Copied unmodified on 2026-12-05 from the flixbrute tree
(`alibaba/flixbaba-dump/flixbrute/src/` on the maintainer's disk, same naming
as chapter 1 of `EVOLUTION.md`).

| file here | source | SHA-256 |
|---|---|---|
| `src/anubis.c` | `flixbrute/src/anubis.c` | `f0a65d1c35efb100b098092b652f8c3e0e732025f373c352be019f6c23d9b234` |
| `src/anubis.h` | `flixbrute/src/anubis.h` | `14830da4db858240cc703c137dcee4c74551ce5c79e5074e2dc9147b47675500` |
| `src/hashx.c` | `flixbrute/src/hashx.c` | `0eab963aa2b1dcf84ec8723c0af709cbef0ce06587958b4e55f22f172f9b10bd` |
| `src/hashx.h` | `flixbrute/src/hashx.h` | `536b0c182e0280b1fbe9b71afd67071c7030ac094f6d0cac42de45b03751952b` |
| `src/util.c` | `flixbrute/src/util.c` | `9a6abb04fb46e3403b6b443fbaf08384694f3727f84ed167f025291f3a859510` |
| `src/util.h` | `flixbrute/src/util.h` | `b4b6eb40baf71fd454d8d88bdc7442d4f34b01930cb99b2b255bd97c7c640439` |
| `src/anubis_native.c` | `flixbrute/firefox-anubis/native/anubis_native.c` | `5b58d3d50c1e118ac3095d858c2dfcae7adfed8a6469f670a3dd9cfaa6e44bcb` |
| `3rdparty/argon2/` | `flixbrute/src/argon2/` | vendored reference implementation |
| `mascot/piret.png` | `flixbrute/assets/mascot.png` | `0050d97d16dc76f8b040d57713948dfc39f516227e79387c4f2cf82061f64508` |

The flixbrute tree is not a git repository, so there is no commit to cite; the
files carry 2026-10-17 and 2026-11-09 mtimes, i.e. this is the pre-repository
solver described in chapter 1 of `EVOLUTION.md` (the repository's first commit
is `e10e626`, 2026-11-11).

Licensing: `hashx.c` is the tevador/hashx HashX port, LGPL-3.0 (stated in its
header). `3rdparty/argon2/` is the Argon2 reference code, CC0-1.0 or
Apache-2.0 (see its `LICENSE`). The flixbrute tree itself ships no `LICENSE`
file, so nothing here re-licenses that code.

The solver's only public entry point is `anubis_pass_url(request_url, body,
&difficulty)`: it parses the challenge JSON out of an HTML page, solves it with
`FB_ANUBIS_THREADS` worker threads, and returns the pass-challenge URL.
`anubis_native.c` is the 181-line Firefox native-messaging host that wrapped
that call in the extension; it is archived for completeness but is not built or
benchmarked here (the harness calls `anubis_pass_url()` directly).

### What is new in this directory

Everything except `src/` and `3rdparty/argon2/`:

- `bench_old.c` — builds the same synthetic challenge page the Firefox
  extension would hand the solver, calls `anubis_pass_url()` once per
  repetition, and re-hashes the returned nonce with the solver's own
  primitives so an invalid hit cannot be timed as a success.
- `bench_new.c` — the same measurement through the public
  `libanubis_solver.so` C API (`anubis_solve_nibbles/bits/argon2id/hashx`),
  re-verified with `anubis_verify_*`.
- `compare.py` — runs both, pinned to the P-cores, alternating rounds, and
  writes `results/old-vs-new.json`.
- `check_work_estimator.py` — measures how far `winning nonce + 1` is from the
  solver's exact candidate count; writes
  `results/work-estimator-check.json`.
- `Makefile` — mirrors flixbrute's flags: solver sources at `-O3` (no
  `-march=native`), vendored Argon2 with `-march=native` because its
  `fill_block` is ISA-sensitive.

## Build and run

```sh
make -j                 # bench_old + bench_new
taskset -c 0-7 ./compare.py
./check_work_estimator.py
```

`bench_old` links OpenSSL for SHA-256, the vendored Argon2, and pthreads;
nothing from SDL/mpv/libcurl that flixbrute itself needs.

## Method

- **Challenges**: one fixed 64-byte challenge per family (ASCII for
  `fast`, hex `randomData` for the wasm tiers), so both implementations search
  the same nonce space from 0 and stop at the first hit.
- **Difficulties**: `fast` 5 (nibbles), `sha256` 25 (bits), `hashx` 24 (bits),
  `argon2id` 5 (bits). Chosen so the old solver does 2.8–5.3 M hashes per
  solve; the winning nonce and exact work are in the JSON.
- **Threads**: 1, 4 and 8. The CPU is an i7-1260P: 4 P-cores at CPUs 0–7
  (SMT) and 8 E-cores at 8–15. Every run is `taskset -c 0-7`, so neither
  implementation can win by being scheduled onto different cores.
- **Repetitions**: 8–25 per run depending on cost, two rounds, alternating
  which implementation runs first so a thermal ramp hits both equally. Medians
  are pooled across rounds.
- **Verification**: every hit is checked. `bench_old` recomputes the digest
  with the old solver's OpenSSL/Argon2/HashX primitives; `bench_new` calls the
  library's `anubis_verify_*`. A run with one bad hit aborts the comparison.
- **CPU vs default**: the `cpu` rows push every `ANUBIS_*_MIN_WORK` threshold
  out of reach, so the new library runs its CPU kernels. The `default` rows
  leave the shipped thresholds alone; on this machine that means Vulkan for
  64-byte `fast` and `sha256`.
- **Turbo**: the final numbers were taken with Intel turbo enabled
  (`intel_pstate/no_turbo=0`, governor `powersave`, which scales up under
  load). An earlier run with boost off was discarded: single-thread `hashx`
  was 2.3× slower, so the two states are not comparable.

## Results (i7-1260P, turbo on, P-cores only)

### CPU kernels, 1 thread — work is exact

At one thread the search is 0,1,2,… until the hit, so work is `nonce+1`;
it matches the old solver's `FB_DEBUG` candidate counter exactly. Rate is
`work / wall time`.

| algorithm | work (hashes) | old ms | old hash/s | new ms | new hash/s | new/old |
|---|---|---|---|---|---|---|
| fast | 2,852,414 | 234.3 | 12.18 M | 250.5 | 11.38 M | 0.93x |
| sha256 | 4,372,065 | 318.3 | 13.74 M | 324.1 | 13.49 M | 0.98x |
| hashx | 5,313,596 | 611.0 | 8.70 M | 604.4 | 8.79 M | 1.01x |
| argon2id | 74 | 829.2 | 89 H | 894.0 | 83 H | 0.93x |

### CPU kernels, 4 and 8 threads — wall clock

With several lanes the first hit any lane finds wins, so the work is not
exactly `nonce+1`; the table therefore reports time, and the work columns for
transparency.

| algorithm | threads | old ms | new ms | new/old | old work (exact) | new work (nonce+1) |
|---|---|---|---|---|---|---|
| fast | 4 | 67.6 | 70.5 | 0.96x | 2,845,932 | 2,852,414 |
| fast | 8 | 54.8 | 72.4 | 0.76x | 2,855,280 | 2,852,414 |
| sha256 | 4 | 105.3 | 98.6 | 1.07x | 4,559,728 | 4,372,065 |
| sha256 | 8 | 79.3 | 98.5 | 0.80x | 4,355,630 | 4,372,065 |
| hashx | 4 | 170.6 | 166.9 | 1.02x | 5,312,446 | 5,313,596 |
| hashx | 8 | 163.2 | 161.1 | 1.01x | 5,304,902 | 5,313,596 |
| argon2id | 4 | 333.8 | 332.7 | 1.00x | 78 | 74 |
| argon2id | 8 | 335.1 | 342.1 | 0.98x | 84 | 74 |

### Default dispatch (GPU allowed)

| algorithm | threads | old ms | new ms | new/old | new kernel |
|---|---|---|---|---|---|
| fast | 1 | 257.4 | 47.0 | **5.48x** | Vulkan¹ |
| fast | 4 | 74.9 | 45.7 | 1.64x | Vulkan¹ |
| fast | 8 | 61.6 | 46.7 | 1.32x | Vulkan¹ |
| sha256 | 1 | 353.7 | 96.7 | **3.66x** | vulkan |
| sha256 | 4 | 111.7 | 103.3 | 1.08x | vulkan |
| sha256 | 8 | 92.5 | 110.1 | 0.84x | vulkan |

¹ The `fast` (nibbles) Vulkan path never calls `note_kernel("vulkan")`, so the
library reports `cpu` even when the GPU answered. The t=1 timing (47 ms versus
~250 ms for the CPU kernel) identifies it; see “Found while benchmarking”.

## What the numbers say

- **On the CPU, the engine is at parity with the October solver.** Single
  thread: 0.93x–1.01x. This is not surprising: the old `fast`/`sha256` loops
  already used a folded midstate and OpenSSL's SHA-NI path, and the old
  `hashx.c` is the same tevador port the current library carries. What changed
  since is breadth, not raw CPU SHA-256.
- **At 8 threads the new CPU path is not better, and for `fast`/`sha256` it is
  20–24% slower.** With 4 physical P-cores and SMT, both saturate; the old
  solver's scheduler-placed threads edge out the library's pinned ones. `hashx`
  and `argon2id` are level.
- **The real win is dispatch.** When the shipped default puts `fast`/`sha256`
  on the Intel iGPU through Vulkan, it is 3.7–5.5× faster at one thread. That
  advantage shrinks as the CPU scales and disappears at 8 threads for `sha256`
  (0.84x): a fixed-throughput GPU against 8 CPU threads.
- So the ~500 commits bought verification, GPU/TPU/PTX backends, HashX JIT,
  bindings and services — not a faster scalar SHA-256 loop. On this machine,
  and for these four tiers, that is the honest comparison.

## Found while benchmarking

1. **`anubis_solve_nibbles()` GPU hits are mislabelled.** The SHA-256 Vulkan
   path calls `note_kernel("vulkan")`; the nibbles Vulkan path does not, so
   `anubis_active_kernel()` returns `"cpu"` after a GPU hit. Timing exposes it:
   a 2.85 M-hash `fast` solve takes ~47 ms with the default threshold and
   ~250 ms when `ANUBIS_VULKAN_MIN_WORK` is pushed out of reach, same work,
   same result. (Not fixed here — this directory only measures.)
2. **`winning nonce + 1` is not exact work multithreaded.** It is exact at one
   thread, but lanes stop when any lane hits. Measured against the old solver's
   `FB_DEBUG` counter (15 reps each): t=1 0.0%; t=4 worst −12.0%, median −0.3%;
   t=8 worst −8.6%, median +0.3%. The multithread table therefore uses wall
   clock, and this is why the first version of this harness (which divided
   `nonce+1` by time everywhere) was wrong. See
   `results/work-estimator-check.json`.
3. **A fixed challenge is not “difficulty work”.** The `fast` challenge's first
   `d=5` solution is at nonce 2,852,413 (2.85 M hashes), not the naive 16^5 =
   1.05 M; `sha256 d=25` hits at 4.37 M, not 33.5 M. Any rate that divides
   16^d or 2^d by the solve time overstates the hardware by the same factor.

## Reproducing / caveats

- GPU results are this machine's Intel Iris Xe via Vulkan. A discrete GPU or
  the PTX/CUDA path would move the `default` rows, not the `cpu` rows.
- Boost state dominates single-thread results (2.3× on `hashx` here); record it
  with the numbers.
- `results/old-vs-new.json` keeps per-run medians, per-repetition
  `[wall_ms, nonce]` samples for the new solver, and the exact candidate counts
  for the old solver, so every row above can be recomputed.

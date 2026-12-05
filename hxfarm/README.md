# hxfarm — 512 HashX cores, one challenge each, behind one router

`hwfarm/` is the SHA-256 farm: 1024 cores where the hash is a fixed datapath, so
every core is 64 pipeline stages with a nonce counter in front. HashX has no such
datapath, and this tree makes that concrete rather than assuming otherwise.

## Why a HashX core cannot be "dumb"

A challenge *generates a program*. `hashx_init()` derives a seed from the
challenge bytes, `hashx_export()` hands you up to 512 instructions over eight
64-bit registers, and `hashx_program_execute()` runs them. The program is
different for every challenge.

So there is nothing like `sha256_round` to replicate. A core has to be a small
machine:

```
   program store (8 KiB, 512 x 128)  <- the router loads it, 8 instr/cycle
              |
              v
   anubis_hashx_solve  (beyond/rtl/hashx/)
       SipHash-2-4 PRF -> interpreter -> finalisation -> count leading zeros
              |
              v
   done / hit / nonce / tag / tries
```

And it is serial: one instruction per clock, ~571 cycles per hash (10 PRF + 512
program + finalise + the search loop). Nothing pipelines across nonces, because
each instruction depends on the register file the previous one wrote. The only
lever is more cores — which is what this chip is.

## Architecture

```
 job stream (416b)  ->  +------------------------------------------+
                        | router                                   |
 program beats      ->  |  pop descriptor, pick lowest free core,  |
 (1024b = 8 instr)      |  stream the program in, pulse start,     |
                        |  remember job_id                         |
                        |                                          |
                        |  when a core finishes: push              |
                        |  {job_id, nonce, tag, tries, lz, status} |
                        +------------------------------------------+
                              |            |            |
                        +-----------+  +-----------+  ...  +------------+
                        | hx_core 0 |  | hx_core 1 |       | hx_core 511|
                        | 8 KiB ROM |  | 8 KiB ROM |       | 8 KiB ROM  |
                        +-----------+  +-----------+       +------------+
                              |            |                     |
                              +------------+---------------------+
                                           v
                                   result stream (400b)
```

The router is deliberately the only shared logic: 512 simple cores, one thing
that knows about jobs. It does four things — dispatch, program load, result
collection, and freeing the core — and nothing on the hash path.

Two streams feed it. Jobs are dispatched in order, so the program beats for the
job currently being loaded are always at the head of the program queue; that is
why there is no per-job buffering and no DMA: the host pushes a descriptor, then
that job's beats (64 beats for a 512-instruction program, 64 bytes each), then
the next descriptor.

**The four bugs this design found, in order.** The descriptor fields must be
registered in the router before the pop, because popping moves the FIFO head and
the cores sample the bus later. The keys must be registered *per core* at start,
because `hashx_top` re-samples its `keys` port on every nonce — a shared bus
hands a running core the next job's keys one hash in. Instruction words must be
packed as four 32-bit fields (op at the top), not four 64-bit ones. And
`anubis_hashx_solve` holds `done` until the next start, so a core needs a
one-shot latch or the router sees the same result twice.

## Throughput arithmetic

One core is one hash per ~571 cycles. The farm is cores × that.

| cores | clock | hashes/s | note |
|---:|---:|---:|---|
| 512 | 200 MHz | 179 M | a modest FPGA clock |
| 512 | 250 MHz | 224 M | the same rate `beyond/` quotes for 128 lanes at 1 GHz |
| 512 | 500 MHz | 448 M | |
| 512 | 1 GHz | 897 M | ASIC territory |

For scale, `beyond/` measures 128 lanes at 1 GHz at 224 M h/s, and a 2× Tesla T4
pair at 108.5 M h/s. 512 cores at 250 MHz is therefore about two T4 pairs, and at
1 GHz it is ~8×. HashX is ALU-and-register work with a data-dependent branch, so
unlike Argon2id there is no memory wall to win — but also no 40× like Argon2id,
because a GPU is a decent interpreter too.

## What it costs in silicon

Per core, Yosys (`make area`, `synth -flatten`, generic library):

```
anubis_hashx_solve   61,047 cells   interpreter, PRF, finalisation  (~3,960 flops)
hx_prog_ram         131,555 cells   the 8 KiB store if it is built from
                                    flops + muxes: 65,536 flops, 65,408 muxes
```

At ~2.5 generic cells per LUT6, a core's logic is **~24k LUTs**, and the store is
65,536 bits — **two BRAM36s** in a real flow. (Synthesised as one flat module the
core reports 105,687 cells, because that flow flattens part of the store into
logic; the split above is the way a real flow would build it — BRAM for storage,
LUTs for logic.) So:

* **FPGA**: ~24k LUTs and 2 BRAM36 per core. A large UltraScale+ (1.7M LUTs,
  2,688 BRAM36) holds ~50 cores at 70% utilisation, so 512 cores is about
  **10–12 large devices**. The program memory is not the constraint (1,024
  BRAM36s is inside one device's budget); the logic is.
* **ASIC**: ~31M logic cells and 4 MiB of SRAM. That is a real die, and at 1 GHz
  one lane per core already gives 897 MH/s with no extra parallelism.

The 512-core configuration is a target, not a single-FPGA claim. `N_CORES` is a
parameter, so a board can carry 8 or 16 cores today.

## Power

Analytical, like `hwfarm/`: no silicon and no vendor power tool here. The anchors
are the measured cell counts and published fabric efficiency.

| build | one core | 512 cores | per hash |
|---|---:|---:|---:|
| FPGA, 250 MHz (~10–12 devices) | ~2.5 W | **~1.2 kW** | ~5 µJ |
| ASIC, 1 GHz | ~25–40 mW | **~15–20 W** | ~20 nJ |

The FPGA row is ~24k LUTs at ~0.15 mW/LUT, scaled from the 375 MHz figure to
250 MHz; the ASIC row is ~0.5–1 mW per 1k cells. The per-hash numbers are
deliberately unflattering: a 2× T4 pair does 1.3 µJ per hash, so the FPGA farm is
~4× *worse* per joule and the same logic as a die is ~60× better. HashX is not a
place where custom silicon wins by orders of magnitude — the interpreter is
shifter/xor work that a GPU does well, which is why `beyond/` quotes only 1.7×
for 100 engines over the T4 pair.

## Host contract

A job is a 416-bit descriptor followed by `ceil(ninstr/8)` program beats
(layout in `rtl/hxfarm_defs.vh`):

| field | meaning |
|---|---|
| `job_id` | echoed in the result |
| `nonce_base` | first nonce the core tries (64-bit) |
| `max_tries` | attempts before the core reports exhausted |
| `difficulty` | leading zero **bits** of the 32-byte tag |
| `ninstr` | 1..512 instructions |
| `keys` | the four SipHash key words from `hashx_export` |

Each program beat is eight instructions, 16 bytes each, packed
`{op, dst, src, imm32}` with the opcode at the top — exactly what `hashx_exec`'s
port expects. A result is `{job_id, nonce, tag, tries, lz, status}` where
`status=1` means a hit. The host must send a descriptor whose `ninstr` matches
the beats that follow, and a range that actually contains a solution if it wants
a hit.

## Running it

```bash
make vectors                     # tb/vec_hxfarm.hex from the C reference (512 cases)
make sim                         # Icarus: 2 cores x 3 challenges
make sim SIM_CORES=4 SIM_JOBS=9  # more of both, still Icarus
make vsim SIM_CORES=64 VSIM_JOBS=64 VJOBS=4   # Verilator, ~3 min build, seconds per run
make vsim SIM_CORES=128 VSIM_JOBS=128 VJOBS=2 # the largest run a 16 GB host builds
make vsim SIM_CORES=512 VSIM_JOBS=512 VJOBS=8 VSPLIT=8000  # 62 GB host
make area                        # Yosys cells for one core
```

The vectors are generated, not committed: 512 cases is ~18 MB of hex, and
`tools/gen_vectors.c` rebuilds it from `src/hashx/hashx.c` in under a second. For
each case it exports the program and keys, walks the same nonce sequence the
hardware walks, and records the first digest with `difficulty` leading zero bits
— so a pass means the RTL agreed with the C reference on the answer *and* on all
32 bytes of the digest.

Verilator's build cost grows with `N_CORES`: 64 cores is ~3 minutes, 128 is ~4,
and **256 and 512 do not build on a 16 GB host** — a single translation unit's
`cc1plus` is killed partway through. On a 62 GB / 56-thread host, 512 cores
builds with `VJOBS=8 VSPLIT=8000` in **15m35s** (87 CPU-minutes), and the
512/512 run takes seconds once built. The RTL and the parameter are identical at
any `N_CORES`; only the C++ build gets expensive.

## Verification status

| check | result |
|---|---|
| 1 core, 1 challenge, exact tag at nonce 0 | pass |
| 2 cores, 3 challenges incl. an exhausted range (Icarus) | pass |
| 4 cores, 9 challenges incl. a 64-bit nonce base (Icarus) | pass |
| 4 cores, 9 challenges (Verilator, 305,861 cycles) | pass |
| 64 cores, 64 challenges (Verilator, 323,137 cycles) | pass |
| 128 cores, 128 challenges (Verilator, 323,137 cycles) | pass |
| **512 cores, 512 challenges (Verilator, 323,137 cycles)** | **pass** |
| 256 cores | parameterised; same RTL, build not rerun |

Every check compares the full 32-byte tag against `src/hashx/hashx.c`, not just
the nonce, and asserts that a range with no solution comes back `status=0`
instead of inventing a hit. Icarus and Verilator report the same cycle count for
the same configuration (305,861 for 4×9), which is a useful cross-check that
neither harness is fudging the clock.

## Not in this tree

PCIe/AXI, DMA, a Linux driver, timing constraints, and the host-side program
export (the host calls `hashx_export` from the C library; this tree only stages
it as vectors). No branch speculation and no multi-lane warps: one nonce stream
per core, which is what HashX's serial interpreter makes natural. A malformed
descriptor with `ninstr` above 512 is not rejected — it would wrap the load
address, so the host must respect the range.

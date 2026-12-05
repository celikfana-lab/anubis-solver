# hwfarm — 1024 independent solver cores, four protocols

`hwfarm/` is the high-throughput counterpart to `beyond/`. Where `beyond/` is
one challenge solved one hash at a time, this is a farm: a queue of challenges
goes in, every core takes one challenge, and each core searches its own nonce
range with a fully pipelined SHA-256 datapath that accepts **one candidate per
clock, per lane**.

```
target: 1024 cores x 1.5 GH/s = 1.54 TH/s aggregate,
        with 1024 different Anubis challenges in flight at once.
```

## The protocol, as actually implemented

Taken from the real implementation, not from guesswork:

| fact | source |
|---|---|
| `response = hex(sha256(bytes(randomData) \|\| bytes(nonce_string)))` | `lib/challenge/proofofwork/proofofwork.go` |
| the server hashes the **raw nonce string** (`h.Write([]byte(nonceStr))`) | same file |
| `strconv.Atoi(nonceStr)` is only a format check | same file |
| a hit is `response` starting with `difficulty` `'0'` **characters** (nibbles) | same file (`strings.HasPrefix(...)`) |
| the browser client does `sha256(data + nonce)` on strings | `web/js/worker/sha256.ts` |

The second row is the important one for hardware. Because the digest is taken
over the nonce **string**, a zero-padded fixed-width nonce is valid: `"00003603"`
is accepted, hashed as ten ASCII bytes, and `strconv.Atoi` parses it happily.
That is what makes a fixed message layout — and therefore a one-block-per-clock
datapath — possible. The browser happens to use unpadded decimals; the server
does not care.

`difficulty` is in nibbles, so 4 means a 16-bit proof (~65k hashes expected),
not a 4-bit proof.

### The four protocols

Every core can run any of these; the job's 2-bit `mode` selects one. The
pipeline is unchanged — only the nonce encoding and the hit test differ.

| mode | message | nonce | hit |
|---|---|---|---|
| `anubis` | `challenge_ascii \|\| decimal` | zero-padded decimal, 4-bit digits | `difficulty` leading zero **nibbles** |
| `crowdsec` | `salt_ascii \|\| base36` | zero-padded base36, 5 × 6-bit digits | `difficulty` leading zero **bits** |
| `goaway` | `challenge_bytes \|\| nonce` | raw 8-byte little-endian | `difficulty` leading zero **bits** |
| `mcaptcha` | `salt \|\| u64_le(len) \|\| string \|\| decimal` | canonical decimal band, 4-bit digits | digest[0..16] as big-endian u128 >= `target` |

Notes:

- **Base36 digits need 6 bits** (0..35), not a nibble. The base36 counter is
  five 6-bit digits, 36^5-1 = 60,466,175, which covers the AppSec gate's
  18/20/22-bit levels with room to spare. Decimal stays 8 × 4-bit digits.
- Anubis and CrowdSec hash the nonce **string as submitted**, so zero padding
  is legal. mCaptcha hashes the canonical decimal (`nonce.to_string()`), so the
  host uses a band starting at 10^(w-1); every value in the band has exactly
  `w` digits and no leading zero.
- go-away's nonce is the raw 8 bytes, not text. The lane byte-reverses the
  counter into the tail.
- Each core runs one job at a time, and a core can switch modes from job to
  job. Nothing is wired per protocol.

## Architecture

```
 job queue (AXI4-Stream-ish)
        |
        v
 +-----------------+     one challenge per core, 1024 in flight
 |   dispatcher    |---------------------------------------------+
 | lowest free     |                                             |
 +-----------------+                                             v
        ^                              +-------------------------------+
        |                              | solver_core #0                |
        |                              |  pow_lane 0 .. LANES-1        |
        |                              |   each: 64-stage SHA-256 pipe |
        |                              +-------------------------------+
        |                                             ...
        |                              +-------------------------------+
        |                              | solver_core #1023             |
        |                              +-------------------------------+
        |                                             |
        +----------- result queue <-------------------+
             (job id, nonce, digest, status)
```

Per lane, the variable part of the message is only the decimal nonce text, so:

* the host supplies the SHA-256 **midstate** after every complete 64-byte block,
  and the **tail block** with the nonce bytes zeroed;
* the lane renders its BCD counter to ASCII, ORs it into the tail, and feeds the
  pipelined compressor once per clock;
* a 64-deep shadow register carries the nonce so an arriving digest is paired
  with the candidate that produced it;
* `difficulty` nibbles of the digest's **most significant** end are tested with
  a shift-generated mask.

The nonce counter is packed BCD (one decimal digit per nibble), so incrementing
it is a decimal carry chain and the ASCII bytes are a constant-offset read —
no binary→decimal conversion on the critical path. Lane `k` of a core walks
`base+k, base+k+LANES, ...`, so a core's lanes cover a contiguous range with no
overlap; the core reports the first hit, or that the range was exhausted.

### Files

| file | role |
|---|---|
| `rtl/sha256_round.v` | one pipeline stage: message-schedule window + round |
| `rtl/sha256_pipe.v` | 64 stages, 1 block/clock, latency 64; per-word final add |
| `rtl/bcd_add.v` | decimal +constant on the nonce counter |
| `rtl/pow_lane.v` | one search lane (counter, ASCII render, hit test) |
| `rtl/solver_core.v` | `LANES` lanes + control + result latch, one challenge |
| `rtl/fifo_sync.v` | first-word-fall-through queue |
| `rtl/anubis_farm.v` | N cores, job queue, dispatcher, result queue |
| `tb/` | known-answer, BCD, and end-to-end multi-challenge benches |
| `tools/gen_vectors.py` | reference vectors (independently computes midstate, nonce, digest) |
| `tools/mkjob.py` | host-side helper: challenge -> job descriptor |

## Throughput arithmetic

One lane is one hash per clock. A core is `LANES` lanes.

| lanes/core | clock | per core | cores | aggregate |
|---|---|---|---|---|
| 4 | 375 MHz | 1.50 GH/s | 1024 | 1.54 TH/s |
| 5 | 300 MHz | 1.50 GH/s | 1024 | 1.54 TH/s |
| 6 | 250 MHz | 1.50 GH/s | 1024 | 1.54 TH/s |
| 8 | 200 MHz | 1.60 GH/s | 1024 | 1.64 TH/s |

`LANES` is a parameter; pick the point that meets timing on your part. The
first row minimises area at the cost of the toughest clock.

### What it costs in silicon

The datapath is 64 unrolled rounds, each holding 256 bits of working state and
a 512-bit schedule window: 768 flops per stage, so **49,152 flops per lane**
(`HOLD_MID=1` saves another 16k by not carrying the midstate). Yosys
(`make area`, `synth` + ABC, generic library) reports for one lane:

```
$_DFFE_PP_   49152     datapath flops
$_SDFF_PN0_     64     valid pipeline
total cells 193820     ~144k combinational gates for the 64 rounds
```

So one 4-lane core is ~197k flops / ~775k gates, and 1024 of them is ~202M
flops / ~794M gates.

That is the honest constraint on "1024 cores":

* **one large FPGA** holds on the order of a few cores, not 1024. At ~40k
  LUTs and ~200k flops per 4-lane core, a 1024-core build is roughly 100+
  large devices. The RTL is parameterised so you can put 1–16 cores on a board
  today and scale out; the 1024-core number is a farm target, not a single-die
  FPGA claim.
* **an ASIC** is the natural home for the full configuration, and there the
  operating point changes: at ~1.5 GHz one lane per core already gives
  1.5 GH/s, so 1024 cores is 1024 lanes — roughly a quarter of the flops of
  the 4-lane FPGA point.

Neither number is measured here; there is no vendor tool or silicon in this
tree. The flop counts are exact, the clocks are design targets, and you should
close timing before quoting a rate.

### Power

There is no silicon and no vendor power tool in this tree, so this is an
analytical estimate anchored on published efficiency, not a measurement. The
inputs that *are* measured are the flop and cell counts above.

**FPGA.** A large UltraScale+ part is ~1.7M LUTs / 3.5M flops at ~300 W, and
the lane is LUT-bound at roughly 60k LUT-equivalents. That puts about 25 lanes
on the largest device and about **10-12 W per lane** at 375 MHz (a fully
utilised fabric burns ~0.15-0.2 mW per LUT). So:

| | power |
|---|---|
| one lane (375 MHz) | ~10-12 W |
| one 4-lane core (1.5 GH/s) | ~40-50 W |
| 1024 cores (4096 lanes, ~150 devices) | **~45-55 kW** |

That is ~30 nJ per hash, or ~30 kJ per TH/s.

**ASIC.** A modern Bitcoin SHA-256 ASIC is ~20 J/TH for double SHA-256, i.e.
~10 pJ per compression. This RTL is not as compact as a purpose-built round
(49k flops per pipeline vs roughly 10-20k gates), so allow 3-6x: maybe
30-60 pJ per compression, and at 1.5 GHz one lane per core already meets
1.5 GH/s. Then:

| | power |
|---|---|
| one core (1 lane at 1.5 GHz) | ~45-90 mW |
| 1024 cores (1.54 TH/s) | **~50-100 W** |

The point of the table is the ratio: the same RTL is roughly a thousand times
more energy-efficient as an ASIC than as an FPGA farm, which is why the
1024-core number only makes sense as a die.

### Is 1.54 TH/s useful for Anubis?

No. At difficulty 4 a challenge needs ~65k hashes on average; one 1.5 GH/s core
solves it in about 44 µs, and a single core clears the whole 1024-challenge
queue in under 50 ms. This design is a throughput flex and a benchmark, not a
requirement. It becomes relevant only for deliberately hard difficulties or for
sustained multi-tenant load.

## Host contract

A job (1024-bit descriptor, `rtl/farm_defs.vh`) carries:

| field | meaning |
|---|---|
| `job_id` | echoed back in the result |
| `midstate` | chaining value after all complete 64-byte blocks |
| `tail` | the final 64-byte block, nonce bytes **zeroed** |
| `difficulty` | Anubis nibbles, or CrowdSec/go-away bits, 0..64 |
| `nonce_off` | byte offset of the nonce field in `tail` |
| `nonce_digits` | fixed field width, 1..8 |
| `bcd_base` | starting nonce, packed in the mode's radix (base36 is 6-bit digits) |
| `max_iters` | attempts per lane before giving up |
| `mode` | 0 Anubis, 1 CrowdSec, 2 go-away, 3 mCaptcha |
| `target` | mCaptcha u128 threshold, big-endian |

Requirements the host must satisfy:

1. **Fixed-width nonce field.** Anubis/CrowdSec may zero-pad. mCaptcha uses a
   canonical band (`10^(w-1)..10^w-1`) so the fixed width has no leading zero.
2. **One tail block.** `len(prefix) + nonce_len` must leave the final block
   with at most 55 data bytes so the padding fits. Move every complete 64-byte
   block into the midstate.
3. `nonce_off + nonce_len <= 64`.
4. `difficulty <= 64` for modes 0–2; mode 3 uses `target` instead.
5. The searched range must actually contain a solution.

`tools/mkjob.py` builds the descriptor for all four modes and checks 1–3.

A result is `{job_id, nonce, digest, iters, lane, status, mode}`; `status=1`
means found, `0` means the range was exhausted. The host renders the nonce:
zero-padded decimal/base36 for the text modes, or the integer/LE-token for
go-away. `nonce` is the packed digit image for text modes; base36 digits are
6 bits each.

## Running it

```bash
make vectors        # regenerate tb/vec_jobs.{vh,txt} (python3, stdlib only)
make sim            # Icarus: all three testbenches, 1 core x 1 lane
make vsim           # Verilator: the same farm, ~100x faster
make vsim SIM_CORES=32 SIM_LANES=2 VJOBS=4   # 64 lanes, 64 challenges
make area           # Yosys flop/gate count for one lane

python3 tools/mkjob.py --mode anubis   --challenge <text> --digits 8 --difficulty 5
python3 tools/mkjob.py --mode crowdsec --salt <32-hex>   --digits 5 --difficulty 12
python3 tools/mkjob.py --mode goaway   --challenge-hex <64-hex> --difficulty 12
python3 tools/mkjob.py --mode mcaptcha --salt <salt> --string <s> --factor 200
```

Icarus is fine for the small unit benches, but it crawls on the farm: one
4-core x 2-lane run is ~6 minutes of wall time for ~3 k cycles. Verilator
compiles the RTL to C++ and runs it roughly 100x faster (Verilator's own
single-thread figure; up to 1000x with its multithreaded model), so a
multi-core farm with dozens of simultaneous challenges finishes in seconds.
Use `vsim` for anything bigger than a single core. Verilator's own build is
memory-hungry at large core counts: `VJOBS=4` keeps it inside a 16 GB host,
where the default `VJOBS=0` (all threads) runs out of RAM around 64 cores. The `--cc --exe` path used
here is the documented wrapper mode; Verilator's `--binary` mode generates the
main automatically and would also work with the plain Verilog testbench.

1024 cores x 4 lanes is 262,144 pipeline stages; that is a different order of
simulation problem and is not attempted here. The parameterisation is the
point, and the logic is the same at 64 cores as at 1024. The largest run in
this tree is 64 cores x 2 lanes (128 lanes) on a 62 GB / 56-thread host.

## Verification status

| check | result |
|---|---|
| `tb_sha256_pipe` — `""`, `"abc"`, 3 back-to-back blocks at 1/clock | pass |
| `tb_bcd` — decimal carries, wraparound, lane stride | pass |
| `tb_anubis_farm` — all four protocols on independent cores, plus an exhausted range | pass |
| nonce field at offset 0 and 32, 6- and 8-digit fields | pass |
| Anubis (decimal), CrowdSec (base36), go-away (LE64), mCaptcha (u128 target) | pass |
| 1 core x 1 lane, all seven protocol jobs (Icarus) | pass |
| 4 cores x 2 lanes, all four modes in flight concurrently (Icarus) | pass |
| 4 cores x 2 lanes, 67 jobs (Verilator) | pass |
| 32 cores x 2 lanes, 67 jobs, 8512 cycles (Verilator) | pass |
| 64 cores x 2 lanes, 67 jobs, 8512 cycles (Verilator, 56-thread server) | pass |

The farm bench asserts the full digest byte-for-byte against an independent
Python SHA-256, asserts the exact first valid nonce, and asserts that a range
with no solution reports `status=0` instead of inventing a hit. So a pass means
the hardware solved the challenge rather than found a plausible-looking nonce.

## Not in this tree

Production integration: PCIe/AXI BAR, DMA, a Linux driver, timing constraints
and closure, and any vendor-specific memory or clocking. Those belong with the
board, not with the algorithm.

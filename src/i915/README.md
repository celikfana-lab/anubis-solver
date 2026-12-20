# Raw i915 (Intel gen12lp)

`i915_raw.c` runs SHA-256 and HashX PoW on an Intel Xe-LP GPU through the i915
GEM uAPI alone. No Mesa, libdrm, OpenCL, Level Zero, Vulkan or IGC runtime is
involved: the gen12lp kernels are hand-written Intel GEN assembly in
`sha256_pow_sha.asm` (mode 1, raw 4-byte nonce), `sha256_pow_fast.asm`
(mode 0, decimal nonce) and `hashx_pow.asm` (SIMD16 HashX interpreter).
HashX also has a program-specialized runtime JIT built from the preassembled
units in `hashx_jit_templates.h`. `tools/gen_i915_asm.py` emits the three
kernels, calls `tools/gen_i915_hashx_jit.py` for the JIT units, and assembles
everything with Intel IGA into the two checked-in headers. Normal builds need
only `drm/i915_drm.h`; only `make i915-kernel` needs `iga64` (for example from
`libigc2-tools`).

The kernels target the Xe-LP / gen12lp ISA (Tiger Lake, DG1, Alder Lake-P):
96 EU, 7 threads/EU, SIMD16, 128 GRFs of 32 bytes, 96 bytes of per-thread
local-id data. The development machine is an Alder Lake-P Iris Xe GT2
(PCI `8086:46a6`).

## SHA-256 kernels

All three kernels launch one hardware thread per 16 candidate nonces (SIMD16) and
16 hardware threads per workgroup, so one workgroup scans 256 nonces. The host
computes the fixed part of the SHA-256 block and the leading-zero masks, and
the kernel does the nonce-dependent tail, SHA-256 compression, hit test and
result store:

* **mode 1 (`sha256_pow_sha.asm`)**: the tail is the 4-byte nonce (little
  endian if `use_le`, otherwise big endian), `0x80`, zero padding and the
  64-bit bit length. One word of `use_le` selection is done with a predicate
  and a byte swap of the nonce.
* **mode 0 (`sha256_pow_fast.asm`)**: the tail is the decimal nonce. The
  kernel splits the 32-bit nonce at `10^4` (magic `0xd1b71759` on `x >> 4`)
  and runs two parallel division-by-10 chains (4 low digits and 6 high
  digits); the digits are packed into three big-endian words, shifted left by
  `10 - dlen` bytes, and placed at `pre_len`.

The 96-bit tail is placed into the 16-word message block with a0 indirect
dword writes: `W[q]` is ORed with the shifted word, `W[q+1..q+3]` are
overwritten, and `W[14]=0`, `W[15]=(prefix_len + dlen) * 8`. Rounds 0..47 run
as a three-iteration 16-round loop, loading 16 K constants per iteration from
the parameter surface (`p+224`); rounds 48..63 are unrolled with K immediates.
The four independent rotation/shift chains of each round (S1, S0, s0, s1) are
issued first and interleaved with `ch`/`maj`/the adds so the in-order EU has
independent work between dependent operations.

The hit test is a branchless vector test: `bad = OR_i(out_i & masks[i])`, plus
one if `gid >= chunk`; a lane hits when `bad == 0`. If any lane hits, one
`.any16h` scalar A64 atomic increments `res->count` per thread and returns the
slot. The nonce and the two 4-word hash halves are written with untyped surface
writes (`x` and `xyzw` descriptors), which handle all 16 SIMD lanes. The host
reads slot 0 and verifies the full digest in the core solver.

## HashX kernel

`hashx_pow.asm` is a SIMD16 interpreter for the HashX program exported by
`hashx_export()`. The host puts the hash keys, difficulty masks, base nonce and
chunk count in the first 96 bytes of the data BO and copies the program
(16 bytes per instruction, at most 512 instructions) to data+0x2000. The
eight 64-bit HashX registers live in GRF `r64..r95` and are addressed through
`a0`; opcodes 0..10 (MUL_R, SMULH_R, UMULH_R, SUB_R, XOR_R, ADD_RS, ROR_C,
ADD_C, XOR_C, TARGET, BRANCH) are decoded from the 16-byte instruction stream.
The kernel performs the SipHash24 register expansion, executes the generated
program, performs the finalization additions and two SipRounds, then applies
the same leading-zero test, atomic slot claim and slot-cap-8 result store as
the SHA kernels.

HashX programs have 16 blocks with a TARGET at `1 + 32k` and a BRANCH at
`17 + 32k`; the replay segment `2 + 32k .. 16 + 32k` contains only arithmetic
opcodes. The interpreter keeps per-lane `BE` (branch-enable) and `ACTIVE`
vectors. When a branch is taken by any lanes, it replays the segment for those
lanes by setting `ACTIVE = TAKEN` and stores the results through predicated
`a0` writes. The replay is entered whenever the segment is non-empty, even if
`TAKEN` is zero: with `ACTIVE = 0` every write is predicated off, so a
zero-taken replay is a no-op. A scalar `.any16h` gate on `TAKEN` was observed
to drop a single taken lane after earlier replays on gen12lp, so the kernel
does not rely on one. TARGET and BRANCH opcodes are additionally ignored while
`MODE == 1` (inside a replay), which keeps a malformed program from nesting
replays.

The host API is `anubis_i915_hashx_solve()`, opt-in via
`ANUBIS_I915_HASHX=1` (or `anubis_set_preferred_backend("hashx", "i915")`).
`ANUBIS_I915_HASHX_CHUNK` sets the nonces per dispatch (default 4,194,304),
clamped to 1024..67,108,864. The core re-verifies every hit with
`anubis_verify_hashx`. The JIT is used by default when the raw i915 HashX path
is selected; `ANUBIS_I915_HASHX_JIT=0` selects the interpreter. On the Iris Xe
the JIT is ~2.7x the interpreter but still slower than the CPU for HashX, so
the whole raw-i915 HashX path remains opt-in; see the benchmark below.

## HashX JIT

For a challenge the exported 512-instruction HashX program is fixed, so
`anubis_i915_hashx_solve()` compiles it into a straight-line gen12lp kernel by
default. This is a template JIT, not a runtime assembler: at build time
`tools/gen_i915_hashx_jit.py` asks IGA for one complete unit per `(opcode,
dst, src, main/replay)` and embeds the bytes in `hashx_jit_templates.h`. At
solve time the C code concatenates:

* the static prologue and SipHash expansion, then the `BE=1, RESULT=0`
  initialization;
* for every arithmetic instruction a unit containing its optional immediate
  move, the arithmetic, the wide-multiply `RESULT` update and the stores to
  the HashX registers in GRF `r64..r95`;
* the branch bookkeeping unit (`TAKEN`, `BE`, `RESULT` test and `f1.0`), and
  for a taken segment a second predicated copy of the segment instructions;
* the static finalization, hit test and result stores.

The eight 64-bit HashX registers stay in `r64..r95` for the whole program, so
the JIT body has no opcode dispatch, no loop and no `a0`-relative register
file access. A branch replay is emitted as a predicated copy of the segment
`target+1 .. branch-1` reading the **current** MR state: a taken branch runs
the segment a second time on top of the first pass for the taken lanes. It
does not restore the block's pre-state. Only the `RESULT`/destination stores
of the replay unit are predicated on `f1.0`; the arithmetic and scratch
writes run for all lanes and the predicate keeps non-taken lanes unchanged.

Gen12 has no register scoreboard, so dependencies have to be explicit. IGA's
`-Xauto-deps` annotates every dependency inside a unit. The only dependency a
unit cannot see is the previous unit's last store (or the branch predicate),
so the generator normalizes the first instruction's SWSB `RegDist`: 1 for
opcodes 0..4, whose first instruction consumes MR, and 0 for opcodes 5..8 and
the branch unit, which start with a self-contained vector immediate move.
The branch unit's `and` gets an internal dependency on that move, which is
newer than `RESULT`/`BE`. A constant larger `RegDist` such as `@7` is wrong:
`RegDist` is the distance to the most recent producer, so waiting for an older
instruction does not protect an immediate producer.

The compiler copies the kernel to IOB+0x40000 (the IOB object is 2 MiB; the
JIT region is 1.75 MiB) and caches it under an FNV signature of the keys and
program. On the first dispatch after an upload the batch emits an extra
`PIPE_CONTROL` with instruction-cache invalidate (`0x00100802`: gen12 CS
stall, scoreboard stall and instruction-cache invalidate). A program with
unsupported control flow (a branch before a target, or a replay segment that
contains TARGET/BRANCH) or code that does not fit falls back to the
interpreter. Compilation itself is host-side template concatenation and needs
no IGA at run time.

## Register and parameter ABI

For SHA-256 the parameter block lives at data offset 0 and is 480 bytes. BTI 0
now covers the full 64 KiB data BO (the HashX program lives at data+0x2000), so
the first 512 bytes remain the SHA parameter area:

| offset | field |
|---:|---|
| 0..31 | `mid[8]`, SHA-256 state after the full prefix blocks |
| 32 | `prefix_len` |
| 36 | `mode` |
| 40 | `use_le` (mode 1) |
| 44 | `difficulty` |
| 48 | `check_bits` |
| 52 | `base_nonce` |
| 56 | `chunk` |
| 60 | `pre_len` |
| 64..127 | `pre[64]` (legacy layout, kept for alignment) |
| 128..191 | `w_fixed[16]`, fixed big-endian prefix words |
| 192..223 | `masks[8]`, digest masks for the leading-zero test |
| 224..479 | `K[64]`, SHA-256 round constants |

For HashX the first 96 bytes of the data BO are:

| offset | field |
|---:|---|
| 0 | `code_size` (instruction count) |
| 4 | `difficulty` (informational) |
| 8 | `base_nonce` |
| 12 | `count` (lanes with `gid >= count` are masked off) |
| 16..47 | `keys[8]`: `k0_lo, k0_hi, ..., k3_lo, k3_hi` |
| 48..79 | `masks[8]`, leading-zero digest masks |

The HashX program is at data+0x2000 (`code_size * 16` bytes, maximum 8 KiB).

The result block is at data+`0x400` (304 bytes: count, nonces[8], hashes[8][8]);
the completion store used by the backend is at data+`0x300`. Both live in the
data BO, clear of the SHA parameters and the HashX program. Only slots 0..7
are written, even if more threads hit.

The kernel selects its BTI 0/BTI 1 surfaces from the shared surface states:
BTI 0 is the parameter surface and BTI 1 is the result surface. The argument
pointers in the payload header are still filled in; the hit path takes the
result pointer from the payload header for the A64 atomic and uses BTI 1 for
the surface stores.

## Address plan

All GPU objects live in one private 48-bit VA space at `0x0000700000000000`:

| object | VA | holds |
|---|---|---|
| IOB (2 MiB) | `+0x000000` | `sha256_pow_sha` at `+0x10000`, `sha256_pow_fast` at `+0x14000`, `hashx_pow` at `+0x18000`, K constants at `+0x20000`, indirect-data payload at `+0x30000`, HashX JIT kernel at `+0x40000` (1.75 MiB region) |
| SSH (64 KiB) | `+0x200000` | surface states at `+0x40`/`+0x80`, binding table at `+0xc0` |
| DSH (64 KiB) | `+0x300000` | the 32-byte `INTERFACE_DESCRIPTOR_DATA` at `+0` |
| data (64 KiB) | `+0x400000` | SHA params at `+0` (0..0x1DF), HashX params at `+0` (0..0x5F), completion store at `+0x300`, results at `+0x400`, HashX program at `+0x2000..0x3FFF` |
| batch (64 KiB) | `+0x500000` | the command stream |
| prime (4 KiB) | `+0x600000` | one `MI_BATCH_BUFFER_END`, for the first-request quirk |

The dispatch is fixed at a 256-lane workgroup (16 hardware threads, SIMD16,
96 bytes of local-id data per thread), i.e. 0x680 bytes of indirect data. The
batch reloads the interface descriptor from DSH on every dispatch, so
`anubis_i915_solve` selects the SHA mode 1 or mode 0 kernel and
`anubis_i915_hashx_solve` selects the HashX kernel by writing the kernel start
pointer (`DSH+0`/`DSH+4`) before submitting the batch.

## The compute batch

PIPELINE_SELECT → STATE_COMPUTE_MODE → PIPE_CONTROL → MEDIA_VFE_STATE →
MI_LOAD_REGISTER_IMM (L3 config) → PIPE_CONTROL → STATE_BASE_ADDRESS →
PIPE_CONTROL → MEDIA_STATE_FLUSH → MEDIA_INTERFACE_DESCRIPTOR_LOAD →
GPGPU_WALKER → MEDIA_STATE_FLUSH → PIPE_CONTROL (post-sync store) →
MI_BATCH_BUFFER_END.

When a fresh HashX JIT kernel is first dispatched, a second `PIPE_CONTROL`
with the gen12 instruction-cache invalidation bits is inserted after the
L3-config one. The JIT reuses IOB+0x40000 for every challenge, so replacing
executable bytes at that address needs the explicit invalidation.

Two driver/hardware facts make the difference between "works" and "looks
like a kernel bug":

* The execbuffer out-fence is not a completion fence for the GPGPU walker.
  The batch ends with a `PIPE_CONTROL` post-sync store and the backend polls
  the completion word (`data + 0x300`) for a fresh sequence number.
* The first request on a fresh VM context can return before it executes. The
  backend primes the VM with a no-op batch on its own GEM object.

`STATE_COMPUTE_MODE` (header `0x61050000`, payload `0x00180010`) is also part
of the reference gen12lp preamble; without it the global-id derivation is
wrong.

## ISA notes that cost time

These were found while writing and verifying the kernels against Python/hashlib
on the actual GPU; they are recorded here so the next kernel does not repeat
them.

* **IGA needs `-Xauto-deps`.** Without it, variable-latency `send`/`mach`/
  accumulator dependencies are not tracked and the GPU intermittently hangs
  until the fence times out. `-Xautocompact` saves instruction-footprint bytes.
* **Per-lane surface reads need per-lane addresses.** A `send.dc0` byte
  gathering read with exec size 8 reads one element per active lane from the
  address in that lane. The local-id register `r1` is `thread_id*16 + lane`, so
  mask it to the 4-bit lane index (`r1 & 15`) and use `lane*4` as the address
  vector; using `r1*4` makes every thread except thread 0 read at the wrong
  offset.
* **The byte-scatter write descriptor only covers 8 lanes in SIMD16.** Use
  `send.dc1` untyped surface writes for 16-lane stores: `0x04025E01` with
  exec size 16 for the nonce (one dword per lane), and `0x04025001` (xyzw)
  twice for the eight digest words.
* **If then else over the payload** is not needed: the host precomputes the
  fixed block words and the eight digest masks, so the kernel hit test is just
  eight ANDs/ORs and one compare.
* **Unsigned comparisons matter above 2 GiB.** The decimal length comparisons
  (`nonce >= 10^k`) must use unsigned `cmp` for nonces ≥ `0x80000000`; signed
  compares treat those nonces as negative and produce the wrong digit length.
* **Divide-by-10 magic** uses `mul 0xCCCD` + `mach 0xCCCCCCCD` split into 8-lane
  M0/M8 halves (SIMD16 `mul`/`mach` is not a single 16-wide operation), then
  `shr 3`; `mad dst, x, q, -10` computes the remainder. The `10^4` split uses
  `0xd1b71759` and `shr 9`.
* **Shift by 32 is masked to zero.** For the byte-shift placement, a zero byte
  offset needs an explicit mask so the high shifted terms are cleared instead
  of becoming the unshifted value.
* **Predicated branchless stores** need care for flags: the `send.dc1` atomic
  returns the slot in `r4.0`, and the hit mask is captured before the atomic
  and recombined after it with `slot < 8` so the stores are disabled once the
  8-slot result buffer is full.
* **HashX needs split 32x32->64 multiplies.** A full 32-bit source in a SIMD16
  `mul`/`mach` pair hung the GPU; split it into M0/M8 `mul ... :uw` +
  `mach ... {AccWrEn}` + `mov ... acc0`, using the base and base+1 registers.
  Unsigned compares (`:ud`) are required for all carries and borrows.
* **`a0` indirect GRF access** uses a uniform byte offset (`0x800` is GRF 64,
  each 64-bit HashX register takes 128 bytes, and a 16-lane vector occupies
  two GRFs). `ROR_C` by 32 must set the `>= 32` predicate before masking the
  count to 5 bits, because gen12lp masks shift counts by 31.
* **The interpreter replay gate uses `ACTIVE = TAKEN` instead of a scalar branch on
  `.any16h`.** After earlier replays, `.any16h` on a single taken lane could
  report false even though a per-lane predicated instruction saw the flag.
  Entering replay for a zero-taken branch is semantically a no-op because all
  destination writes are predicated on `ACTIVE`.
* **Gen12 has no register scoreboard.** The JIT's unit boundaries are
  hand-normalized SWSB `RegDist` annotations, not hardware register
  interlocks. `RegDist` is the distance to the most recent producer; a larger
  constant does not protect an immediate predecessor. A wrong value produced
  plausible-looking but incorrect hashes, so the generator checks the unit
  boundaries and the deterministic nonce-0 test covers every opcode.
* **BTI 0 must cover the full 64 KiB data BO** for HashX, because the program is
  fetched from data+0x2000. The SHA parameter reads are unchanged.

## References

* Intel, *oneAPI GPU Optimization Guide — Intel Iris Xe GPU Architecture*:
  <https://www.intel.com/content/www/us/en/docs/oneapi/optimization-guide-gpu/2023-0/intel-iris-xe-gpu-architecture.html>
* Intel, *Introduction to GEN Assembly v3* (PDF):
  <https://www.intel.cn/content/dam/develop/external/us/en/documents/introduction-to-gen-assembly-v3-607342.pdf>
* mefmobile, *Intel Xe-LP GPU architecture deep dive*:
  <https://mefmobile.org/intel-xe-lp-gpu-architecture-deep-dive-from-execution-units-to-tiger-lake-and-dg1/>
* Intel IGC / IGA source (used to read the gen12lp encoding and disassemble
  the IGC reference): `visa/iga/` in the IGC tree.
* Linux i915 driver source (command/state field layouts used by the state
  builder) and Intel compute-runtime's gen12lp command encoder.

## Tests / benchmark

```sh
# pure-Python checks (no IGA needed): SHA block/ring and HashX kernel structure
python3 tools/gen_i915_asm.py --selftest
# regenerate the .asm sources, i915_kernel.h and hashx_jit_templates.h (needs iga64)
make i915-kernel
# backend self-test (SHA-256, then HashX with both interpreter and JIT)
cc -O2 -Isrc/i915 -Isrc/hashx -DANUBIS_I915_TEST_MAIN -o /tmp/i915_raw_test \
   src/i915/i915_raw.c src/hashx/hashx.c -lpthread && /tmp/i915_raw_test
# fixed-work benchmark and solve-until-hit benchmark
python3 tools/bench_backend_fixed.py --backends i915,opencl,vulkan --reps 15
python3 tools/bench_gpu.py --modes "raw i915,opencl" --reps 5
```

The kernels were checked against Python/hashlib on hardware for both modes,
both byte orders, prefix lengths 0..51 (mode 1) and 0..35 (mode 0) including
multi-block prefixes, first-chunk and second-chunk searches (`base_nonce != 0`),
non-multiples of 256, and nonces through `0xFFFFFFFF`.

The HashX kernel was checked against `hashx_hash` on the same GPU: all 16 SIMD
lanes, every opcode and immediate edge case, synthetic branch/replay programs,
all 256 lanes of several challenges (digests compared word for word),
multi-group searches (e.g. difficulty 8, 4096 nonces, 16 groups: all 16 hit
threads found with matching digests), difficulties 0..256, counts that are not
multiples of 256, high nonces through `0xFFFFFFFF`, a no-op program and an
empty replay segment. The integrated path was exercised through
`anubis_solve_hashx` with `ANUBIS_I915_HASHX=1` and
`anubis_set_preferred_backend("hashx", "i915")`; every returned hit was
re-verified by `anubis_verify_hashx`, and the raw i915 SHA-256 path was
re-verified after the change.

The JIT was checked separately in both its own mode and against the
interpreter. A deterministic nonce-0 matrix covered every opcode, every
`dst`/`src` index, every immediate edge value for `ADD_RS`, `ROR_C`, `ADD_C`
and `XOR_C`, and synthetic branch programs with taken, not-taken and empty
replay segments. A random suite then ran 300 real challenges at difficulty 4
and verified every returned digest against `hashx_hash`; all 16 hit lanes were
covered. The full matrix (1241 checks per mode) passed with 0 failures for
both `ANUBIS_I915_HASHX_JIT=1` and `ANUBIS_I915_HASHX_JIT=0`.

HashX fixed-work throughput (difficulty 64, no hit expected, one 4,194,304-nonce
dispatch) is **41.93 MH/s** for the JIT and **15.35 MH/s** for the interpreter
(medians of 9 runs after 3 warm-up dispatches; the JIT is 2.73x faster). The
library's find-hit benchmark at difficulty 20 (`anubis_benchmark_algorithm
("hashx", 1500)`) reports the JIT at 7.58 MH/s, the interpreter at 2.90 MH/s,
Vulkan at 1.30 MH/s and CPU at 40.86 MH/s (the benchmark's rate is based on
the returned nonce, not the whole dispatched chunk). CPU is still fastest for
HashX on this Iris Xe, so the raw i915 HashX path stays behind
`ANUBIS_I915_HASHX`; the raw data is in
`results/hashx-i915-jit-irisxe-2026-12-20.json` and the earlier
interpreter-only run in `results/hashx-i915-irisxe-2026-12-20.json`.

Fixed-work throughput on the Iris Xe (ADL GT2, 96 EU), 4,194,304 nonces per
dispatch, median of 15 runs after 3 warm-ups; the table is the median of three
complete runs (the run-to-run spread is about 10-15%, mostly the GPU clock):

| workload | raw i915 (hand-written asm) | OpenCL (NEO) | Vulkan |
|---|---:|---:|---:|
| `sha256`, one nonce per work-item | **296.0 MH/s** | 271.1 MH/s | 204.3 MH/s |
| `fast`, decimal nonce | **284.5 MH/s** | 232.6 MH/s | 198.5 MH/s |

For comparison, the previous IGC-compiled raw-i915 kernel measured 268.1/226.2
MH/s in the same three-run fixed-work benchmark, with OpenCL at 258.3/227.2
MH/s. The raw-data file is `results/intel-xe-i915-2026-12-20.json`.

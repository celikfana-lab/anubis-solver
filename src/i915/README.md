# Raw i915 (Intel gen12lp)

`i915_raw.c` runs SHA-256 PoW on an Intel Xe-LP GPU through the i915 GEM uAPI
alone. No Mesa, libdrm, OpenCL, Level Zero, Vulkan or IGC runtime is involved:
the two gen12lp kernels are hand-written Intel GEN assembly in
`sha256_pow_sha.asm` (mode 1, raw 4-byte nonce) and `sha256_pow_fast.asm`
(mode 0, decimal nonce). `tools/gen_i915_asm.py` emits both and assembles them
with Intel IGA into `i915_kernel.h`; the header is checked in, so normal builds
need only `drm/i915_drm.h`. Only `make i915-kernel` needs `iga64` (for example
from `libigc2-tools`).

The kernels target the Xe-LP / gen12lp ISA (Tiger Lake, DG1, Alder Lake-P):
96 EU, 7 threads/EU, SIMD16, 128 GRFs of 32 bytes, 96 bytes of per-thread
local-id data. The development machine is an Alder Lake-P Iris Xe GT2
(PCI `8086:46a6`).

## Kernels

Both kernels launch one hardware thread per 16 candidate nonces (SIMD16) and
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

## Register and parameter ABI

The parameter block (`l0_params`) lives at data offset 0 and is 480 bytes; the
surface state covers 512 bytes:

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

The result block is at data+`0x400` (304 bytes: count, nonces[8], hashes[8][8]);
the completion store used by the backend is at data+`0x300`. Both live in the
data BO, clear of the 512-byte parameter surface.

The kernel selects its BTI 0/BTI 1 surfaces from the shared surface states:
BTI 0 is the parameter surface and BTI 1 is the result surface. The argument
pointers in the payload header are still filled in; the hit path takes the
result pointer from the payload header for the A64 atomic and uses BTI 1 for
the surface stores.

## Address plan

All GPU objects live in one private 48-bit VA space at `0x0000700000000000`:

| object | VA | holds |
|---|---|---|
| IOB (1 MiB) | `+0x000000` | `sha256_pow_sha` at `+0x10000`, `sha256_pow_fast` at `+0x14000`, K constants at `+0x20000`, indirect-data payload at `+0x30000` |
| SSH (64 KiB) | `+0x200000` | surface states at `+0x40`/`+0x80`, binding table at `+0xc0` |
| DSH (64 KiB) | `+0x300000` | the 32-byte `INTERFACE_DESCRIPTOR_DATA` at `+0` |
| data (64 KiB) | `+0x400000` | `l0_params` at `+0` (0..0x1DF), completion store at `+0x300`, `l0_results` at `+0x400` |
| batch (64 KiB) | `+0x500000` | the command stream |
| prime (4 KiB) | `+0x600000` | one `MI_BATCH_BUFFER_END`, for the first-request quirk |

The dispatch is fixed at a 256-lane workgroup (16 hardware threads, SIMD16,
96 bytes of local-id data per thread), i.e. 0x680 bytes of indirect data. The
batch reloads the interface descriptor from DSH on every dispatch, so
`anubis_i915_solve` selects the mode 1 or mode 0 kernel by writing the kernel
start pointer (`DSH+0`/`DSH+4`) before submitting the batch.

## The compute batch

PIPELINE_SELECT → STATE_COMPUTE_MODE → PIPE_CONTROL → MEDIA_VFE_STATE →
MI_LOAD_REGISTER_IMM (L3 config) → PIPE_CONTROL → STATE_BASE_ADDRESS →
PIPE_CONTROL → MEDIA_STATE_FLUSH → MEDIA_INTERFACE_DESCRIPTOR_LOAD →
GPGPU_WALKER → MEDIA_STATE_FLUSH → PIPE_CONTROL (post-sync store) →
MI_BATCH_BUFFER_END.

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
# pure-Python checks (no IGA needed): block construction, division magics, SHA ring
python3 tools/gen_i915_asm.py --selftest
# regenerate the checked-in .asm sources and i915_kernel.h (needs iga64)
make i915-kernel
# backend self-test (compile-time test main)
cc -O2 -Isrc/i915 -DANUBIS_I915_TEST_MAIN -o /tmp/i915_raw_test \
   src/i915/i915_raw.c -lpthread && /tmp/i915_raw_test
# fixed-work benchmark and solve-until-hit benchmark
python3 tools/bench_backend_fixed.py --backends i915,opencl,vulkan --reps 15
python3 tools/bench_gpu.py --modes "raw i915,opencl" --reps 5
```

The kernels were checked against Python/hashlib on hardware for both modes,
both byte orders, prefix lengths 0..51 (mode 1) and 0..35 (mode 0) including
multi-block prefixes, first-chunk and second-chunk searches (`base_nonce != 0`),
non-multiples of 256, and nonces through `0xFFFFFFFF`.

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

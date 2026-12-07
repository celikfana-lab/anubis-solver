# What the open-source XLA checkout is good for

Checkout: `/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/xla` (515 MB),
commit `c13c018` — upstream `openxla/xla`, GPU-focused tip.

## Verdict (short)

XLA gives us **semantics**, not **encodings**.

- It does **not** contain the TPU backend, the Mosaic→ISA lowering, or the
  `platforms_deepsea::jellyfish::isa.Program` proto. Verified by search over the
  whole tree for `TensorCoreProgram`, `EncodeProgram`, `isa::Program`,
  `TensorCoreSequencer`, `DeepseaExecutable`, `initialized_data`,
  `memory_segments` → **zero hits**. The only `.proto` files matching
  `isa|sequencer` are unrelated (profiler options, coordination, CPU backend).
- `xla/backends/` contains exactly `core, cpu, gpu, interpreter, profiler`.
  There is no `tpu`.
- `xla/tpu/` is only the **legacy client shim** that `dlopen`s libtpu:
  `tpu_api.{h,cc}`, `tpu_compile_interface.{h,cc}`, `c_api_decl.h`,
  `tpu_executor_c_api.h`, `*_init_fns.inc`. It calls into libtpu for everything
  that matters. `xla/tpu/protobuf/` holds only embedding config, optimization
  parameters and `CompilationResultProto`.

So the byte-level encoding work stays empirical (frame + patch oracle). Nothing
here replaces the lost TPU.

- It **does** contain the upstreamed **Mosaic TPU dialect**, which is a nearly
  complete *semantic* inventory of the v4/v5 vector subcore — exactly the thing
  we are missing when asking "what should the remaining 341 frame records be".

## The useful part: `xla/mosaic/dialect/tpu/`

```
tpu_ops.td        2035 lines  ~100 ops   <- the instruction inventory
tpu_enums.td       158 lines              <- field/opcode enums
tpu_types.td        32 lines
tpu_type_base.td    47 lines
tpu_matmul_ops.td   21 lines
transforms/          only serde.{cc,h}    <- NO lowering to ISA
integrations/c/      C API to emit the dialect from external compilers
```

That last point matters: `transforms/` has serde only. The dialect defines
*what* the cores do and `libtpu` privately decides *how it is encoded*.

### Geometry (from the dialect, matches our shape ladder)

- A vreg is `vector<8x128xN>`: **8 sublanes × 128 lanes**, i.e. 1024 elements.
  Our "8-lane" MLIR shape is 8 *sublanes* — so the lane/shape ladders in
  `ISA_HANDOFF_V5E.md` §8 compare sublane counts, not lane counts.
- `tpu.create_subelement_mask` uses `vector<8x128x2xi1>` style masks; v4 supports
  1–2 subelements, v5 supports 1, 2 and 4.
- Cores: `tpu::CoreType` = `tc | sc_scalar_subcore | sc_vector_subcore`. The
  `TensorCoreSequencer` name in our halt traces is the `tc` core; the vector
  subcore is the thing our ALU records drive.

### Mosaic op inventory, grouped by what it likely is in the frame

| group | Mosaic ops | likely frame chunk |
|---|---|---|
| ALU / elementwise | *not Mosaic ops* — `arith.addi/muli/andi/ori/xori/shli/shrsi/shrsi_unsigned` land directly on the VPU | **already mapped** (8 opcodes, §5 of handoff) |
| compares / select | `arith.cmpi`, `arith.select`, `tpu.create_mask`, `tpu.create_subelement_mask`, `tpu.mask_cast`, `tpu.pack_mask` | unknown; masks live in "mregs", so expect a *separate* register file field and a mask-producing form |
| sublane data movement | `tpu.sublane_shuffle` (2 vregs + 8-entry pattern), `tpu.roll_vectors`, `tpu.dynamic_rotate` | likely a large share of the byte37=0x00 records — see hypothesis H1 |
| reductions / scans | `tpu.reduce` (`ReductionKind` below), `tpu.scan`, `tpu.scan_count` | the 8x-repeated vertical structures around record 413 |
| loads/stores | `tpu.vector_load/store`, `tpu.vector_load_idx/store_idx`, `tpu.shuffled_load/store`, `tpu.strided_load/store`, `tpu.unroll_vectors`, `tpu.compress_store` | prologue/epilogue (frame 0..412, 414..543) |
| DMA / sync | `tpu.enqueue_dma`, `tpu.enqueue_indirect_dma`, `tpu.wait_dma`, `tpu.wait_dma2`, `tpu.barrier`, `tpu.semaphore_wait/signal/read`, `tpu.get_barrier_semaphore` | start/end of frame |
| misc | `tpu.iota`, `tpu.reciprocal`, `tpu.logistic`, `tpu.prng_random_bits`, `tpu.prng_seed32`, `tpu.get_iteration_bound`, `tpu.core_id`, `tpu.subcore_id`, `tpu.device_id`, `tpu.trace_*` | scattered; `get_iteration_bound` and `core_id` are the cheap identifiers to probe first |

### Enums usable as field decoders

`tpu_enums.td` gives several enums whose *values* are stable and which therefore
may appear verbatim in instruction bytes:

- `MemorySpace`: `any=0xffffffff, vmem=0, smem=1, hbm=2, cmem=3, semaphore_mem=4,
  vmem_shared=5, host=6` → a 3-bit field in load/store records.
- `ReductionKind`: `sum=0, max=1, min=2, arg_max=3, arg_min=4, find_first_set=5,
  maxf=6, minf=7, maxsi=8, minsi=9, maxui=10, minui=11` → the reduce-immediate.
- `RoundingMode`: `towards_zero=0, to_nearest_even=1` → FP convert immediates.
- `CoreType`: `tc=0, sc_scalar_subcore=1, sc_vector_subcore=2`.
- `DimensionSemantics`: `parallel=0, arbitrary=1, core_parallel=2,
  subcore_parallel=3`.

## Testable hypotheses this unlocks (no TPU needed to write, TPU needed to run)

**H1 — sublane shuffle pattern is a bit-packed 32-bit immediate.**
`tpu.sublane_shuffle` takes an 8-entry int32 array over the *combined* `[lhs,
rhs]`, so each entry is 4 bits (0..15). Eight 4-bit indices = exactly 32 bits.
Prediction: one unknown record form carries a 32-bit pattern field (possibly as
two 16-bit halves), and *that* is the field we mistook for "lane control" at
byte 36. Our earlier observation that byte 36 low nibble swaps pairs (0x41) and
inverts (0x42) is consistent with the low bits of such a pattern, not with lane
predication.

**H2 — mask registers are a distinct operand file.**
Byte 34 high nibble is our x register and byte 35 carries the y/dest side; if
masks are separate (as `create_mask`/`pack_mask` implies), then compare records
will use a *different* register-number field than ALU records, which explains why
byte 35 aliasing (0x04/0x08) behaved oddly in the sweeps.

**H3 — `get_iteration_bound` / `core_id` are cheap probes.**
Compiling tiny kernels that call only `tpu.get_iteration_bound` or `tpu.core_id`
should produce a near-minimal body whose single differing record is identifiable
by diff against the all-halt baseline — the cheapest way to acquire new record
types once a runtime is back.

## What this does *not* fix

The blocker is unchanged: allocating a v5e1 (`503`, balance 0.00) and the lost
`hashx-isa` session. Encodings still require either the differential-compile
oracle or the patch-run oracle. This checkout sharpens *what to compile* and
*what to look for*; it cannot substitute for silicon.

Related: `ISA_HANDOFF_V5E.md` (state, fields, encoders, gaps),
`ISA_HASHX.md` (HashX lowering), `PATCHING.md` (patch path).

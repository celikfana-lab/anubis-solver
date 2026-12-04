# Next Session Handoff — Pufferfish (pxc) TPU Raw ISA

**Date:** 2026-12-03 (later the same day)  
**Branch:** `colab-tpu-test` @ `38601f2` (+ working tree)  
**Directory:** `anubis-solver/src/google/tpu/isa/`

---

## TL;DR

The one blocker from earlier today — "the HashX kernel cannot be encoded until
the live set ≤ 32 registers" — is **solved on the host**. The kernel now
compiles to **412,591 bundles with a live-set peak of 30/32 vector registers**,
and its digests are bit-exact against `hashx.c` in `pf_sim`, including after
`pf_alloc.rewrite` renames everything into 0..31. The branch state lives in the
separate `vm0..vm7` **mask** file, selected with native `vsel`.

Two libtpu discoveries did it:

1. **`VectorY` immediate operands.** The vector ALU can take a 32-bit constant
   as its y operand (`y_src = VECTOR_Y_IMM1_IMM0`, `imm0`/`imm1` = the two
   16-bit halves). Every HashX constant — SipHash keys, `0xee`/`0xdd`,
   sign-extended add/xor immediates, shift amounts — is now an immediate.
   **No constant registers are ever live.**
2. **In-place predicated branch replay.** The old code kept a 16-register
   snapshot and re-ran the branch body on a copy (32 registers just for state).
   It now re-runs the body **in place**, predicating each write per lane:
   `dst = take ? new : dst`. Lanes that did not branch keep their pass-1 value.

Also fixed: the operand order was wrong (`[dest,vx,vy]` instead of proto order
`[vx,y_src,dest,y_src_vreg]`), the `PREDICATION_ALWAYS` default was missing, and
`init_state` copied the SipHash state at the wrong point.

New: `ISA_PXC.md` — the recovered pxc ISA reference (message shapes, `VectorY`,
`Predication`, mask registers, operand order, bit positions, scalar branch ops,
encoder addresses). `pf_build.py` builds a loadable `TensorCoreProgram` with no
XLA. `pf_disasm.py` **disassembles** any program with libtpu's own formatter,
which is how a Colab template becomes readable here.

---

## Commands

```bash
cd /media/miku6/kubuntu_2404/home/miku/DOWN/pyani/anubis-solver/src/google/tpu/isa
PY=/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/.venv/bin/python

$PY test_pf_loader.py      # 21 passed
$PY test_hashx_pf.py       # 10 passed (semantic + encoding + 32-vreg rewrite)
$PY pf_build.py --check-only
$PY pf_build.py --data-hex 616e75626973 --out /tmp/hashx
$PY pf_build.py --data-hex <challenge> --out /tmp/hashx   # ~10 s
$PY pf_disasm.py /tmp/hashx.program --head 20
```

`pf_build` writes `hashx.program` (~6.7 MB wire bytes) and `hashx.ir.txt`.

---

## State of the pipeline

```
challenge ─► hashx.c ─► gen_hashx_pf ─► pf_alloc (32 regs) ─┬─ pf_emit → 51B bundles
                                                             └─ pf_wire → TensorCoreProgram
                                                                  └─ pf_template (field 12)
                                                                       └─ hashx_pjrt --load
```

* Encoding: libtpu's own per-slot `EncodeImpl`, verified byte-for-byte against
  its `TensorCoreProgram` parser + HBM packer (`pf_build --check-only`).
* Packaging: 51-byte bundles, 10 bundles → 512-byte HBM chunks, `DecodeProgram`
  round-trip — all tested.
* Loader: `hashx_pjrt --load FILE` (`PJRT_Executable_DeserializeAndLoad`).
  Still needs **one** XLA compile to produce the template (`--serialize`),
  because the sequencer/channel/segment metadata in `TPUExecutableProto` is not
  authored by us.

---

## Template anatomy — measured 2026-12-04 (this changes the plan)

We downloaded both Colab templates and parsed them locally (`pf_riegeli.py`).
They are **Riegeli/records** files, not protobufs:

| record | 0.0.50 | 0.0.54 | content |
|---|---|---|---|
| 0 | 48 B | 48 B | type info (`xla.TpuExecutableProto`) |
| 1 | 296,148 | 311,006 | `xla.DeepseaExecutableProto` (core program) |
| 2 | 5,004,330 | 5,005,576 | `CompilerMetadata` |
| 3-4 | 0 | 0 | empty |
| 5 | 1,622,307 | 1,622,359 | more HLO / metadata |
| 6 | 4,446 | 4,627 | misc |

Record 1's core program (`TpuCoreProgramProto`) holds:

* `tensor_core.sequencer` — a **78-byte** `TpuSequencerProgramProto`
  (platform/fingerprint only, no program), and
* `memory_segments.initialized_data` — **295,936 bytes (0.0.50) /
  310,784 bytes (0.0.54)** of code image, plus a 1 MiB uninitialized segment.

**There is no `pufferfish_tensorcore_program` (field 12) anywhere in either
file**, and libtpu's own `DecodeProgram<TensorCoreProgram>` rejects the code
image ("First check byte is invalid"), including a byte-by-byte scan of the
whole image under 0.0.54. So:

* the old plan — patch field 12 and keep the rest — **does not apply**. The pxc
  encoding happens at load from this compact/memory image.
* the template's code image is ~6,000 bundle-equivalents; our unrolled vector
  program is 412,960 bundles. XLA evidently lowers the StableHLO HashX to the
  **scalar core** (hardware `smul.u32`, real branches), which is exactly the
  scalar variant the first handoff recommended — our vector kernel is the
  wrong shape for this template.

What still works and is worth keeping: the **compiler-free load**
(`--serialize` once, then `--load` with no compile) on both 0.0.50 and 0.0.54
(the 0.0.54 client runs on Colab's TPU when installed side-by-side:
`pip install --target /content/libtpu54 libtpu==0.0.54`, then
`LIBTPU=... LIBTPU_VERSION=0.0.54`). The compile is 14-16 s.

## RUN THIS IN COLAB (the next action)

Nothing else is blocking on the host. On a Colab TPU runtime, from
`src/google/tpu`:

```bash
sh colab_tpu_hashx.sh
```

It builds `hashx_pjrt`, does the **one** XLA compile (`--serialize`), loads the
template in a fresh process (no compile), then tries to find a field-12 program
in the template. That search now returns nothing, by design of the format (see
"Template anatomy"); steps 4-6 cannot work against this executable.

Send back:
1. the `load-run:` line from the unpatched template (step 2) and the patched
   one (step 5), or the loader's error;
2. the head/tail disassembly from step 3;
3. `template tensor-core bundles` vs `our tensor-core bundles`.

The script prints all of that. If our bundle count is larger than the
template's, it stops and prints the dump — that is still the data needed to
decide between multi-slot packing and a body-slice patch.

What the first run decides:
* whether libtpu accepts a hand-authored field-12 program (loader half);
* the template's I/O plumbing (the `vld`/`vst` head/tail) so the next iteration
  can make the patched kernel write the output buffer instead of executing and
  writing nothing.

1. **First silicon load.** See the runbook above.
2. **Silicon semantics** (`gen_hashx_pf.PENDING_ON_SILICON`):
   - `veq` writes a **mask register** (`vmdest`), not a vreg. The IR currently
     reads it as a 0/all-ones vector. If that does not work, switch to
     `create_lane_mask` + `vector_select_vmsk0..7`.
   - `VectorY` immediate broadcast is assumed per-lane uniform.
   - Intra-bundle hazards for multi-slot packing (opt-in via
     `pf_emit.packed_bundles`).
3. **Vroom.** 412k bundles (~21 MB HBM image) is correctness-first. Wins, in
   order of value:
   - multi-slot packing (VALU0+VALU1+Scalar0 per bundle) — only **1.17×** on
     this program (it is a dependency chain);
   - `vector_int_add_carry_out` to shorten 64-bit adds;
   - the **scalar-core** HashX (see `ISA_PXC.md` §4): 32 scalar registers,
     hardware `smul.u32`, real predicated `branch_absolute`, **no 2× replay**;
   - the MXU is not needed and is a much bigger project.

---

## Files

```
src/google/tpu/isa/
  ISA_PXC.md          NEW  recovered ISA reference (the reverse-engineering result)
  pf_disasm.py        NEW  pxc disassembler (libtpu's own formatter)
  pf_build.py         NEW  IR -> .program/.ir.txt, wire/direct cross-check
  pf_sim.py           Imm operands
  pf_builder.py       immediate constants, one-insn move, no constant synthesis
  pf_emit.py          proto operand order + immediate forms + predication
  pf_alloc.py         liveness/linear-scan (unchanged, now fits)
  pf_bundle.py        predication=ALWAYS, explicit operand mask
  pf_wire.py          generic alu_msg/alu_bundle (register + immediate)
  gen_hashx_pf.py     immediates, in-place predicated replay, reordered multiplies
  test_hashx_pf.py    10 checks incl. 32-vreg rewrite
src/google/tpu/
  hashx_pjrt.c        --load support (unchanged)
  colab_tpu_load.sh   end-to-end loader script (vadd demo)
  colab_tpu_hashx.sh  NEW  HashX runbook: serialize, dump, disassemble, patch
```

Repo state: the `src/google/tpu/isa/` modules are still uncommitted (`git
status --short src/google/tpu/`); `NEXT_SESSION.md` is untracked. Nothing was
executed on silicon.

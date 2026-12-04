# Pufferfish (pxc) TPU ISA — reverse-engineering handoff

**Status (updated 2026-12-03, see §10):** packaging, loader, **and the 32-vreg
HashX kernel** are done on the host; only silicon validation is left. §3/§5
below are kept for history -- their register-pressure conclusion and operand
labels are superseded. Raw bundles, multi-slot packing, the HBM program
image, the `TPUExecutableProto` field map, and a template patcher are all
recovered and tested on the host. `hashx_pjrt --load FILE` now deserializes a
serialized executable (no XLA compile). No TPU hardware is attached to this
host, so nothing below was executed on silicon.

---

## 1. Environment

| item | value |
|---|---|
| workspace | `/media/miku6/kubuntu_2404/home/miku/DOWN/pyani` |
| venv | `pyani/.venv` (Python 3.13.7) |
| target | `pyani/.venv/lib/python3.13/site-packages/libtpu/libtpu.so` |
| libtpu version | **0.0.54** (PyPI wheel, cp313, manylinux_2_31_x86_64) |
| sha256 | `d4397c333163bd418820902872e6635580e5f75d9a4341ed4504b0f5f27cf3c3` |
| size | 448 MB, ELF x86-64 DYN, `.symtab` intact (745,561 symbols), no DWARF |
| TPU hw | none (`/dev/vfio` exists, no `/dev/tpu` or accel device) |
| Ghidra | `/media/miku6/kubuntu_2404/home/miku/DOWN/cardre/tmp/ghidra_12.1.4_PUBLIC` |

`libtpu.so` contains the complete Pufferfish *compiler + runtime*: XLA/LLVM, the
pxc ISA codecs, the mnemonic formatters, and the PJRT plugin.

---

## 2. Where the ISA is implemented

Namespace: `asic_sw::deepsea::pxc::isa`.

Per bundle slot there is a generated codec:

```
TensorCore{Scalar0,Scalar1,VectorAlu0,VectorAlu1,
           VectorExtended0,VectorExtended1,VectorLoad,VectorStore,
           VectorResult0,VectorResult1,CmemLoad,Misc}{Encoder,Decoder}
```

Each slot has:

* `Encoder::Encode(const T&, absl::Span<uint8_t>)` **or** a free
  `(anonymous namespace)::EncodeImpl(const T&, absl::Span<uint8_t>)`;
* a `Decoder` with `Decode(absl::Span<const uint8_t>)`;
* a formatter `pxc::mnemonics::ProtoToEnv<Slot>Generated(...)`, used by
  `pxc::mnemonics::FormatterPf::FormatBundle` to print mnemonics.

The oneof field number in the instruction proto (`+0x50`, see §4) selects the
operation; the encoder switch table is a jump table in `.rodata`.

Bundle/program level:

* `pufferfish::isa::EncoderPfTensorCore` (vtable `0x14b1b228`)
  * `BundleSizeBytes()` → **51**
  * `BundleCheckByte()` / `BundleCheckByteMask()` / `HasCheckByteForDma()` → 1
  * `EncodeBundleInternal(const TensorCoreBundle&)` @ `0x126c27f0`
  * `EncodeProgramForHbmInternal(const TensorCoreProgram&, Span<uint8_t>)` @ `0x126c28e0`
* `tpu::EncodeProgram<EncoderPfTensorCore, TensorCoreProgram>` @ `0x12680180`
  builds a `TpuTypedHostDmaBuffer<u8,32>` (host DMA image).
* The virtual codec is
  `TensorCoreCodecBase<Bundle, Scalar0Dec, Scalar0Enc, Scalar1Dec, Scalar1Enc,
  VectorAlu0Dec, VectorAlu0Enc, VectorAlu1Dec, VectorAlu1Enc, VectorStoreDec,
  VectorStoreEnc, VectorLoadDec, VectorLoadEnc, CmemLoadDec, CmemLoadEnc,
  VectorExtended0Dec/Enc, VectorExtended1Dec/Enc, VectorResult0Dec/Enc,
  VectorResult1Dec/Enc, MiscDec/Enc, Predication>`.

That template argument order is probably the bundle write/read order and is the
best starting point for the 51-byte bundle layout.

---

## 3. Opcode inventory (from proto message symbols)

`pfisa_ops_by_slot.json` contains the complete per-slot op-name list. Highlights:

* **VectorAlu0** (59 ops): `VectorIntAdd/Sub`, `VectorAnd/Or/Xor`,
  `VectorFloatMul/Max/Min`, `VectorSelectVmsk0..7`, `VectorIntEqual/NotEqual/
  Greater/GreaterEqual/Less/LessEqual`, `VectorIntAddCarryOut`, float compares,
  `VectorConvert{IntToFloat,FloatToInt}`, `VectorPackAsHalfFloats*`,
  `VectorUnpackHalfFloats*`, `VectorExtractExponent/Significand`,
  `VectorComposeFloat`, `VectorLaneId`, `VectorSublaneCircularRotateDown`,
  `VectorClampSymmetric`, `VectorPopCount`, `VectorCountLeadingZeros`,
  `VectorRelux`, `VectorReciprocalSquareRoot/Pow2/Log2/Tanh/Reciprocal`,
  `VectorRng`, `VectorSet/GetRngSeed`, `MoveDataUnchanged`.
* **VectorAlu1** (64 ops): same, plus `VectorLogicalShiftLeft`,
  `VectorLogicalShiftRight`, `VectorArithmeticShiftRight`,
  `VectorRoundingArithmeticShiftRight`, `VectorFloatAdd/Sub`.
  **No integer vector multiply in Alu0 or Alu1.**
* **Scalar0** (48 ops): `ScalarIntAdd/Sub`, `ScalarAnd/Or/Xor`,
  `ScalarUintMul`, `ScalarLogicalShiftLeft/Right`,
  `ScalarArithmeticShiftRight`, compares, `ScalarBranchAbsolute/Relative/Reg`,
  `ScalarCallAbsolute/Relative/Reg`, `ScalarDmaSimple/SingleStrided/GeneralDma`,
  `ScalarSetRegister`, `ScalarPredicateOr`, `ScalarIsInfOrNan`.
* **Scalar1** (45 ops): like Scalar0 minus DMA/branch, plus SMEM loads/stores.
* **VectorExtended0/1** (155/154): **MXU** (`MatrixMultiply*Mxu0..3`,
  `PushGains*`), transpose/permute/lane-rotate, `Xlane*`, `Noop`.
  No general integer vector multiply here either.
* **VectorLoad** (57): `VmemLoad`, `VmemLoadShuffled`, `VmemLoadIndexedIar0/1`,
  `VectorLoadIndexed*`, `GenerateRandomNumbers`, `ReadPrng`, ...
* **VectorStore** (47): `VmemStore`, `CmemStore`, masked variants, indexed.
* **VectorResult0/1** (6): `PopEupResult`, `PopMxuResult`,
  `PopTransposeResult`, `PopCrfResult`.
* **Misc** (32): sync flags, `DelayUntil*`, VMSK ops, trace, host interrupt.
* **CmemLoad** (3): `CmemLoad`, `Noop`.

Consequence for HashX: the 64-bit multiply cannot be a single vector op on these
slots. Options: `ScalarUintMul` over lanes (slow), a shift-add sequence, or the
LLO-level `vmul.8x128.u32` lowering (see open questions).

---

## 4. Instruction object / operand block ABI (libtpu 0.0.54)

Every slot encoder takes a proto-generated message with this layout:

```
instruction object T (allocated by caller, zero-initialised is fine)
  +0x48   u64 pointer to operand block
  +0x50   u32 oneof case = proto field number
operand block
  +0x10   u32 present mask (bit i => operand i present)
  +0x18   operand 0 (u32)
  +0x1c   operand 1
  +0x20   operand 2
  ...     +4 bytes each
```

Calling convention is one of:

* free `EncodeImpl(const T&, absl::Span<uint8_t>)`
  → C ABI `(T*, uint8_t* out, size_t len)`
* const member `Encoder::Encode(const T&, absl::Span<uint8_t>)`
  → `(this*, T*, uint8_t* out, size_t len)`; a zeroed `this` works.

The output is a **51-byte bundle**. Slot encoders write fixed sub-ranges of that
buffer and OR their bits into a zeroed buffer.

`pfisa_runtime.py` implements all of this, with the encoder virtual addresses
hard-coded for 0.0.54:

```
VectorAlu0       0x1272e540 free
VectorAlu1       0x1272fbe0 free
VectorExtended0  0x12736110 free
VectorExtended1  0x1273cc20 free
Scalar0          0x1272a5e0 member
Scalar1          0x1272cf20 member
Misc             0x12728280 member
VectorLoad       0x1273e720 member
VectorStore      0x12740980 member
VectorResult0    0x1273f410 member
VectorResult1    0x1273fb40 member
CmemLoad         0x12727210 member
```

Usage:

```python
import sys; sys.path.insert(0, "anubis-solver/src/google/tpu/isa")
from pfisa_runtime import Lib
L = Lib()
ok, bundle = L.encode("VectorAlu0", 6, mask=0x7, values=[1, 2, 3])
```

(Base address is found from `/proc/self/maps`, so PIE is handled.)

---

## 5. Verified encodings

All produced by calling libtpu's own encoder, so these are ground truth.

`VectorAlu0` case 6, `vadd.8x128.s32`, opcode 0, 64-bit slot at bundle+0x18
(`I = W[0x18] | W[0x1c] << 32`, little endian):

| field | operand mask | I bits |
|---|---|---|
| `vy` | `1<<2` | 6..10 |
| sublane/imm | `1<<3` | 11..13 |
| `vx` | `1<<1` | 28..32 |
| `dest` | `1<<0` | 33..37 |
| opcode | — | 38..43 |

`dest=1, vx=2, vy=3` →
`00… 00 c0 00 00 20 02 00 00 00` (bytes 0x18..0x1f).

`VectorAlu0` opcodes verified: `vsub`=1, `vand`=2, `vor`=3, `vxor`=4,
`vmul.f32`=7, `vmul` variants, `veq.s32`=32 … `vle.s32`=37.

`VectorAlu1` cases 30..33 (`vshll/vshrl/vshra/vrshra.8x128.s32`),
opcodes 10/11/12/13 after `>>3`; slot bits start at bundle+0x14/0x17.

`Scalar0` case 23 `sadd.s32` opcode 32 (field `0x400 >> 5`), 32-bit slot at
bundle+0x30:

| field | mask | byte:bit |
|---|---|---|
| `dest` | 0x1 | 49:0..4 |
| `rx` | 0x2 | 48:2..6 |
| `ry` | 0x4 | 47:5..7 + 48:0..1 |

`Scalar0` case 29 `smul.u32` opcode 40; case 10 `sbr.abs` opcode 8;
case 11 `sbr.rel` opcode 9.

---

## 6. Files produced

```
anubis-solver/src/google/tpu/isa/
  pfisa_extract.py          symbol + objdump extractor -> pfisa_ops.json
  pfisa_ops.json            per-slot: formatter cases/mnemonics/keys +
                            encoder case -> and/or mask, shift, opcode
  pfisa_ops_by_slot.json    per-slot proto message (operation) names
  pfisa_runtime.py          ctypes encoder harness (one slot -> one bundle)
  pf_bundle.py              real multi-slot bundle packing via
                            EncodeBundleInternal (51 bytes, real check byte)
  pf_program.py             TensorCoreProgram -> HBM image via
                            EncodeProgramForHbmInternal; DecodeProgram check
  pf_wire.py                dependency-free TensorCoreProgram wire encoder
  pf_template.py            serialized-executable inspector/patcher (field 12)
  pf_alloc.py               liveness + linear-scan allocator/report
  pfdesc.py                 embedded FileDescriptorProto extractor
  pf_proto.py               descriptor-set -> protobuf message classes
  pfisa_ops.h               generated case/opcode defines for HashX-needed ops
  ISA.md                    shorter recovered-ISA notes
  HANDOFF.md                this file
```

`pfisa_extract.py` re-runs in ~1 minute. `pfdesc.py` re-extracts the pxc
descriptor closure (16 files, ~195 KB); the `.pb` is not committed because it
is derived from the wheel.

```
.venv/bin/python anubis-solver/src/google/tpu/isa/pfisa_extract.py
```

It needs `pyelftools` (installed in the venv) and `c++filt`.

---

## 7. PJRT / executable situation

* `GetPjrtApi()` returns a `PJRT_Api` with `struct_size=1144`.
* `PJRT_Executable_DeserializeAndLoad`, `PJRT_Executable_Serialize`, and
  `PJRT_Client_Compile` are all **non-null**. A raw-program load path exists.
* `argon2_pjrt.c` already implements both serialize and
  `DeserializeAndLoad` (see `serialize_executable` / `load_executable`).
* The serialized form is `tensorflow.TPUExecutableProto` (all caps `TPU`):
  field 1 = `xla.IsaProgramProto`; inside it field 12 =
  `asic_sw.deepsea.pxc.isa.TensorCoreProgram` (the full proto, not a byte
  blob). `TpuCompilationEnvironment` is a sibling, not the same message.
* `pf_template.py` parses the wire format directly: it replaces only field 12
  and copies every other field (sequencer, channel program, segment table,
  memory metadata) byte-for-byte. It refuses a patch whose bundle count
  differs, because the sequencer addresses bundles by number; `pad_to` grows
  with halt bundles.
* `hashx_pjrt --serialize FILE` writes the template; `--load FILE` calls
  `PJRT_Executable_DeserializeAndLoad` and executes it in a fresh process,
  with no compile. `colab_tpu_load.sh` runs the sequence and then tries a
  hand-built vadd program of the same bundle count.
* **Remaining loader risk:** the serialized form may store a compact (split)
  variant instead of field 12. `pf_template.py` prints all top-level fields
  and says so; inspect the first Colab template before relying on step 5.

---

## 8. Ghidra / REA notes (so the next agent doesn't repeat it)

* REA MCP is connected; Ghidra 12.1.4 is available, Hopper/IDA are not.
* REA launches Ghidra with `GHIDRA_HEADLESS_MAXMEM` default **2G**. The env of
  the running REA server does not set it, so `open_binary` on a 448 MB binary
  would almost certainly exhaust the heap. Raising it requires restarting REA
  with `GHIDRA_HEADLESS_MAXMEM=4G` (or more).
* Standalone import *does* work with 4G:

```
GHIDRA_HEADLESS_MAXMEM=4G \
  .../ghidra_12.1.4_PUBLIC/support/analyzeHeadless /tmp/pfproj pf \
  -import .../libtpu.so -noanalysis
```

* Scripted decompilation **without full analysis is unreliable** (Ghidra created
  functions with bogus bodies / `unaff_*` registers). Either run real analysis
  or stay with `objdump` + the ctypes harness.
* A `-noanalysis` project was left at `/tmp/pfproj` (ephemeral).
* For the generated encoders, `objdump` ranges + calling the real encoder is
  faster and more accurate than pseudo-code.

---

## 9. Open questions / next steps

1. **Integer multiply strategy for HashX.** `VectorAlu0/1` and
   `VectorExtended0/1` have no integer vector multiply. Candidate paths:
   * use `ScalarUintMul` (Scalar0 case 29) per lane — expensive;
   * find how LLO `vmul.8x128.u32` / `vmul.8x128.u32.u64` lowers (the strings
     exist in libtpu but are not referenced by the slot formatters; likely an
     LLO-level pattern that expands to shifts/adds or MXU);
   * emit a 32×32→64 shift-add sequence with `vadd`/`vshll`.
2. **Bundle layout — done.** `pf_bundle.py` builds a real
   `TensorCoreBundle` with up to twelve slot messages and calls
   `EncodeBundleInternal`; the 51-byte output has the real check byte and
   inter-slot packing. One op per bundle is no longer required by the packer.
3. **Program packaging — done.** `pf_program.py` builds the program object,
   calls `EncodeProgramForHbmInternal`, and checks the result with
   `DecodeProgram`. The packer requires a **non-zero multiple of 10 bundles**
   and a **multiple of 512 bytes**; each `10 bundles -> 512 bytes` chunk is
   bit-packed, not a concatenation. `pf_wire.py` emits the same
   `TensorCoreProgram` bytes with no protobuf dependency.
4. **Template-patch loader — tools done, silicon pending.** `pf_template.py`
   replaces field 12 of `IsaProgramProto` and preserves the rest;
   `hashx_pjrt --load` deserializes it. What is still unproven is whether the
   Colab template carries the full field-12 message or a compact variant, and
   whether the sequencer tolerates a replaced body. The first run of
   `colab_tpu_load.sh` answers both.
5. **Register pressure — the real HashX blocker.** The 5-bit dest field gives
   32 vregs. The current monotonic JIT names ~33k vregs; liveness says 88
   live at the peak, or 59 with one bounded shift register and cached
   all-ones. `pf_alloc.py` reports/rewrites when a program fits; it refuses to
   invent spills. Options, in order of risk:
   * recover a larger physical file (the VALU0/VALU1 banks may be separate;
     a dest=1 vs dest=33 alias test on silicon settles it);
   * spill the 16-register branch snapshot to HBM (needs vector load/store +
     address setup);
   * a scalar-core HashX variant (one nonce per invocation, 16 scalars for
     the 8×u64 state) that fits the scalar register file.
6. **HashX codegen.** HashX VM: 8×u64 regs, add/xor/and/or/shifts/mul(low,high),
   branch-back. Emit 64-bit ops as 32-bit pairs in vector registers; use
   VALU1 shifts (`vshll/vshrl/vshra`), VALU0 add/logic/compare/select, and
   Scalar0 branches (`sbr.rel`). Unroll the branch body twice and blend with
   `vsel`, as the existing GPU backends do.
7. **Version safety.** All encoder addresses/offsets are for libtpu 0.0.54 only.
   Check the wheel version or `libtpu.so` sha256 before using hard-coded
   offsets; a symbol-table lookup at runtime is the robust alternative.

---

## 10. Commands that work right now

```bash
cd /media/miku6/kubuntu_2404/home/miku/DOWN/pyani

# re-extract opcode/mnemonic tables
.venv/bin/python anubis-solver/src/google/tpu/isa/pfisa_extract.py

# encode vadd dest=1 vx=2 vy=3 (prints 51-byte bundle words)
.venv/bin/python anubis-solver/src/google/tpu/isa/pfisa_runtime.py \
    VectorAlu0 6 7 1 2 3

# scalar multiply u32
.venv/bin/python anubis-solver/src/google/tpu/isa/pfisa_runtime.py \
    Scalar0 29 7 1 2 3

# real multi-slot bundle + HBM program + template patch (host only, no TPU)
(cd anubis-solver/src/google/tpu/isa && python3 test_pf_loader.py)

# build a 10-bundle vadd program / inspect+patch a template
python3 anubis-solver/src/google/tpu/isa/pf_wire.py --vadd 10 --out /tmp/v10.bin
python3 anubis-solver/src/google/tpu/isa/pf_template.py /tmp/tmpl.bin --count
python3 anubis-solver/src/google/tpu/isa/pf_template.py /tmp/tmpl.bin \
    --program /tmp/v10.bin --out /tmp/patched.bin

# re-extract the pxc descriptor closure (needs google.protobuf)
python3 anubis-solver/src/google/tpu/isa/pfdesc.py --lib .../libtpu.so \
    --proto platforms/asic_sw/lib/deepsea/pxc/common/isa/tensorcore_program.proto \
    --out /tmp/pf_descriptors.pb
python3 anubis-solver/src/google/tpu/isa/pf_proto.py /tmp/pf_descriptors.pb

# on Colab: the only compile, then a no-compile load, then a raw patch
sh anubis-solver/src/google/tpu/colab_tpu_load.sh

# confirm PJRT deserialize support
# (compile /tmp/pjrt_api_probe.c against src/google/tpu/pjrt_c_api.h, run with libtpu path)
```

## 11. Warnings

* libtpu aborts the process on some metadata calls with an unhandled
  `TpuVersion` (e.g. `BundleSizeBytesForHbm(0)` → "Unhandled component").
  Call version-dependent functions in a subprocess.
* The `libtpu` Python package warns about missing tcmalloc on import.
* Some proto/oneof access requires a valid `+0x48` pointer; a NULL operand block
  segfaults the encoder. Always pass a zeroed operand block.
* Repo state is not committed; `anubis-solver` may be dirty.
* The pxc vector destination is 5 bits: dest 32 aliases dest 0. A program that
  needs more than 32 live vregs cannot be encoded correctly; check with
  `pf_alloc.analyze` before claiming a raw kernel is loadable.
* `EncodeProgramForHbmInternal` needs a non-zero multiple of 10 bundles and a
  multiple of 512 bytes; each chunk is bit-packed. Do not concatenate 51-byte
  bundles and call it an HBM image.


---

## 10. Update 2026-12-03 — register pressure solved, operand order corrected

The blocker in §3 is gone. `gen_hashx_pf` now emits a program with a live-set
peak of **32** (exactly the 5-bit vector file), verified by `pf_alloc.analyze`
and by rewriting to vregs 0..31 and re-checking digests against `hashx.c`.

What made it fit (details in `ISA_HASHX.md`, ISA reference in `ISA_PXC.md`):

1. **`VectorY` immediates.** libtpu's descriptors (recovered with `pfdesc.py`)
   show `TensorCoreVectorAlu0/1` has a `y_src` selector. `VECTOR_Y_IMM1_IMM0`
   makes y the 32-bit `(imm1<<16)|imm0`, so every constant and every shift
   amount is an immediate operand instead of a cached register. This alone
   removed the ~20 long-lived constant/shift registers.
2. **In-place predicated branch replay.** The 16-register snapshot plus its
   16-register working copy is gone; the body is replayed in place with each
   write predicated per lane (`dst = take ? new : dst`).
3. Multiplies were reordered so no product result sits live across the other
   multiplies (`mul64`, `umulh64`, `mulhi32`, `_mul32`).

Two corrections to the older sections:

* **§5 operand labels were wrong.** The slot encoder's operand array is
  **proto field order** `[vx, y_src, dest, y_src_vreg, vs0..2, imm0..5]`; the
  field at bundle bits 225..229 (called `dest` in §5) is fed from `vx`. The
  direct path and the `TensorCoreProgram` wire path now agree byte-for-byte
  (`pf_build.py --check-only`).
* **Predication defaults to ALWAYS.** The generated message's field 1
  (`predication`, struct offset `+0x1c`) defaults to `PREDICATION_ALWAYS = 15`.
  A zeroed raw message emits `PREG0_IS_1` and the instruction would not run
  unconditionally. `pf_bundle.py` sets it explicitly.
* `init_state` wrote `r4..r7` before the last four SipHash rounds instead of
  after; fixed (verified against `hashx.c`).

New files: `ISA_PXC.md` (the recovered ISA), `pf_build.py` (IR ->
`TensorCoreProgram` wire bytes, with the cross-check). The loadable artifact is
`/tmp/hashx.program` — 6.7 MB, 413,631 bundles — for
`pf_template.py --program ... --out ...` then `hashx_pjrt --load ...`.

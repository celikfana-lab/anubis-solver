# Pufferfish (pxc) TPU ISA — reverse-engineering handoff

**Status:** partial. The ISA/slot encoders are recovered and callable.
A HashX→pxc raw-ISA JIT (`gen_hashx_pf.py`, see `ISA_HASHX.md`) now emits
51-byte bundles, **verified semantic == hashx.c (8 lanes) + byte-exact vs
libtpu encoders, NO silicon**; an executable loader is **not** finished.
Added: `pf_builder.py`, `pf_emit.py`, `pf_sim.py`, `pf_layout.py`,
`pfisa_layout.json`, `gen_hashx_pf.py`, `test_hashx_pf.py`, `ISA_HASHX.md`. No TPU hardware is attached to
this host, so nothing below was executed on silicon.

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
  pfisa_runtime.py          ctypes encoder harness (the useful one)
  pfisa_ops.h               generated case/opcode defines for HashX-needed ops
  ISA.md                    shorter recovered-ISA notes
  HANDOFF.md                this file
```

`pfisa_extract.py` re-runs in ~1 minute:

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
* The serialized form is `xla.TpuExecutableProto` +
  `xla.jellyfish.TpuCompilationEnvironment` (README/SPEED.md).
* **Blocker:** producing that proto from scratch is not practical without a
  working TPU compile. The intended route is:
  1. compile+serialize a program on a real TPU (`--serialize FILE`),
  2. parse the proto, locate the core-program ISA bytes,
  3. replace them with our 51-byte bundles, keeping sizes/metadata consistent,
  4. `PJRT_Executable_DeserializeAndLoad`.
  A serialized template was produced on Colab in earlier work (7–20 MB) but was
  not saved into this workspace.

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
2. **Bundle layout.** Bundle is 51 bytes; observed ranges: VALU0 at 0x18,
   VALU1 at 0x14/0x17, Scalar0 at 0x30, VALU0 operand bit 7 writes byte 42.
   Recover the exact map from `TensorCoreCodecBase<...>::EncodeBundle` @
   `0x1155d3b0` or by encoding one slot at a time into a marker-filled buffer.
   One instruction per bundle is a valid (slow) schedule.
3. **Program packaging.** Determine header/check-byte format of the HBM image
   (`BundleSizeBytes=51`, `HasCheckByteForDma=1`). `EncodeProgram` @
   `0x12680180` constructs the codec and calls the virtual; the codec object's
   vtable is at `0x14b1b140`.
4. **Template-patch loader.** Get one serialized executable from a TPU
   (`--serialize`), parse it, swap the core-program bytes, reload with
   `PJRT_Executable_DeserializeAndLoad`. This avoids ever building the proto
   from scratch.
5. **HashX codegen.** HashX VM: 8×u64 regs, add/xor/and/or/shifts/mul(low,high),
   branch-back. Emit 64-bit ops as 32-bit pairs in vector registers; use
   VALU1 shifts (`vshll/vshrl/vshra`), VALU0 add/logic/compare/select, and
   Scalar0 branches (`sbr.rel`). Unroll the branch body twice and blend with
   `vsel`, as the existing GPU backends do.
6. **Version safety.** All encoder addresses/offsets are for libtpu 0.0.54 only.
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

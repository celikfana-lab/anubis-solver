# Pufferfish (pxc) raw ISA — recovered notes

Target: `libtpu` **0.0.54** (`libtpu.so`, sha256 prefix `d4397c333163bd41…`),
the wheel installed in `pyani/.venv`. No TPU hardware is present on this host;
everything below is static extraction plus calls into libtpu's own encoders.

## Where the ISA lives

* `asic_sw::deepsea::pxc::isa::TensorCore{Scalar0,Scalar1,VectorAlu0,VectorAlu1,
  VectorExtended0,VectorExtended1,VectorLoad,VectorStore,VectorResult0,
  VectorResult1,CmemLoad,Misc}{Encoder,Decoder}` — one codec per bundle slot.
* `pxc::mnemonics::ProtoToEnv*Generated` + `pxc::mnemonics::FormatterPf` —
  oneof case → assembly mnemonic (e.g. `vadd.8x128.s32`).
* `pufferfish::isa::EncoderPfTensorCore` — bundle/program encoder
  (`EncodeBundleInternal`, `EncodeProgramForHbmInternal`, `BundleSizeBytes()`).
* `TensorCoreBundle` is **51 bytes**. A bundle packs several slot instructions at
  bit offsets, so slot instruction words are not simply 8-byte aligned.

## Instruction object / operands (libtpu 0.0.54 ABI)

All slot encoders take a proto-generated message with this shape:

```
instruction object T
  +0x48  pointer to operand block
  +0x50  u32 oneof case == proto field number
operand block
  +0x10  u32 present mask (bit i = operand i present)
  +0x18  operand 0, +0x1c operand 1, ... (u32 each)
```

Encoders are either free functions
`EncodeImpl(const T&, absl::Span<uint8_t>)` → `(T*, out*, len)`, or const member
functions `Encoder::Encode(const T&, absl::Span<uint8_t>)` → `(this*, T*, out*,
len)`. `pfisa_runtime.py` handles both. A zeroed operand block is enough for the
plain register forms; immediates index the same block.

## Slot encoding examples (verified byte-for-byte against libtpu)

`TensorCoreVectorAlu0`, case 6, `vadd.8x128.s32`, 64-bit slot at bundle+0x18,
little endian `I = W[0x18] | W[0x1c]<<32`:

| field | I bits | operand mask |
|---|---|---|
| `vy` | 6..10 | bit 2 |
| (sublane/immediate) | 11..13 | bit 3 |
| `vx` | 28..32 | bit 1 |
| `dest` | 33..37 | bit 0 |
| opcode | 38..43 | case-dependent |

`vadd dest=1,vx=2,vy=3` encodes to `... c0 00 00 20 02 00 00 00` at offset 0x18.

`TensorCoreScalar0`, case 23, `sadd.s32`, 32-bit slot at bundle+0x30:

| field | byte:bit | operand mask |
|---|---|---|
| `dest` | 49:0..4 | bit 0 |
| `rx` | 48:2..6 | bit 1 |
| `ry` | 47:5..7 + 48:0..1 | bit 2 |
| opcode | 49:5..? | see table |

`Scalar0` uses the same `+0x48` operand block. Its encoder is a member function.

## Opcode tables

`pfisa_ops.json` holds, per slot:

* `cases`: formatter switch target, mnemonic(s), formatter env keys;
* `enc_cases`: encoder switch target, `and`/`or` constants, bit `shift`,
  derived opcode.

Recovered highlights:

* **VectorAlu0** (57 cases): `vadd/vsub.8x128.s32`, `vand/vor/vxor.8x128.u32`,
  `vmul/vmax/vmin.8x128.f32`, `vsel`, integer compares `veq/ne/gt/ge/lt/le.s32`,
  float compares, `vcvt`, `vpack`, `vrot.slane.down`, `vpush`,
  `vlaneseq`, `.f32` `vrsqrt/vpow2/vlog2/vtanh/vrcp`.
* **VectorAlu1** (62 cases): same core plus
  `vshll/vshrl/vshra/vrshra.8x128.s32` (cases 30–33) and float add/sub.
* **Scalar0** (46 cases): `sadd/ssub.s32`, `sand/sor/sxor.u32`, `smul.u32`,
  `sshll/sshrl/sshru/sshra`, `seq/sne/sgt/sge/slt/sle`, `simm`,
  `sbr.abs/rel/ind`, `scall.abs/rel/ind`, `scvt`.
* **VectorLoad/Store/Result/Misc**: `vld[.sshfl|.iarN]`, `vst`, `cld/cst`,
  `vpush`, sync/flag ops.

Further mnemonics present in libtpu as LLO text (not yet tied to a bundle
case): `vmul.8x128.u32`, `vmul.8x128.u32.u64` (32×32→64), `vandn.8x128.u32`,
`vshrl/vshll.8x128.u32`, `vbcast`, `vperm`, `vmov.u1`.

## Bundle / program

* `EncoderPfTensorCore::BundleSizeBytes()` returns **51**.
* Per-slot encoders write fixed byte ranges of one 51-byte bundle
  (observed: VALU0 word at 0x18, VALU1 at 0x14/0x17, Scalar0 at 0x30,
  Scalar1/loads/stores elsewhere). One instruction per bundle is a valid,
  unoptimized schedule.
* `tpu::EncodeProgram<EncoderPfTensorCore,TensorCoreProgram>` (0x12680180)
  builds the host DMA buffer: it constructs a `TensorCoreCodecBase<…>` and calls
  its HBM-program virtual. `PJRT_Executable_DeserializeAndLoad` **is implemented**
  by this libtpu, so loading a raw program reduces to producing the serialized
  `TpuExecutableProto` the plugin expects.

## Tools in this directory

* `pfisa_extract.py` — symbol/objdump extractor → `pfisa_ops.json`.
* `pfisa_runtime.py` — ctypes harness that calls libtpu's slot encoders
  (`Lib().encode(slot, case, mask, values) -> 51-byte bundle`).
* `pfisa_ops.json` — generated opcode/mnemonic tables.

## Open work

1. Bind `vmul.8x128.u32(.u64)` and `vandn` to their bundle cases/slots.
2. Produce a `TensorCoreProgram` byte image (bundle count, header/check byte).
3. HashX → slot codegen (64-bit regs as 32-bit pairs; SHL/SHR; `smul`/`vmul`).
4. Executable packaging: patch a serialized executable produced on a real TPU
   (`--serialize` already exists in `argon2_pjrt.c`/`hashx_pjrt.c`).

# Pufferfish (pxc) tensor-core ISA — recovered reference

Everything in this file was recovered from **libtpu 0.0.54**
(`.venv/lib/python3.13/site-packages/libtpu/libtpu.so`, sha256
`d4397c333163bd418820902872e6635580e5f75d9a4341ed4504b0f5f27cf3c3`).
No TPU was attached. The byte layouts are from libtpu's own encoders and its
embedded protobuf descriptors, not from guessing.

**Supported wheels.** The address tables cover libtpu **0.0.54** (the original
reverse-engineering target) and **0.0.50** (Colab's TPU runtime). The 51-byte
bundle layout, the proto cases and the encodings are identical between the two;
only addresses and the member/free `Encode` call shape differ. `pfisa_runtime`
and `pf_bundle` pick the table from `importlib.metadata.version("libtpu")`
(override with `LIBTPU_VERSION`), and `pfisa_extract.py` stamps
`pfisa_ops.json` with the wheel it came from.

Regenerate the raw material:

```bash
cd src/google/tpu/isa
LIB=.../libtpu/libtpu.so

# 1. all embedded FileDescriptorProtos for the pxc closure (16 files, ~195 KB)
python3 pfdesc.py --lib $LIB \
  --proto platforms/asic_sw/lib/deepsea/pxc/common/isa/tensorcore_program.proto \
  --out /tmp/pf_descriptors.pb

# 2. human-readable schema (messages + enums), ~5900 lines
python3 - <<'EOF'
from google.protobuf import descriptor_pb2
fds = descriptor_pb2.FileDescriptorSet()
fds.ParseFromString(open('/tmp/pf_descriptors.pb','rb').read())
T={1:'double',2:'float',3:'int64',4:'uint64',5:'int32',6:'fixed64',7:'fixed32',
   8:'bool',9:'string',11:'message',12:'bytes',13:'uint32',14:'enum',
   15:'sfixed32',16:'sfixed64',17:'sint32',18:'sint64'}
def dump(m,ind=''):
    print(ind+'message '+m.name)
    for f in m.field:
        print('%s  %3d %-30s %s' % (ind, f.number, f.name, T.get(f.type,f.type)))
    for n in m.nested_type: dump(n,ind+'  ')
for f in fds.file:
    if 'pxc' not in f.name: continue
    print('===== '+f.name)
    for m in f.message_type: dump(m)
    for e in f.enum_type:
        print('enum',e.name,':',', '.join('%s=%d'%(v.name,v.number) for v in e.value))
EOF

# 3. encoder addresses / case numbers / operand probe
python3 pfisa_extract.py          # writes pfisa_ops.json
python3 pfisa_runtime.py VectorAlu0 6 7 1 2 3
```

> `pfisa_ops.json` (163 KB) holds, per slot, the encoder vaddr, the formatter
> vaddr, the case-number → opcode table, and the mnemonic/operand-name lists
> scraped from the formatter switch. It is the machine-readable companion to
> this document.

---

## 1. Containers

```
TensorCoreProgram
  field 1  repeated TensorCoreBundle bundles
  ...      (load/segment metadata: not needed to author a body)

TensorCoreBundle                      51 bytes on the wire / in HBM
  field  1 scalar_0        field  2 scalar_1
  field  3 vector_alu_0    field  4 vector_alu_1
  field  5 vector_store    field  6 vector_load
  field  7 cmem_load       field  8 vector_extended_0
  field  9 vector_extended_1
  field 10 vector_result_0 field 11 vector_result_1
  field 12 misc
```

A bundle is a VLIW packet: one instruction per slot, each writing a fixed
sub-range of the 51-byte packet. `EncoderPfTensorCore::BundleSizeBytes() = 51`.
Encoding a *program* for HBM packs **10 bundles into 512 bytes** (510 bytes of
bundles + 2 bytes of packing slack, bit-packed — not a plain concatenation).

## 2. Instruction message shape

Every slot message starts with the same four fields:

```
TensorCoreVectorAlu0 / TensorCoreVectorAlu1 / TensorCoreScalar0 / ...
  field 1  predication   enum Predication   (default PREDICATION_ALWAYS = 15)
  field 2  latency       uint32
  field 3  resource_usage repeated ResourceUsageEntry
  field 4  bit_width     uint32
  field 5  noop          Noop
  field 6+ the oneof: field number == the "case" in pfisa_ops.json
```

`predication` is a **5-bit field at offset +0x1c of the generated message
struct**. A zeroed message means `PREDICATION_PREG0_IS_1` (0) — the instruction
then only executes if predicate register PREG0 is 1. **Always set it to 15
(`PREDICATION_ALWAYS`) or the kernel silently does nothing.**
`pf_bundle.py` does this after finding the offset by matching the wire path.

`Predication` values: `PREG0_IS_1..PREG14_IS_1 = 0..14`, `ALWAYS = 15`,
`PREG0_IS_0..PREG14_IS_0 = 16..30`, `NEVER = 31`.

## 3. Operand order and the vector ALU encoding

The slot encoders consume a flat operand array (present mask at `+0x10`,
32-bit operands at `+0x18 + 4*i`). For `TensorCoreVectorAlu0/1` ops the order
is **proto field order**:

| operand | field | meaning |
|---|---|---|
| 0 | `vx` | first vector source |
| 1 | `y_src` | `VectorY` selector |
| 2 | `dest` | destination vector register |
| 3 | `y_src_vreg` | second vector source when `y_src = VREG` |
| 4..6 | `vs0..vs2` | scalar sources |
| 7..12 | `imm0..imm5` | 16-bit immediates (three 32-bit slots) |

`TensorCoreVectorAlu0.vector_move` (case 17, the `vimm` mnemonic) has no `vx`;
its order is `[y_src, dest, y_src_vreg, vs0..vs2, imm0..imm5]`.

**Mask registers.** `veq`/`vgt`/... and `vlmask` write `vmdest`, a separate
mask file (`vm0..vm7` for the `vsel_vmskN` opcodes; the formatter shows `vmN`
in the disassembly). Mask ALU ops live in `TensorCoreMisc`:

| case | op | fields |
|---|---|---|
| 17 | `vmneg` | `vmsrc1`(1), `vmdest`(2) |
| 18 | `vmand` | `vmsrc1`(1), `vmdest`(2), `vmsrc2`(3) |
| 19 | `vmor` | same |
| 20 | `vmxor` | same |

`vsel_vmsk0..7` are `VectorAlu0` cases 21..28; the mask is implicit in the
case number. The formatter prints `vsel.8x128 vmN, y, vx`; the IR assumes
`dest = mask ? y : vx`.

`VectorY` (enum, 5 bits) selects the y operand. Most useful values:

| value | name | meaning |
|---|---|---|
| 0 | `VECTOR_Y_VREG` | y is vector register `y_src_vreg` |
| 1 | `VECTOR_Y_INT_ONE` | all lanes 1 |
| 2 | `VECTOR_Y_INT_NEGATIVE_ONE` | all lanes 0xffffffff |
| 3 | `VECTOR_Y_ZERO` | all lanes 0 |
| 26 | `VECTOR_Y_IMM1_IMM0` | 32-bit `(imm1 << 16) | imm0` |
| 27 | `VECTOR_Y_IMM3_IMM2` | `(imm3 << 16) | imm2` |
| 28 | `VECTOR_Y_IMM5_IMM4` | `(imm5 << 16) | imm4` |

So **any binary vector op can take an arbitrary 32-bit constant as its y
operand with no register**. `vadd d, vx, y=Imm(0x9e3779b9)` is one instruction.

### Recovered bit positions in the 51-byte bundle

`VectorAlu0` (all absolute bit indices; operand index is the proto order above):

| operand | bits |
|---|---|
| `vx` | 225..229 |
| `y_src` | 220..224 |
| `dest` | 198..202 |
| `y_src_vreg` | 203..207 |
| `vs0` / `vs1` / `vs2` | 251..255 / 246..250 / 241..245 |
| `imm0`..`imm5` | 338..353, 320..335, 304..319, 288..303, 272..287, 256..271 |

`VectorAlu1` has the same operand order at different offsets:

| operand | bits |
|---|---|
| `vx` | 182..186 |
| `y_src` | 177..181 |
| `dest` | 167..171 |
| `y_src_vreg` | 172..176 |
| `vs0` / `vs1` / `vs2` | 251..255 / 246..250 / 241..245 |
| `imm0`..`imm5` | same as above (bundle-level immediate slots) |

The six 16-bit immediate fields are **shared bundle resources**: a bundle can
carry three 32-bit immediates total, whichever slot uses them.

Opcode values (`VectorAlu0`): vadd 0, vsub 1, vand 2, vor 3, vxor 4, vmul.f32 7,
vsel_vmsk0 16 … vsel_vmsk7 23, veq.s32 32 … vle.s32 37, vector_move 31.
`VectorAlu1` opcodes are shifted (`opcode = or_value >> 3`): vshll 10, vshrl 11,
vshra 12, vrshra 13, veq.s32 …

## 4. Ops that matter for HashX

| pxc op | case | notes |
|---|---|---|
| `vector_int_add` | 6 | `dest = vx + y` |
| `vector_int_sub` | 7 | |
| `vector_and` / `or` / `xor` | 8 / 9 / 10 | |
| `vector_logical_shift_left` | 30 (ALU1) | y is the shift count |
| `vector_logical_shift_right` | 31 (ALU1) | |
| `vector_arithmetic_shift_right` | 32 (ALU1) | |
| `vector_int_equal` | 38 | writes `vmdest` — a **mask** register, not a vreg |
| `vector_int_not_equal` | 39 | ditto |
| `vector_move` (`vimm`) | 17 | y → dest; register or immediate |
| `vector_select_vmsk0..7` | 21..28 | `dest = vmskN ? vx : y` |
| `create_lane_mask` | 53 | `vmdest = lane mask` from a vector compare |
| `vector_int_add_carry_out` | 44 | sum + carry mask, useful for 64-bit add |
| `scalar_halt` | `Scalar0` case 6 | terminate |

`TensorCoreScalar0` has a full 32-bit scalar file and real branches:
`scalar_int_add` (23), `sub` (24), `and/or/xor` (25/26/27), `uint_mul` (29),
`logical_shift_left/right` (32/33), `arithmetic_shift_right` (34),
`scalar_move` (35), `int_equal..less_equal` (37..42),
`scalar_int_add_carry_out` (43), `branch_absolute` (10), `branch_relative` (11),
`branch_reg` (12). A branch is made conditional by the `predication` field — so
a scalar HashX is possible with 32 registers, `smul.u32` hardware multiply, and
real branches (no SIMD divergence, no 2× replay). Not implemented yet.

## 4b. Reading a program: the disassembler

`pf_disasm.py` calls libtpu's own printer:

```
xla::jellyfish::FormatBundleWithLocation<pxc::mnemonics::FormatterPf,
                                         TensorCoreBundle>
    (const TensorCoreBundle&, long index, const CompilerMetadata&)
    -> absl::StatusOr<std::string>        @ libtpu 0x115618a0
```

The bundle has to be a *parsed* proto message, so the tool feeds wire bytes
through `TensorCoreProgram::ParseFromArray` and walks the repeated-field
pointers. Output, verbatim from libtpu:

```
0:0x29a1: {vm19 = veq.8x128.s32 v18, $0}
0:0x8e93: {v3 = vsel.8x128 vm1, v5, v6}
0:0x64fc0: {_ = shalt}
```

This is how a Colab template becomes readable on a machine with no TPU:
`pf_template.py TMPL --dump-program prog.bin`, copy `prog.bin` back, then
`pf_disasm.py prog.bin`.

## 4c. What `--serialize` actually writes

`PJRT_Executable_Serialize` returns a **Riegeli/records** file
(`xla::TpuExecutable::Deserialize(riegeli::Reader&)`), not a protobuf. Parse it
with `pf_riegeli.py`; the 64-byte head is the block + file-signature chunk.
Records, in order: type info, `xla.DeepseaExecutableProto`,
`platforms_deepsea.jellyfish.xdb.CompilerMetadata`, two empty records, more
HLO/metadata, misc.

The tensor-core code is **not** `IsaProgramProto.pufferfish_tensorcore_program`
(field 12). The `DeepseaExecutableProto`'s `TpuCoreProgramProto` carries a tiny
sequencer proto and `memory_segments.initialized_data` (295,936 bytes on
libtpu 0.0.50, 310,784 on 0.0.54). `tpu::DecodeProgram<TensorCoreProgram>`
rejects that image at every byte offset, so the pxc encoding is produced at
load from a compact/memory form. Consequence: a serialized executable cannot be
patch-and-loaded with a hand-authored `TensorCoreProgram`.

## 5. The compiler-free path

```
challenge bytes
  └─ hashx.c            keys[4], prog[4*512], count
      └─ gen_hashx_pf   slot-IR (pf_sim.Insn)
          └─ pf_alloc   remap into the 32-entry vector register file
              ├─ pf_emit   → 51-byte bundles (libtpu slot encoders)
              └─ pf_wire   → TensorCoreProgram proto wire bytes
                              └─ pf_template  replace field 12 of a
                                 serialized TPUExecutableProto
                                  └─ hashx_pjrt --load  (PJRT deserialize,
                                     no XLA compile)
```

`pf_build.py` drives the wire path and cross-checks it against the direct slot
encoding (`python3 pf_build.py --check-only`). The check pins the proto field
numbers, the operand order and the `PREDICATION_ALWAYS` default by requiring
both paths to pack to byte-identical HBM images.

What still needs a compile: the **template** (`TPUExecutableProto`) carries the
sequencer program, channel program, memory-segment table and allocator
metadata, which are not authored here. One 25-second compile on Colab produces
the template; after that every program is a field-12 patch + deserialize.

## 6. Interfaces used from libtpu

| thing | address (0.0.54) |
|---|---|
| `EncodeImpl` VectorAlu0 / VectorAlu1 | `0x1272e540` / `0x1272fbe0` |
| `EncodeImpl` Scalar0 / Scalar1 | `0x1272a5e0` / `0x1272cf20` |
| `EncoderPfTensorCore::EncodeBundleInternal` | `0x126c27f0` |
| `EncodeProgramForHbmInternal` | `0x126c28e0` |
| `DecodeProgram<TensorCoreProgram>` | `0x12680560` |
| `TensorCoreProgram` ctor / ParseFromArray | `0x12945890` / `0x1402e7f0` |

`pfisa_runtime.py` finds the PIE base from `/proc/self/maps`; `pfisa_extract.py`
re-derives the encoder addresses and case table for a different wheel.

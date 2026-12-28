# Viperfish / `vxc` TensorCore ISA — complete instruction reference

**Target:** `libtpu` 0.0.54, `.venv/lib/python3.13/site-packages/libtpu/libtpu.so`  
**SHA-256:** `d4397c333163bd418820902872e6635580e5f75d9a4341ed4504b0f5f27cf3c3`  
**ISA identity:** `asic_sw.deepsea.vxc.isa` / `vxc::mnemonics::FormatterVf` / `xla::viperfish` (Viperfish).  
**Scope of this catalogue:** every one of the **386** instruction oneofs in the `vxc` TensorCore proto closure, with its logical opcode (oneof field number), operand schema, and behavior.

> **Important scope distinction.** `libtpu.so` also contains the older `pxc` **Pufferfish** TensorCore ISA (51-byte bundles) and the separate `vxc.vfc` **SparseCore** ISA. They are different namespaces with different encoders and are not part of this catalogue. `vxc` is the namespace used by the 64-byte Viperfish/V5e TensorCore bundle described here.  
> `libtpu.so` also retains legacy `platforms_deepsea::jellyfish` C++ symbols because the formatter/codec templates are shared; that does not make this the Jellyfish `jfc` ISA.

This document is a logical ISA/semantics reference, not a complete bit-level encoder specification. Every opcode and operand field below is taken from the descriptors embedded in the target binary. Hardware bit positions are listed **only where they were verified**; see §5.

> **Assembler:** the complete 386-op assembler built on libtpu.so's own `vxc` encoder lives at `anubis-solver/src/google/tpu/isa/vxcasm.py`; syntax and usage are in `anubis-solver/src/google/tpu/isa/VXC_ASM.md`.

---

## 1. Method and Ghidra verification

### 1.1 Embedded descriptor closure

The 15 proto files in the `vxc` descriptor closure were carved from the shipped `libtpu.so` with `anubis-solver/src/google/tpu/isa/pfdesc.py`:

```bash
.venv/bin/python anubis-solver/src/google/tpu/isa/pfdesc.py \
  --lib .venv/lib/python3.13/site-packages/libtpu/libtpu.so \
  --proto platforms/asic_sw/lib/deepsea/vxc/common/isa/tensorcore_program.proto \
  --out /tmp/opencode/vxc_descriptors.pb
```

The closure contains the program, bundle, common encodings, and the nine instruction messages summarized below. All field names, field numbers, enum names/values, and oneof case numbers in the instruction tables come directly from those descriptors.

### 1.2 Ghidra MCP checks on `libtpu.so`

`libtpu.so` was imported headless into Ghidra 12.1.4 through GhidraMCP 7.2.0 (`function_count = 540,783`, image base `0x00100000`, `auto_analyze:false`). Native ELF symbols were preserved, so the codecs and formatter are directly addressable by name. Representative functions found by Ghidra MCP (`find_functions`) and inspected with `get_functions` / `disassemble_bytes`:

| Symbol (demangled) | Ghidra entry | Finding |
|---|---:|---|
| `asic_sw::deepsea::vxc::isa::TensorCoreVectorAlu0Encoder::Encode(...)` | `0x12858d10` | 44-byte wrapper; inserts predication nibble at output byte 38 bits 2..5, then jumps to its `EncodeImpl` at `0x12858d40`. |
| `...::TensorCoreVectorAlu0Encoder::Encode` → `EncodeImpl(...TensorCoreVectorAlu...)` | `0x12858d40` | Switch on oneof case (`[instr+0x50]`) accepts cases **5..128**; cases **129..135** hit the fatal/default path. |
| `...::TensorCoreVectorAlu1Encoder::Encode(...)` | `0x1285a040` | Predication nibble is placed in **byte 34 bits 0..3**; its `EncodeImpl` at `0x1285a070` accepts **5..128**. |
| `...::TensorCoreVectorAlu2Encoder::Encode(...)` | `0x1285b250` | Predication nibble at **bytes 29..30, bits 6..9**; `EncodeImpl` at `0x1285b280` accepts **5..128**. |
| `...::TensorCoreVectorAlu3Encoder::Encode(...)` | `0x1285c9c0` | Predication nibble at **byte 25 bits 4..7**; `EncodeImpl` at `0x1285c9f0` accepts **5..135**, so only ALU3 encodes EUP ops 129..135. |
| `...::TensorCoreScalarAlu0Encoder::Encode(...)` | `0x12853a80` | Switch accepts scalar cases **6..76** only. |
| `...::TensorCoreScalarAlu1Encoder::Encode(...)` | `0x12854e40` | Switch accepts scalar cases **6..82** (all scalar ops). |
| `...::TensorCoreVectorExtended0Encoder::Encode(...)` | `0x128665c0` | `EncodeImpl` at `0x128665f0` accepts cases **5..102** (all extended ops). |
| `...::TensorCoreVectorLoad0Encoder::Encode(...)` | `0x1286ef40` | Its switch accepts only cases **5..12**; the other load slots implement other subsets. |
| `vxc::mnemonics::FormatterVf::FormatBundle(...)` | `0x11703a10` | Disassembler/formatter for this ISA (Ghidra address; file RVA `0x11603a10`). |

The formatter/symbol evidence also identifies the ISA as Viperfish: `vxc::mnemonics::FormatterVf`, `vxc::mnemonics::ProtoToEnv...Generated`, and `xla::viperfish::ViperfishTensorCore` symbols are present. `pufferfish::isa::EncoderPfTensorCore` is a separate codec (the `pxc` ISA).

### 1.3 Ghidra-derived predication placement

For every Vector ALU slot wrapper, the instruction message field at `+0x1c` (the 4-bit predication enum) is merged into a slot-specific position in the output bundle:

| Slot | Bundle byte(s) | Bit position |
|---|---:|---|
| Vector ALU 0 | 38 | bits 2..5 (`mask 0x3c`) |
| Vector ALU 1 | 34 | bits 0..3 (low nibble) |
| Vector ALU 2 | 29..30 | bits 6..9 of the little-endian word at byte 29 |
| Vector ALU 3 | 25 | bits 4..7 (high nibble) |

Scalar ALU predication is merged into byte 62 for Scalar0 and byte 59 for Scalar1 by their encoder wrappers; Extended0 predication goes into byte 8 low nibble. These are static disassembly facts and explain why byte 34 can simultaneously carry Vector ALU 0 operand bits (high nibble, reported by the issue/silicon probes as `x`) and Vector ALU 1 predication (low nibble).

---

## 2. Bundle and slot architecture

`TensorCoreProgram` is a repeated list of `TensorCoreBundle`. The VXC bundle is **64 bytes** in the shipped codec and in HBM (one bundle per 64-byte HBM chunk).

### 2.1 `TensorCoreBundle` fields

| Bundle field | Type | Meaning / effective slot |
|---:|---|---|
| 1 | `TensorCoreVectorAlu` | `vector_alu_0` — Vector ALU slot 0 |
| 2 | `TensorCoreVectorAlu` | `vector_alu_1` — Vector ALU slot 1 |
| 3 | `TensorCoreVectorAlu` | `vector_alu_2` — Vector ALU slot 2 |
| 4 | `TensorCoreVectorAlu` | `vector_alu_3` — Vector ALU slot 3 (only slot supporting EUP ops 129..135) |
| 5 | `TensorCoreVectorExtended` | `vector_extended_0` — MXU/XLU slot 0 |
| 6 | `TensorCoreVectorExtended` | `vector_extended_1` — MXU/XLU slot 1 |
| 7 | `TensorCoreVectorResult` | `vector_result_0` — result FIFO pop slot 0 |
| 8 | `TensorCoreVectorResult` | `vector_result_1` — result FIFO pop slot 1 |
| 9 | `ScalarSubBundle` | `scalar_alu` (oneof `scalar_instruction`): holds `scalar_alu_0` and `scalar_alu_1`, two Scalar ALU slots |
| 10 | `TensorCoreDma` | `dma` (other arm of `scalar_instruction` oneof; mutually exclusive with field 9) |
| 11 | `TensorCoreVectorLoad` | `vector_load_0` — load/sync/system slot 0 |
| 12 | `TensorCoreVectorLoad` | `vector_load_1` — load slot 1 |
| 13 | `TensorCoreVectorLoad` | `vector_load_2` — load slot 2 |
| 14 | `TensorCoreVectorStore` | `vector_store` — Vector Store / address-register slot |
| 15 | `TensorCoreImmediates` | `immediates` — up to six immediate words (`imm_0..imm_5`) sideband |
| 16 | `TensorCoreVectorScalar` | `vector_scalar` — four scalar-to-vector values (`vs0..vs3`) sideband |

`ScalarSubBundle` is simply: field 1 `scalar_alu_0`, field 2 `scalar_alu_1`.

### 2.2 Slot envelope fields

Each instruction-bearing slot message begins with per-slot envelope fields before the oneof:

| Slot message | Envelope fields |
|---|---|
| `TensorCoreScalarAlu` | `predication:Predication`, `predication_inversion:bool`, `latency:u32`, `resource_usage[]`, `bit_width:u32`, then oneof `inst` |
| `TensorCoreDma` | `predication:Predication`, `predication_inversion:bool`, `latency:u32`, `resource_usage[]`, `bit_width:u32`, then oneof `inst` |
| `TensorCoreVectorAlu` | `predication:Predication`, `latency:u32`, `resource_usage[]`, `bit_width:u32`, then oneof `inst` |
| `TensorCoreVectorExtended` | `predication:Predication`, `latency:u32`, `resource_usage[]`, `bit_width:u32`, then oneof `inst` |
| `TensorCoreVectorLoad` | `predication:Predication`, `latency:u32`, `resource_usage[]`, `bit_width:u32`, then oneof `inst` |
| `TensorCoreVectorStore` | `predication:Predication`, `latency:u32`, `resource_usage[]`, `bit_width:u32`, then oneof `inst` |
| `TensorCoreVectorResult` | `predication:Predication`, `latency:u32`, `resource_usage[]`, `bit_width:u32`, then oneof `inst` |
| `TensorCoreImmediates` | `imm_0..imm_5:u32`, `latency:u32`, `resource_usage[]`, `bit_width:u32`, then `no_instructions` |
| `TensorCoreVectorScalar` | `vs0..vs3:u32`, `latency:u32`, `resource_usage[]`, `bit_width:u32`, then `no_instructions` |

`ResourceUsageEntry` has fields `key:string`, `value:u32`. `predication_inversion` exists only on the Scalar and DMA slot messages. `resource_usage` is a repeated metadata entry, not an instruction operand.

### 2.3 Opcode numbering and `no_instructions`

The logical opcode number in every table below is the protobuf **oneof field number**. A zero/absent oneof (case 0) is not an instruction; sideband slots additionally carry an explicit `no_instructions` oneof at their highest field number. For Vector ALU slots, the measured/verified silicon encoding of the low opcodes packs `(field_number - 2)` into opcode bits (e.g. field 5 `vector_integer_add` produces byte 37 = `0x18`, field 7 `vector_integer_multiply` produces `0x28`), with element-width/subtype bits in the low portion; the full 131-op table uses additional bits for higher opcodes. This document preserves the exact oneof/encoder case numbers, which are the canonical dispatch values inside `libtpu.so`.

---

## 3. Shared operand encodings

These enums are referenced by the instruction tables. Values are the numeric encodings.

- **`Predication`**: PREDICATION_PREG0_IS_1=0, PREDICATION_PREG1_IS_1=1, PREDICATION_PREG2_IS_1=2, PREDICATION_PREG3_IS_1=3, PREDICATION_PREG4_IS_1=4, PREDICATION_PREG5_IS_1=5, PREDICATION_PREG6_IS_1=6, PREDICATION_PREG7_IS_1=7, PREDICATION_PREG8_IS_1=8, PREDICATION_PREG9_IS_1=9, PREDICATION_PREG10_IS_1=10, PREDICATION_PREG11_IS_1=11, PREDICATION_PREG12_IS_1=12, PREDICATION_PREG13_IS_1=13, PREDICATION_ALWAYS=14, PREDICATION_NEVER=15
- **`PredicationOr`**: PREDICATION_OR_PREG0_IS_1=0, PREDICATION_OR_PREG1_IS_1=1, PREDICATION_OR_PREG2_IS_1=2, PREDICATION_OR_PREG3_IS_1=3, PREDICATION_OR_PREG4_IS_1=4, PREDICATION_OR_PREG5_IS_1=5, PREDICATION_OR_PREG6_IS_1=6, PREDICATION_OR_PREG7_IS_1=7, PREDICATION_OR_PREG8_IS_1=8, PREDICATION_OR_PREG9_IS_1=9, PREDICATION_OR_PREG10_IS_1=10, PREDICATION_OR_PREG11_IS_1=11, PREDICATION_OR_PREG12_IS_1=12, PREDICATION_OR_PREG13_IS_1=13, PREDICATION_OR_ALWAYS=14, PREDICATION_OR_NEVER=15, PREDICATION_OR_PREG0_IS_0=16, PREDICATION_OR_PREG1_IS_0=17, PREDICATION_OR_PREG2_IS_0=18, PREDICATION_OR_PREG3_IS_0=19, PREDICATION_OR_PREG4_IS_0=20, PREDICATION_OR_PREG5_IS_0=21, PREDICATION_OR_PREG6_IS_0=22, PREDICATION_OR_PREG7_IS_0=23, PREDICATION_OR_PREG8_IS_0=24, PREDICATION_OR_PREG9_IS_0=25, PREDICATION_OR_PREG10_IS_0=26, PREDICATION_OR_PREG11_IS_0=27, PREDICATION_OR_PREG12_IS_0=28, PREDICATION_OR_PREG13_IS_0=29, PREDICATION_OR_INVERTED_ALWAYS=30, PREDICATION_OR_INVERTED_NEVER=31
- **`PredicateDest`**: PREDICATE_DEST_PREG_0=0, PREDICATE_DEST_PREG_1=1, PREDICATE_DEST_PREG_2=2, PREDICATE_DEST_PREG_3=3, PREDICATE_DEST_PREG_4=4, PREDICATE_DEST_PREG_5=5, PREDICATE_DEST_PREG_6=6, PREDICATE_DEST_PREG_7=7, PREDICATE_DEST_PREG_8=8, PREDICATE_DEST_PREG_9=9, PREDICATE_DEST_PREG_10=10, PREDICATE_DEST_PREG_11=11, PREDICATE_DEST_PREG_12=12, PREDICATE_DEST_PREG_13=13, PREDICATE_DEST_RESERVED_0=14, PREDICATE_DEST_RESERVED_1=15
- **`VectorY`**: VECTOR_Y_VREG=0, VECTOR_Y_INT_ONE=1, VECTOR_Y_INT_NEGATIVE_ONE=2, VECTOR_Y_ZERO=3, VECTOR_Y_FLOAT_ONE=4, VECTOR_Y_FLOAT_NEGATIVE_ONE=5, VECTOR_Y_FLOAT_ONE_HALF=6, VECTOR_Y_ZERO_IMM0=7, VECTOR_Y_ZERO_IMM1=8, VECTOR_Y_ZERO_IMM2=9, VECTOR_Y_ZERO_IMM3=10, VECTOR_Y_ZERO_IMM4=11, VECTOR_Y_ZERO_IMM5=12, VECTOR_Y_ONES_IMM0=13, VECTOR_Y_ONES_IMM1=14, VECTOR_Y_ONES_IMM2=15, VECTOR_Y_ONES_IMM3=16, VECTOR_Y_ONES_IMM4=17, VECTOR_Y_ONES_IMM5=18, VECTOR_Y_IMM0_ZERO=19, VECTOR_Y_IMM1_ZERO=20, VECTOR_Y_IMM2_ZERO=21, VECTOR_Y_IMM3_ZERO=22, VECTOR_Y_IMM4_ZERO=23, VECTOR_Y_IMM5_ZERO=24, VECTOR_Y_IMM1_IMM0=25, VECTOR_Y_IMM3_IMM2=26, VECTOR_Y_IMM5_IMM4=27, VECTOR_Y_VS0=28, VECTOR_Y_VS1=29, VECTOR_Y_VS2=30, VECTOR_Y_VS3=31
- **`VectorSource`**: 0=ZERO, 1=VS0, 2=VS1, 3=VS2, 4=VS3, 5=IMM0, 6=IMM1, 7=IMM2, 8=IMM3, 9=IMM4, 10=IMM5, 11..63=RESERVED_0..RESERVED_52
- **`ScalarY`**: 0..31=SREG0..SREG31; 32=ZERO_IMM0, 33=ZERO_IMM1, 34=ZERO_IMM2, 35=ZERO_IMM3; 36=ONES_IMM0, 37=ONES_IMM1, 38=ONES_IMM2, 39=ONES_IMM3; 40=IMM0_ZERO, 41=IMM1_ZERO, 42=IMM2_ZERO, 43=IMM3_ZERO; 44=IMM1_IMM0, 45=IMM3_IMM2; 46=HEX_100, 47=NEGATIVE_ONE, 48=ZERO, 49=ONE, 50=TWO, 51=THREE, 52=FOUR, 53=FIVE, 54=SIX, 55=SEVEN, 56=EIGHT; 57=HEX_10, 58=HEX_18, 59=HEX_20, 60=HEX_30, 61=HEX_40, 62=HEX_60, 63=HEX_80
- **`SublaneMask`**: SUBLANE_MASK_ALL_ONES=0, SUBLANE_MASK_VS0=1, SUBLANE_MASK_VS1=2, SUBLANE_MASK_VS2=3, SUBLANE_MASK_VS3=4, SUBLANE_MASK_IMM0=5, SUBLANE_MASK_IMM1=6, SUBLANE_MASK_IMM2=7, SUBLANE_MASK_IMM3=8, SUBLANE_MASK_IMM4=9, SUBLANE_MASK_IMM5=10, SUBLANE_MASK_ONE=11, SUBLANE_MASK_TWO=12, SUBLANE_MASK_FOUR=13, SUBLANE_MASK_EIGHT=14, SUBLANE_MASK_SIXTEEN=15
- **`VectorStride`**: VECTOR_STRIDE_ONE=0, VECTOR_STRIDE_VS0=1, VECTOR_STRIDE_VS1=2, VECTOR_STRIDE_VS2=3, VECTOR_STRIDE_VS3=4, VECTOR_STRIDE_IMM0=5, VECTOR_STRIDE_IMM1=6, VECTOR_STRIDE_IMM2=7, VECTOR_STRIDE_IMM3=8, VECTOR_STRIDE_IMM4=9, VECTOR_STRIDE_IMM5=10, VECTOR_STRIDE_NEGATIVE_ONE=11, VECTOR_STRIDE_TWO=12, VECTOR_STRIDE_FOUR=13, VECTOR_STRIDE_EIGHT=14, VECTOR_STRIDE_SIXTEEN=15
- **`VectorShuffle`**: VECTOR_SHUFFLE_RESERVED=0, VECTOR_SHUFFLE_VS0=1, VECTOR_SHUFFLE_VS1=2, VECTOR_SHUFFLE_VS2=3, VECTOR_SHUFFLE_VS3=4, VECTOR_SHUFFLE_IMM1_IMM0=5, VECTOR_SHUFFLE_IMM3_IMM2=6, VECTOR_SHUFFLE_IMM5_IMM4=7, VECTOR_SHUFFLE_DESCENDING_PATTERN_0=8, VECTOR_SHUFFLE_DESCENDING_PATTERN_1=9, VECTOR_SHUFFLE_DESCENDING_PATTERN_2=10, VECTOR_SHUFFLE_DESCENDING_PATTERN_3=11, VECTOR_SHUFFLE_DESCENDING_PATTERN_4=12, VECTOR_SHUFFLE_DESCENDING_PATTERN_5=13, VECTOR_SHUFFLE_DESCENDING_PATTERN_6=14, VECTOR_SHUFFLE_DESCENDING_PATTERN_7=15
- **`VectorBase`**: VECTOR_BASE_VS0=0, VECTOR_BASE_VS1=1, VECTOR_BASE_VS2=2, VECTOR_BASE_VS3=3
- **`VectorOffset`**: VECTOR_OFFSET_ZERO=0, VECTOR_OFFSET_IMM0=1, VECTOR_OFFSET_IMM1=2, VECTOR_OFFSET_IMM2=3, VECTOR_OFFSET_IMM3=4, VECTOR_OFFSET_IMM4=5, VECTOR_OFFSET_IMM5=6, VECTOR_OFFSET_INVALID=7
- **`Operand`**: OPERAND_ZERO=0, OPERAND_VS0=1, OPERAND_VS1=2, OPERAND_VS2=3, OPERAND_VS3=4, OPERAND_IMM0=5, OPERAND_IMM1=6, OPERAND_IMM2=7, OPERAND_IMM3=8, OPERAND_IMM4=9, OPERAND_IMM5=10, OPERAND_RESERVED_0=11, OPERAND_RESERVED_1=12, OPERAND_RESERVED_2=13, OPERAND_RESERVED_3=14, OPERAND_RESERVED_4=15
- **`LaneBroadcastConstantEncoding`**: LANE_BROADCAST_CONSTANT_ENCODING_RAW_0=0, LANE_BROADCAST_CONSTANT_ENCODING_VS0=1, LANE_BROADCAST_CONSTANT_ENCODING_VS1=2, LANE_BROADCAST_CONSTANT_ENCODING_VS2=3, LANE_BROADCAST_CONSTANT_ENCODING_VS3=4, LANE_BROADCAST_CONSTANT_ENCODING_IMM0=5, LANE_BROADCAST_CONSTANT_ENCODING_IMM1=6, LANE_BROADCAST_CONSTANT_ENCODING_IMM2=7, LANE_BROADCAST_CONSTANT_ENCODING_IMM3=8, LANE_BROADCAST_CONSTANT_ENCODING_IMM4=9, LANE_BROADCAST_CONSTANT_ENCODING_IMM5=10, LANE_BROADCAST_CONSTANT_ENCODING_RESERVED_0=11, LANE_BROADCAST_CONSTANT_ENCODING_RESERVED_1=12, LANE_BROADCAST_CONSTANT_ENCODING_RESERVED_2=13, LANE_BROADCAST_CONSTANT_ENCODING_RESERVED_3=14, LANE_BROADCAST_CONSTANT_ENCODING_RESERVED_4=15
- **`LaneRotateSpecifierEncoding`**: LANE_ROTATE_SPECIFIER_ENCODING_RAW_1=0, LANE_ROTATE_SPECIFIER_ENCODING_VS0=1, LANE_ROTATE_SPECIFIER_ENCODING_VS1=2, LANE_ROTATE_SPECIFIER_ENCODING_VS2=3, LANE_ROTATE_SPECIFIER_ENCODING_VS3=4, LANE_ROTATE_SPECIFIER_ENCODING_IMM0=5, LANE_ROTATE_SPECIFIER_ENCODING_IMM1=6, LANE_ROTATE_SPECIFIER_ENCODING_IMM2=7, LANE_ROTATE_SPECIFIER_ENCODING_IMM3=8, LANE_ROTATE_SPECIFIER_ENCODING_IMM4=9, LANE_ROTATE_SPECIFIER_ENCODING_IMM5=10, LANE_ROTATE_SPECIFIER_ENCODING_RAW_64=11, LANE_ROTATE_SPECIFIER_ENCODING_RAW_48=12, LANE_ROTATE_SPECIFIER_ENCODING_RAW_32=13, LANE_ROTATE_SPECIFIER_ENCODING_RAW_16=14, LANE_ROTATE_SPECIFIER_ENCODING_RAW_8=15
- **`MatrixWidthEncoding`**: MATRIX_WIDTH_ENCODING_WIDTH_128=0, MATRIX_WIDTH_ENCODING_WIDTH_VS0=1, MATRIX_WIDTH_ENCODING_WIDTH_VS1=2, MATRIX_WIDTH_ENCODING_WIDTH_VS2=3, MATRIX_WIDTH_ENCODING_WIDTH_VS3=4, MATRIX_WIDTH_ENCODING_WIDTH_IMM0=5, MATRIX_WIDTH_ENCODING_WIDTH_IMM1=6, MATRIX_WIDTH_ENCODING_WIDTH_IMM2=7, MATRIX_WIDTH_ENCODING_WIDTH_IMM3=8, MATRIX_WIDTH_ENCODING_WIDTH_IMM4=9, MATRIX_WIDTH_ENCODING_WIDTH_IMM5=10, MATRIX_WIDTH_ENCODING_WIDTH_64=11, MATRIX_WIDTH_ENCODING_WIDTH_32=12, MATRIX_WIDTH_ENCODING_WIDTH_16=13, MATRIX_WIDTH_ENCODING_WIDTH_8=14, MATRIX_WIDTH_ENCODING_RESERVED=15
- **`MatpushTarget`**: MATPUSH_TARGET_MSRA=0, MATPUSH_TARGET_MSRB=1
- **`VexSourcePortEncoding`**: VEX_SOURCE_PORT_ENCODING_VST_SOURCE=0, VEX_SOURCE_PORT_ENCODING_V0_Y_VREG=1, VEX_SOURCE_PORT_ENCODING_V0_X=2, VEX_SOURCE_PORT_ENCODING_V1_Y_VREG=3, VEX_SOURCE_PORT_ENCODING_V1_X=4, VEX_SOURCE_PORT_ENCODING_V2_Y_VREG=5, VEX_SOURCE_PORT_ENCODING_V2_X=6, VEX_SOURCE_PORT_ENCODING_V3_Y_VREG=7
- **`DmaCoreId`**: DMA_CORE_ID_RESERVED_SELF=0, DMA_CORE_ID_NON_CORE=1, DMA_CORE_ID_TENSOR_CORE_0=2, DMA_CORE_ID_TENSOR_CORE_1=3, DMA_CORE_ID_SPARSE_CORE_0=4, DMA_CORE_ID_SPARSE_CORE_1=5, DMA_CORE_ID_SPARSE_CORE_2=6, DMA_CORE_ID_SPARSE_CORE_3=7
- **`DmaDestOpcode`**: DMA_DEST_OPCODE_WRITE=0, DMA_DEST_OPCODE_WRITE_4B=1, DMA_DEST_OPCODE_COMPARE_AND_SWAP=2, DMA_DEST_OPCODE_READ_AND_ADD=3
- **`DmaSourceOpcode`**: DMA_SOURCE_OPCODE_READ=0, DMA_SOURCE_OPCODE_RESERVED=1, DMA_SOURCE_OPCODE_INSTRUCTION_MEMSET=2, DMA_SOURCE_OPCODE_DATA_MEMSET=3
- **`DmaMemoryId`**: DMA_MEMORY_ID_HBM=0, DMA_MEMORY_ID_SPMEM=0, DMA_MEMORY_ID_VMEM=0, DMA_MEMORY_ID_HOST=1, DMA_MEMORY_ID_SMEM=1, DMA_MEMORY_ID_IMEM=2, DMA_MEMORY_ID_SIMEM=2, DMA_MEMORY_ID_VMEM_ALL=2, DMA_MEMORY_ID_TIMEM=3
- **`DmaType`**: DMA_TYPE_LOCAL_OR_HOST=0, DMA_TYPE_REMOTE_UNICAST=1
- **`SyncMode`**: SYNC_MODE_32B_WORD=0, SYNC_MODE_DESCRIPTOR=1
- **`RelaxedOrdering`**: RELAXED_ORDERING_DISABLED=0, RELAXED_ORDERING_ENABLED=1

The `VectorY` selector is the key to vector-ALU y operands: `0` means the second source is the register field `y_vreg`; constants/selectors such as `3=ZERO`, `1=INT_ONE`, `25=IMM1_IMM0`, etc. supply the y operand without consuming a vector register. `ScalarY` similarly selects either scalar regs 0..31 or a constant/immediate pair. `Operand` (16 values) encodes zero, `VS0..VS3`, `IMM0..IMM5`, or reserved values (`VectorSource` is the 64-value selector).

### 3.1 Operand schema shorthand used in the tables

- For **Vector ALU**: `dest, x, y` means fields `dest:u32, x:u32, y_src:VectorY, y_vreg:u32`; `dest, x` and `dest, y` are the obvious field subsets. The element type/width is selected by the instruction's type/sub-opcode encoding, not by a separate proto field.
- For **Vector Extended**:
  - `mat` = `vex_source:VexSourcePortEncoding, mxu:u32, vst_source:u32, v0_y_vreg:u32, v0_x:u32, v1_y_vreg:u32, v1_x:u32, v2_y_vreg:u32, v2_x:u32, v3_y_vreg:u32`
  - `mat + vmsk` = the above plus `vmsk:u32`; `mat + lmr_width` = the above plus `lmr_width:u32`.
  - `pushmat` = `vex_source:VexSourcePortEncoding, mxu_unit:u32, transpose:bool, target:MatpushTarget, vst_source:u32, v0_y_vreg:u32, v0_x:u32, v1_y_vreg:u32, v1_x:u32, v2_y_vreg:u32, v2_x:u32, v3_y_vreg:u32`; `pushmat + vmsk` adds `vmsk:u32`.
  - `xlu` = `vex_source:VexSourcePortEncoding, xlu_unit:u32, vst_source:u32, v0_y_vreg:u32, v0_x:u32, v1_y_vreg:u32, v1_x:u32, v2_y_vreg:u32, v2_x:u32, v3_y_vreg:u32`; variants add `matrix_width:MatrixWidthEncoding`, `rotate_specifier:LaneRotateSpecifierEncoding`, or `lane_number:LaneBroadcastConstantEncoding`.
  - `ports` = `vex_source, vst_source, v0_y_vreg, v0_x, v1_y_vreg, v1_x, v2_y_vreg, v2_x, v3_y_vreg` (no unit field).
- Other slots list exact **field:type** pairs (`u32` = `uint32`).

---

## 4. Complete instruction catalogue

### 4.1 Scalar ALU — `TensorCoreScalarAlu` (77 ops)

Bundle placement: scalar_alu_0 / scalar_alu_1 (inside bundle field 9, `ScalarSubBundle`).

`x` is the scalar register source encoded in the instruction word; `y` is the `ScalarY` selector. Scalar0 supports opcodes 6..76; Scalar1 supports 6..82 (all rows below).

| Opcode | Proto oneof / instruction | Fields (proto schema) | What it does |
|---:|---|---|---|
| 6 | `halt` | `` | Stop instruction issue / halt the scalar sequencer. |
| 7 | `delay` | `delay_count:u32` | Stall the scalar pipeline for `delay_count` cycles. |
| 8 | `set_tag` | `y:ScalarY` | Write scalar value `y` to the tag register. |
| 9 | `read_register_lcc_low` | `dest:u32` | Read low 32 bits of the LCC special register into scalar `dest`. |
| 10 | `read_register_lcc_high` | `dest:u32` | Read high 32 bits of the LCC special register into scalar `dest`. |
| 11 | `read_register_gtc_low` | `dest:u32` | Read low 32 bits of the GTC special register into scalar `dest`. |
| 12 | `read_register_gtc_high` | `dest:u32` | Read high 32 bits of the GTC special register into scalar `dest`. |
| 13 | `read_register_yield_request` | `dest:u32` | Read the yield-request special register into scalar `dest`. |
| 14 | `read_register_tag` | `dest:u32` | Read the tag special register into scalar `dest`. |
| 15 | `read_register_tracemark` | `dest:u32` | Read the tracemark special register into scalar `dest`. |
| 16 | `convert_int32_to_float32` | `dest:u32, y:ScalarY` | Convert signed 32-bit integer `y` to float32; write scalar `dest`. |
| 17 | `convert_float32_to_int32` | `dest:u32, y:ScalarY` | Convert float32 `y` to signed 32-bit integer; write scalar `dest`. |
| 18 | `integer_add` | `dest:u32, y:ScalarY, x:u32` | `dest = y + x` (32-bit integer). |
| 19 | `integer_add_with_overflow_check` | `dest:u32, y:ScalarY, x:u32` | `dest = y + x`; also check/report signed overflow. |
| 20 | `integer_subtract_y_x` | `dest:u32, y:ScalarY, x:u32` | `dest = y - x` (32-bit integer). |
| 21 | `integer_subtract_y_x_with_overflow_check` | `dest:u32, y:ScalarY, x:u32` | `dest = y - x`; also check/report signed overflow. |
| 22 | `bitwise_and` | `dest:u32, y:ScalarY, x:u32` | `dest = y & x`. |
| 23 | `bitwise_or` | `dest:u32, y:ScalarY, x:u32` | `dest = y | x`. |
| 24 | `bitwise_xor` | `dest:u32, y:ScalarY, x:u32` | `dest = y ^ x`. |
| 25 | `logical_shift_left_x_by_y_places` | `dest:u32, y:ScalarY, x:u32` | `dest = x << y` (logical 32-bit left shift). |
| 26 | `arithmetic_shift_left_x_by_y_places_check_overflow` | `dest:u32, y:ScalarY, x:u32` | `dest = x << y` (arithmetic left shift) and check/report overflow. |
| 27 | `logical_shift_right_x_by_y_places` | `dest:u32, y:ScalarY, x:u32` | `dest = x >> y` (logical right shift). |
| 28 | `arithmetic_shift_right_x_by_y_places` | `dest:u32, y:ScalarY, x:u32` | `dest = x >> y` (arithmetic/sign-propagating right shift). |
| 29 | `max_of_two_floating_point_values` | `dest:u32, y:ScalarY, x:u32` | `dest = max_f32(y, x)`. |
| 30 | `min_of_two_floating_point_values` | `dest:u32, y:ScalarY, x:u32` | `dest = min_f32(y, x)`. |
| 31 | `max_of_two_unsigned_int_values` | `dest:u32, y:ScalarY, x:u32` | `dest = max_u32(y, x)`. |
| 32 | `min_of_two_unsigned_int_values` | `dest:u32, y:ScalarY, x:u32` | `dest = min_u32(y, x)`. |
| 33 | `move_y` | `dest:u32, y:ScalarY` | `dest = y`. |
| 34 | `count_leading_zeros` | `dest:u32, y:ScalarY` | `dest = clz(y)` (32-bit count leading zeros). |
| 35 | `ceiling` | `dest:u32, y:ScalarY` | `dest = ceil(y)` in floating-point. |
| 36 | `floor` | `dest:u32, y:ScalarY` | `dest = floor(y)` in floating-point. |
| 37 | `compare_floating_point_eq` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` from float32 test `y == x`. |
| 38 | `compare_floating_point_neq` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` from float32 test `y != x`. |
| 39 | `compare_floating_point_gt` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` from float32 test `y > x`. |
| 40 | `compare_floating_point_gte` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` from float32 test `y >= x`. |
| 41 | `compare_floating_point_lt` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` from float32 test `y < x`. |
| 42 | `compare_floating_point_lte` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` from float32 test `y <= x`. |
| 43 | `is_inf_or_nan` | `pdst:PredicateDest, x:u32` | Set predicate `pdst` if scalar `x` is infinity or NaN. |
| 44 | `halt_yield` | `` | Halt/yield the scalar thread until it is resumed. |
| 45 | `halt_yield_conditional` | `` | Conditional halt/yield (gated by instruction predication). |
| 46 | `compare_integer_eq` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` from integer test `y == x`. |
| 47 | `compare_integer_ne` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` from integer test `y != x`. |
| 48 | `compare_signed_integer_gt` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` from signed test `y > x`. |
| 49 | `compare_signed_integer_gte` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` from signed test `y >= x`. |
| 50 | `compare_signed_integer_lt` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` from signed test `y < x`. |
| 51 | `compare_signed_integer_lte` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` from signed test `y <= x`. |
| 52 | `compare_unsigned_integer_gt` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` from unsigned test `y > x`. |
| 53 | `compare_unsigned_integer_gte` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` from unsigned test `y >= x`. |
| 54 | `compare_unsigned_integer_lt` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` from unsigned test `y < x`. |
| 55 | `compare_unsigned_integer_lte` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` from unsigned test `y <= x`. |
| 56 | `carry_out_from_integer_unsigned` | `pdst:PredicateDest, y:ScalarY, x:u32` | Set predicate `pdst` to the carry-out of unsigned `y + x`. |
| 57 | `predicate_or` | `px:PredicationOr, py:PredicationOr, pdst:PredicateDest` | Combine predicate conditions: `pdst = px | py`. |
| 58 | `pop_v2s` | `dest:u32` | Pop one entry from the V2S (vector-to-scalar) FIFO into `dest`. |
| 59 | `pop_drf` | `dest:u32` | Pop one entry from the DRF FIFO into `dest`. |
| 60 | `pop_sfrf` | `dest:u32` | Pop one entry from the SFRF FIFO into `dest`. |
| 61 | `pop_sccf` | `dest:u32` | Pop one entry from the SCCF FIFO into `dest`. |
| 62 | `push_sccf` | `y:ScalarY` | Push scalar `y` onto the SCCF FIFO. |
| 63 | `scalar_fence` | `` | Scalar memory/ordering fence. |
| 64 | `read_register_tcid` | `dest:u32` | Read the tensor-core ID (`TCID`) special register into scalar `dest`. |
| 65 | `branch_absolute` | `` | Unconditional branch to an absolute target address. |
| 66 | `branch_relative` | `` | Relative branch to PC + encoded offset. |
| 67 | `branch_sreg` | `x:u32` | Indirect branch to address held in scalar register `x`. |
| 68 | `call_absolute` | `dest:u32` | Call absolute target and save return address in scalar `dest`. |
| 69 | `call_relative` | `dest:u32` | Call PC-relative target and save return address in `dest`. |
| 70 | `call_sreg` | `dest:u32, x:u32` | Call target from scalar `x`, saving return address in `dest`. |
| 71 | `floating_point_multiply` | `dest:u32, y:ScalarY, x:u32` | `dest = y * x` (float32). |
| 72 | `multiply_32_bit_integers` | `dest:u32, y:ScalarY, x:u32` | `dest = y * x` (low 32 bits of integer multiply). |
| 73 | `multiply_32_bit_unsigned_ints_returning_high_half` | `dest:u32, y:ScalarY, x:u32` | `dest` = high 32 bits of unsigned `y * x`. |
| 74 | `divide_with_remainder_x_y_push_quotient` | `y:ScalarY, x:u32` | Divide `x` by `y` and push the quotient. |
| 75 | `divide_with_remainder_x_y_push_remainder` | `y:ScalarY, x:u32` | Divide `x` by `y` and push the remainder. |
| 76 | `divide_with_remainder_x_y` | `y:ScalarY, x:u32` | Divide `x` by `y` producing both quotient and remainder. |
| 77 | `scalar_store_x_to_smem_y` | `x:u32, y:ScalarY` | Store scalar `x` into shared memory addressed by `y`. |
| 78 | `descriptor_based_dma` | `y:ScalarY` | Issue a DMA described by the descriptor selected by scalar `y`. |
| 79 | `floating_point_add` | `dest:u32, y:ScalarY, x:u32` | `dest = y + x` (float32). |
| 80 | `floating_point_subtract_y_x` | `dest:u32, y:ScalarY, x:u32` | `dest = y - x` (float32). |
| 81 | `scalar_load_smem_y` | `dest:u32, y:ScalarY` | Load scalar `dest` from shared memory addressed by `y`. |
| 82 | `scalar_load_smem_x_y` | `dest:u32, x:u32, y:ScalarY` | Load scalar `dest` from shared memory addressed by `x + y`. |

### 4.2 Vector ALU — `TensorCoreVectorAlu` (131 ops)

Bundle placement: vector_alu_0..3 (bundle fields 1..4).

Operand note: `y` resolves through `VectorY` (`y_src`); when `y_src == VECTOR_Y_VREG`, the vector register number is `y_vreg`. EUP ops **129..135** are accepted only by the `VectorAlu3` encoder (see §1.2).

| Opcode | Proto oneof / instruction | Fields (proto schema) | What it does |
|---:|---|---|---|
| 5 | `vector_integer_add` | `dest, x, y` | Lane-wise `dest = x + y` (integer). |
| 6 | `vector_integer_subtract` | `dest, x, y` | Lane-wise `dest = x - y` (integer). |
| 7 | `vector_integer_multiply` | `dest, x, y` | Lane-wise `dest = x * y` (integer). |
| 8 | `vector_bitwise_and` | `dest, x, y` | Lane-wise `dest = x & y`. |
| 9 | `vector_bitwise_or` | `dest, x, y` | Lane-wise `dest = x | y`. |
| 10 | `vector_bitwise_xor` | `dest, x, y` | Lane-wise `dest = x ^ y`. |
| 11 | `vector_logical_shift_left` | `dest, x, y` | Lane-wise `dest = x << y` (logical). |
| 12 | `vector_logical_shift_right` | `dest, x, y` | Lane-wise `dest = x >> y` (logical). |
| 13 | `vector_arithmetic_shift_right` | `dest, x, y` | Lane-wise `dest = x >> y` (arithmetic/sign-propagating). |
| 14 | `vector_population_count` | `dest, x` | Lane-wise population count of `x`. |
| 15 | `vector_count_leading_zeros` | `dest, x` | Lane-wise count-leading-zeros of `x`. |
| 16 | `vector_float_add` | `dest, x, y` | Lane-wise `dest = x + y` (floating-point). |
| 17 | `vector_float_subtract` | `dest, x, y` | Lane-wise `dest = x - y` (floating-point). |
| 18 | `vector_float_multiply` | `dest, x, y` | Lane-wise `dest = x * y` (floating-point). |
| 19 | `vector_float_max` | `dest, x, y` | Lane-wise floating-point `max(x, y)`. |
| 20 | `vector_float_min` | `dest, x, y` | Lane-wise floating-point `min(x, y)`. |
| 21 | `vector_relux` | `dest, x, y` | Lane-wise `relux` (rectified-linear style activation) on `x` with `y`. |
| 22 | `vector_clamp` | `dest, x, y` | Lane-wise clamp of `x` using `y` as the bound/clamp specification. |
| 23 | `vector_ceiling` | `dest, x` | Lane-wise floating-point ceiling of `x`. |
| 24 | `vector_floor` | `dest, x` | Lane-wise floating-point floor of `x`. |
| 25 | `vector_convert_int32_to_f32` | `dest, x` | Lane-wise convert int32 `x` to float32. |
| 26 | `vector_convert_f32_to_int32` | `dest, x` | Lane-wise convert float32 `x` to int32. |
| 27 | `vector_convert_f32_to_bf8` | `dest, x` | Lane-wise convert float32 `x` to BF8. |
| 28 | `vector_convert_f32_to_if8` | `dest, x` | Lane-wise convert float32 `x` to IF8. |
| 29 | `vector_convert_f32_to_bf16` | `dest, x` | Lane-wise convert float32 `x` to BF16. |
| 30 | `vector_convert_f32_to_hf16` | `dest, x` | Lane-wise convert float32 `x` to HF16. |
| 31 | `vector_convert_f32_to_bf8_stochastic` | `dest, x, y` | Convert float32 `x` to BF8 with stochastic rounding driven by `y`. |
| 32 | `vector_convert_f32_to_if8_stochastic` | `dest, x, y` | Convert float32 `x` to IF8 with stochastic rounding driven by `y`. |
| 33 | `vector_convert_f32_to_bf16_stochastic` | `dest, x, y` | Convert float32 `x` to BF16 with stochastic rounding driven by `y`. |
| 34 | `vector_convert_f32_to_hf16_stochastic` | `dest, x, y` | Convert float32 `x` to HF16 with stochastic rounding driven by `y`. |
| 35 | `vector_move` | `dest, y` | `dest = y` (vector register, selector, or immediate lane pattern). |
| 36 | `sublane_rotate` | `dest, x, y` | Rotate sublanes of `x` by the amount/spec selected by `y`. |
| 37 | `sublane_permute` | `dest, x, y` | Permute sublanes of `x` using selector `y`. |
| 38 | `lane_id` | `dest` | Write lane ID / lane index into `dest`. |
| 39 | `vector_select_vmsk0` | `dest, x, y` | Per-lane select between `x` and `y` controlled by vector mask `vmsk0`. |
| 40 | `vector_select_vmsk1` | `dest, x, y` | Per-lane select between `x` and `y` controlled by vector mask `vmsk1`. |
| 41 | `vector_select_vmsk2` | `dest, x, y` | Per-lane select between `x` and `y` controlled by vector mask `vmsk2`. |
| 42 | `vector_select_vmsk3` | `dest, x, y` | Per-lane select between `x` and `y` controlled by vector mask `vmsk3`. |
| 43 | `vector_select_vmsk4` | `dest, x, y` | Per-lane select between `x` and `y` controlled by vector mask `vmsk4`. |
| 44 | `vector_select_vmsk5` | `dest, x, y` | Per-lane select between `x` and `y` controlled by vector mask `vmsk5`. |
| 45 | `vector_select_vmsk6` | `dest, x, y` | Per-lane select between `x` and `y` controlled by vector mask `vmsk6`. |
| 46 | `vector_select_vmsk7` | `dest, x, y` | Per-lane select between `x` and `y` controlled by vector mask `vmsk7`. |
| 47 | `vector_select_vmsk8` | `dest, x, y` | Per-lane select between `x` and `y` controlled by vector mask `vmsk8`. |
| 48 | `vector_select_vmsk9` | `dest, x, y` | Per-lane select between `x` and `y` controlled by vector mask `vmsk9`. |
| 49 | `vector_select_vmsk10` | `dest, x, y` | Per-lane select between `x` and `y` controlled by vector mask `vmsk10`. |
| 50 | `vector_select_vmsk11` | `dest, x, y` | Per-lane select between `x` and `y` controlled by vector mask `vmsk11`. |
| 51 | `vector_select_vmsk12` | `dest, x, y` | Per-lane select between `x` and `y` controlled by vector mask `vmsk12`. |
| 52 | `vector_select_vmsk13` | `dest, x, y` | Per-lane select between `x` and `y` controlled by vector mask `vmsk13`. |
| 53 | `vector_select_vmsk14` | `dest, x, y` | Per-lane select between `x` and `y` controlled by vector mask `vmsk14`. |
| 54 | `vector_select_vmsk15` | `dest, x, y` | Per-lane select between `x` and `y` controlled by vector mask `vmsk15`. |
| 55 | `vector_select_not_vmsk0` | `dest, x, y` | Per-lane select between `x` and `y` controlled by inverted vector mask `~vmsk0`. |
| 56 | `vector_select_not_vmsk1` | `dest, x, y` | Per-lane select between `x` and `y` controlled by inverted vector mask `~vmsk1`. |
| 57 | `vector_select_not_vmsk2` | `dest, x, y` | Per-lane select between `x` and `y` controlled by inverted vector mask `~vmsk2`. |
| 58 | `vector_select_not_vmsk3` | `dest, x, y` | Per-lane select between `x` and `y` controlled by inverted vector mask `~vmsk3`. |
| 59 | `vector_select_not_vmsk4` | `dest, x, y` | Per-lane select between `x` and `y` controlled by inverted vector mask `~vmsk4`. |
| 60 | `vector_select_not_vmsk5` | `dest, x, y` | Per-lane select between `x` and `y` controlled by inverted vector mask `~vmsk5`. |
| 61 | `vector_select_not_vmsk6` | `dest, x, y` | Per-lane select between `x` and `y` controlled by inverted vector mask `~vmsk6`. |
| 62 | `vector_select_not_vmsk7` | `dest, x, y` | Per-lane select between `x` and `y` controlled by inverted vector mask `~vmsk7`. |
| 63 | `vector_select_not_vmsk8` | `dest, x, y` | Per-lane select between `x` and `y` controlled by inverted vector mask `~vmsk8`. |
| 64 | `vector_select_not_vmsk9` | `dest, x, y` | Per-lane select between `x` and `y` controlled by inverted vector mask `~vmsk9`. |
| 65 | `vector_select_not_vmsk10` | `dest, x, y` | Per-lane select between `x` and `y` controlled by inverted vector mask `~vmsk10`. |
| 66 | `vector_select_not_vmsk11` | `dest, x, y` | Per-lane select between `x` and `y` controlled by inverted vector mask `~vmsk11`. |
| 67 | `vector_select_not_vmsk12` | `dest, x, y` | Per-lane select between `x` and `y` controlled by inverted vector mask `~vmsk12`. |
| 68 | `vector_select_not_vmsk13` | `dest, x, y` | Per-lane select between `x` and `y` controlled by inverted vector mask `~vmsk13`. |
| 69 | `vector_select_not_vmsk14` | `dest, x, y` | Per-lane select between `x` and `y` controlled by inverted vector mask `~vmsk14`. |
| 70 | `vector_select_not_vmsk15` | `dest, x, y` | Per-lane select between `x` and `y` controlled by inverted vector mask `~vmsk15`. |
| 71 | `pack_bf16_interleaved` | `dest, x, y` | Pack/interleave bf16 values from `x` and `y` into `dest`. |
| 72 | `pack_16_bit_bitfield_interleaved` | `dest, x, y` | Pack/interleave 16_bit_bitfield values from `x` and `y` into `dest`. |
| 73 | `pack_8_bit_bitfield_interleaved` | `dest, x, y` | Pack/interleave 8_bit_bitfield values from `x` and `y` into `dest`. |
| 74 | `pack_4_bit_bitfield_interleaved` | `dest, x, y` | Pack/interleave 4_bit_bitfield values from `x` and `y` into `dest`. |
| 75 | `pack_bf16_compressed` | `dest, x, y` | Pack bf16 values from `x` and `y` into a compressed layout in `dest`. |
| 76 | `pack_16_bit_bitfield_compressed` | `dest, x, y` | Pack 16_bit_bitfield values from `x` and `y` into a compressed layout in `dest`. |
| 77 | `pack_8_bit_bitfield_compressed` | `dest, x, y` | Pack 8_bit_bitfield values from `x` and `y` into a compressed layout in `dest`. |
| 78 | `pack_4_bit_bitfield_compressed` | `dest, x, y` | Pack 4_bit_bitfield values from `x` and `y` into a compressed layout in `dest`. |
| 79 | `pack_2_bit_bitfield_compressed` | `dest, x, y` | Pack 2_bit_bitfield values from `x` and `y` into a compressed layout in `dest`. |
| 80 | `pack_1_bit_bitfield_compressed` | `dest, x, y` | Pack 1_bit_bitfield values from `x` and `y` into a compressed layout in `dest`. |
| 81 | `unpack_lower_bf16_interleaved` | `dest, x` | Unpack lower-half interleaved bf16 values from `x` into `dest`. |
| 82 | `unpack_upper_bf16_interleaved` | `dest, x` | Unpack upper-half interleaved bf16 values from `x` into `dest`. |
| 83 | `unpack_lower_s16_interleaved` | `dest, x` | Unpack lower-half interleaved s16 values from `x` into `dest`. |
| 84 | `unpack_upper_s16_interleaved` | `dest, x` | Unpack upper-half interleaved s16 values from `x` into `dest`. |
| 85 | `unpack_bf16_sublanes_0_3` | `dest, x` | Unpack bf16 values from sublane group 0..3 of `x` into `dest`. |
| 86 | `unpack_bf16_sublanes_4_7` | `dest, x` | Unpack bf16 values from sublane group 4..7 of `x` into `dest`. |
| 87 | `unpack_hf16_sublanes_0_3` | `dest, x` | Unpack hf16 values from sublane group 0..3 of `x` into `dest`. |
| 88 | `unpack_hf16_sublanes_4_7` | `dest, x` | Unpack hf16 values from sublane group 4..7 of `x` into `dest`. |
| 89 | `unpack_s16_sublanes_0_3` | `dest, x` | Unpack s16 values from sublane group 0..3 of `x` into `dest`. |
| 90 | `unpack_s16_sublanes_4_7` | `dest, x` | Unpack s16 values from sublane group 4..7 of `x` into `dest`. |
| 91 | `unpack_bf8_sublanes_0_1` | `dest, x` | Unpack bf8 values from sublane group 0..1 of `x` into `dest`. |
| 92 | `unpack_bf8_sublanes_2_3` | `dest, x` | Unpack bf8 values from sublane group 2..3 of `x` into `dest`. |
| 93 | `unpack_bf8_sublanes_4_5` | `dest, x` | Unpack bf8 values from sublane group 4..5 of `x` into `dest`. |
| 94 | `unpack_bf8_sublanes_6_7` | `dest, x` | Unpack bf8 values from sublane group 6..7 of `x` into `dest`. |
| 95 | `unpack_s8_sublanes_0_1` | `dest, x` | Unpack s8 values from sublane group 0..1 of `x` into `dest`. |
| 96 | `unpack_s8_sublanes_2_3` | `dest, x` | Unpack s8 values from sublane group 2..3 of `x` into `dest`. |
| 97 | `unpack_s8_sublanes_4_5` | `dest, x` | Unpack s8 values from sublane group 4..5 of `x` into `dest`. |
| 98 | `unpack_s8_sublanes_6_7` | `dest, x` | Unpack s8 values from sublane group 6..7 of `x` into `dest`. |
| 99 | `unpack_s4_sublanes_0_3` | `dest, x` | Unpack s4 values from sublane group 0..3 of `x` into `dest`. |
| 100 | `unpack_s4_sublanes_4_7` | `dest, x` | Unpack s4 values from sublane group 4..7 of `x` into `dest`. |
| 101 | `unpack_s2_sublanes_0_3` | `dest, x` | Unpack s2 values from sublane group 0..3 of `x` into `dest`. |
| 102 | `unpack_s2_sublanes_4_7` | `dest, x` | Unpack s2 values from sublane group 4..7 of `x` into `dest`. |
| 103 | `unpack_s1_sublanes_0_3` | `dest, x` | Unpack s1 values from sublane group 0..3 of `x` into `dest`. |
| 104 | `unpack_s1_sublanes_4_7` | `dest, x` | Unpack s1 values from sublane group 4..7 of `x` into `dest`. |
| 105 | `unpack_if8_sublanes_0_1` | `dest, x` | Unpack if8 values from sublane group 0..1 of `x` into `dest`. |
| 106 | `unpack_if8_sublanes_2_3` | `dest, x` | Unpack if8 values from sublane group 2..3 of `x` into `dest`. |
| 107 | `unpack_if8_sublanes_4_5` | `dest, x` | Unpack if8 values from sublane group 4..5 of `x` into `dest`. |
| 108 | `unpack_if8_sublanes_6_7` | `dest, x` | Unpack if8 values from sublane group 6..7 of `x` into `dest`. |
| 109 | `vector_classify` | `dest, x, y` | Classify lanes of `x` using category/selector `y`. |
| 110 | `vector_integer_eq` | `dest, x, y` | Lane-wise integer equality `x == y`; boolean result in `dest`. |
| 111 | `vector_integer_neq` | `dest, x, y` | Lane-wise integer inequality `x != y`; boolean result in `dest`. |
| 112 | `vector_integer_gt` | `dest, x, y` | Lane-wise integer comparison `x > y`; boolean result in `dest`. |
| 113 | `vector_integer_gte` | `dest, x, y` | Lane-wise integer comparison `x >= y`; boolean result in `dest`. |
| 114 | `vector_integer_lt` | `dest, x, y` | Lane-wise integer comparison `x < y`; boolean result in `dest`. |
| 115 | `vector_integer_lte` | `dest, x, y` | Lane-wise integer comparison `x <= y`; boolean result in `dest`. |
| 116 | `vector_integer_carry` | `dest, x, y` | Lane-wise carry-out from integer `x + y`. |
| 117 | `create_sublane_mask` | `dest, y` | Create a per-lane sublane mask from `y`. |
| 118 | `vector_float_eq` | `dest, x, y` | Lane-wise float equality `x == y`; result in `dest`. |
| 119 | `vector_float_neq` | `dest, x, y` | Lane-wise float inequality `x != y`; result in `dest`. |
| 120 | `vector_float_gt` | `dest, x, y` | Lane-wise float comparison `x > y`; result in `dest`. |
| 121 | `vector_float_gte` | `dest, x, y` | Lane-wise float comparison `x >= y`; result in `dest`. |
| 122 | `vector_float_lt` | `dest, x, y` | Lane-wise float comparison `x < y`; result in `dest`. |
| 123 | `vector_float_lte` | `dest, x, y` | Lane-wise float comparison `x <= y`; result in `dest`. |
| 124 | `vector_float_inf_or_nan` | `dest, x` | Test each lane of `x` for infinity or NaN. |
| 125 | `create_mask` | `dest, y` | Create a vector mask from `y`. |
| 126 | `vector_float_total_lt` | `dest, x, y` | Lane-wise IEEE total-order comparison `x < y`. |
| 127 | `vector_float_total_lte` | `dest, x, y` | Lane-wise IEEE total-order comparison `x <= y`. |
| 128 | `byte_nez` | `dest, y` | Test bytes of `y` for non-zero; write result to `dest`. |
| 129 | `reciprocal_sqrt` | `x` | EUP special-function reciprocal square root of vector `x` (see `pop_eup_result`). |
| 130 | `pow_two` | `x` | EUP special-function `2^x` on vector `x` (see `pop_eup_result`). |
| 131 | `log_two` | `x` | EUP special-function `log2(x)` on vector `x` (see `pop_eup_result`). |
| 132 | `tanh` | `x` | EUP special-function `tanh(x)` on vector `x` (see `pop_eup_result`). |
| 133 | `shifted_sigmoid` | `x` | EUP special-function shifted-sigmoid on vector `x` (see `pop_eup_result`). |
| 134 | `reciprocal` | `x` | EUP special-function reciprocal `1/x` on vector `x` (see `pop_eup_result`). |
| 135 | `eup_push` | `x` | Push vector `x` into the EUP/special-function pipeline. |

### 4.3 Vector Extended / MXU + XLU — `TensorCoreVectorExtended` (98 ops)

Bundle placement: vector_extended_0..1 (bundle fields 5..6).

All matrix operations use the four vector source ports encoded in the `v0..v3` fields and one of the MXU/XLU units; see §3.1 for the exact shared field lists.

| Opcode | Proto oneof / instruction | Fields (proto schema) | What it does |
|---:|---|---|---|
| 5 | `noop` | `` | No operation in this vector-extended slot. |
| 6 | `matrix_multiply_f32_rounded` | `mat` | F32 (rounded) matrix multiply on the MXU using the vector source ports. |
| 7 | `matrix_multiply_f32_rounded_lgmr_msra` | `mat` | F32 (rounded) matrix multiply on the MXU using the vector source ports, LGMR->MSRA path. |
| 8 | `matrix_multiply_f32_rounded_lgmr_msrb` | `mat` | F32 (rounded) matrix multiply on the MXU using the vector source ports, LGMR->MSRB path. |
| 9 | `matrix_multiply_f32_rounded_masked` | `mat + vmsk` | F32 (rounded) matrix multiply on the MXU using the vector source ports, masked by `vmsk`. |
| 10 | `matrix_multiply_f32_rounded_lgmr_msra_masked` | `mat + vmsk` | F32 (rounded) matrix multiply on the MXU using the vector source ports, LGMR->MSRA path, masked by `vmsk`. |
| 11 | `matrix_multiply_f32_rounded_lgmr_msrb_masked` | `mat + vmsk` | F32 (rounded) matrix multiply on the MXU using the vector source ports, LGMR->MSRB path, masked by `vmsk`. |
| 12 | `matrix_multiply_bf16` | `mat` | BF16 matrix multiply on the MXU using the vector source ports. |
| 13 | `matrix_multiply_bf16_lgmr_msra` | `mat` | BF16 matrix multiply on the MXU using the vector source ports, LGMR->MSRA path. |
| 14 | `matrix_multiply_bf16_lgmr_msrb` | `mat` | BF16 matrix multiply on the MXU using the vector source ports, LGMR->MSRB path. |
| 15 | `matrix_multiply_bf16_masked` | `mat + vmsk` | BF16 matrix multiply on the MXU using the vector source ports, masked by `vmsk`. |
| 16 | `matrix_multiply_bf16_lgmr_msra_masked` | `mat + vmsk` | BF16 matrix multiply on the MXU using the vector source ports, LGMR->MSRA path, masked by `vmsk`. |
| 17 | `matrix_multiply_bf16_lgmr_msrb_masked` | `mat + vmsk` | BF16 matrix multiply on the MXU using the vector source ports, LGMR->MSRB path, masked by `vmsk`. |
| 18 | `matrix_multiply_u8` | `mat` | U8 matrix multiply on the MXU using the vector source ports. |
| 19 | `matrix_multiply_u8_lgmr_msra` | `mat` | U8 matrix multiply on the MXU using the vector source ports, LGMR->MSRA path. |
| 20 | `matrix_multiply_u8_lgmr_msrb` | `mat` | U8 matrix multiply on the MXU using the vector source ports, LGMR->MSRB path. |
| 21 | `matrix_multiply_u8_masked` | `mat + vmsk` | U8 matrix multiply on the MXU using the vector source ports, masked by `vmsk`. |
| 22 | `matrix_multiply_u8_lgmr_msra_masked` | `mat + vmsk` | U8 matrix multiply on the MXU using the vector source ports, LGMR->MSRA path, masked by `vmsk`. |
| 23 | `matrix_multiply_u8_lgmr_msrb_masked` | `mat + vmsk` | U8 matrix multiply on the MXU using the vector source ports, LGMR->MSRB path, masked by `vmsk`. |
| 24 | `matrix_multiply_s8` | `mat` | S8 matrix multiply on the MXU using the vector source ports. |
| 25 | `matrix_multiply_s8_lgmr_msra` | `mat` | S8 matrix multiply on the MXU using the vector source ports, LGMR->MSRA path. |
| 26 | `matrix_multiply_s8_lgmr_msrb` | `mat` | S8 matrix multiply on the MXU using the vector source ports, LGMR->MSRB path. |
| 27 | `matrix_multiply_s8_masked` | `mat + vmsk` | S8 matrix multiply on the MXU using the vector source ports, masked by `vmsk`. |
| 28 | `matrix_multiply_s8_lgmr_msra_masked` | `mat + vmsk` | S8 matrix multiply on the MXU using the vector source ports, LGMR->MSRA path, masked by `vmsk`. |
| 29 | `matrix_multiply_s8_lgmr_msrb_masked` | `mat + vmsk` | S8 matrix multiply on the MXU using the vector source ports, LGMR->MSRB path, masked by `vmsk`. |
| 30 | `matrix_multiply_u4` | `mat` | U4 matrix multiply on the MXU using the vector source ports. |
| 31 | `matrix_multiply_u4_lgmr_msra` | `mat` | U4 matrix multiply on the MXU using the vector source ports, LGMR->MSRA path. |
| 32 | `matrix_multiply_u4_lgmr_msrb` | `mat` | U4 matrix multiply on the MXU using the vector source ports, LGMR->MSRB path. |
| 33 | `matrix_multiply_u4_masked` | `mat + vmsk` | U4 matrix multiply on the MXU using the vector source ports, masked by `vmsk`. |
| 34 | `matrix_multiply_u4_lgmr_msra_masked` | `mat + vmsk` | U4 matrix multiply on the MXU using the vector source ports, LGMR->MSRA path, masked by `vmsk`. |
| 35 | `matrix_multiply_u4_lgmr_msrb_masked` | `mat + vmsk` | U4 matrix multiply on the MXU using the vector source ports, LGMR->MSRB path, masked by `vmsk`. |
| 36 | `matrix_multiply_s4` | `mat` | S4 matrix multiply on the MXU using the vector source ports. |
| 37 | `matrix_multiply_s4_lgmr_msra` | `mat` | S4 matrix multiply on the MXU using the vector source ports, LGMR->MSRA path. |
| 38 | `matrix_multiply_s4_lgmr_msrb` | `mat` | S4 matrix multiply on the MXU using the vector source ports, LGMR->MSRB path. |
| 39 | `matrix_multiply_s4_masked` | `mat + vmsk` | S4 matrix multiply on the MXU using the vector source ports, masked by `vmsk`. |
| 40 | `matrix_multiply_s4_lgmr_msra_masked` | `mat + vmsk` | S4 matrix multiply on the MXU using the vector source ports, LGMR->MSRA path, masked by `vmsk`. |
| 41 | `matrix_multiply_s4_lgmr_msrb_masked` | `mat + vmsk` | S4 matrix multiply on the MXU using the vector source ports, LGMR->MSRB path, masked by `vmsk`. |
| 42 | `matrix_multiply_bf8` | `mat` | BF8 matrix multiply on the MXU using the vector source ports. |
| 43 | `matrix_multiply_bf8_lgmr_msra` | `mat` | BF8 matrix multiply on the MXU using the vector source ports, LGMR->MSRA path. |
| 44 | `matrix_multiply_bf8_lgmr_msrb` | `mat` | BF8 matrix multiply on the MXU using the vector source ports, LGMR->MSRB path. |
| 45 | `matrix_multiply_bf8_masked` | `mat + vmsk` | BF8 matrix multiply on the MXU using the vector source ports, masked by `vmsk`. |
| 46 | `matrix_multiply_bf8_lgmr_msra_masked` | `mat + vmsk` | BF8 matrix multiply on the MXU using the vector source ports, LGMR->MSRA path, masked by `vmsk`. |
| 47 | `matrix_multiply_bf8_lgmr_msrb_masked` | `mat + vmsk` | BF8 matrix multiply on the MXU using the vector source ports, LGMR->MSRB path, masked by `vmsk`. |
| 48 | `matrix_multiply_if8_bf16` | `mat` | IF8-to-BF16 mixed matrix multiply on the MXU using the vector source ports. |
| 49 | `matrix_multiply_if8_bf16_lgmr_msra` | `mat` | IF8-to-BF16 mixed matrix multiply on the MXU using the vector source ports, LGMR->MSRA path. |
| 50 | `matrix_multiply_if8_bf16_lgmr_msrb` | `mat` | IF8-to-BF16 mixed matrix multiply on the MXU using the vector source ports, LGMR->MSRB path. |
| 51 | `matrix_multiply_if8_bf16_masked` | `mat + vmsk` | IF8-to-BF16 mixed matrix multiply on the MXU using the vector source ports, masked by `vmsk`. |
| 52 | `matrix_multiply_if8_bf16_lgmr_msra_masked` | `mat + vmsk` | IF8-to-BF16 mixed matrix multiply on the MXU using the vector source ports, LGMR->MSRA path, masked by `vmsk`. |
| 53 | `matrix_multiply_if8_bf16_lgmr_msrb_masked` | `mat + vmsk` | IF8-to-BF16 mixed matrix multiply on the MXU using the vector source ports, LGMR->MSRB path, masked by `vmsk`. |
| 54 | `matrix_multiply_lmr` | `mat + lmr_width` | LMR (local matrix register, width `lmr_width`) matrix multiply on the MXU using the vector source ports. |
| 55 | `matrix_multiply_lmr_lgmr_msra` | `mat + lmr_width` | LMR (local matrix register, width `lmr_width`) matrix multiply on the MXU using the vector source ports, LGMR->MSRA path. |
| 56 | `matrix_multiply_lmr_lgmr_msrb` | `mat + lmr_width` | LMR (local matrix register, width `lmr_width`) matrix multiply on the MXU using the vector source ports, LGMR->MSRB path. |
| 57 | `load_matrix_register_gmr_msra` | `mxu_unit` | MXU matrix-register load for the GMR/MSRA path, selecting `mxu_unit`. |
| 58 | `load_matrix_register_gmr_msrb` | `mxu_unit` | MXU matrix-register load for the GMR/MSRB path, selecting `mxu_unit`. |
| 59 | `load_matrix_register_lmr_msra` | `mxu_unit` | MXU matrix-register load for the LMR/MSRA path, selecting `mxu_unit`. |
| 60 | `load_matrix_register_lmr_msrb` | `mxu_unit` | MXU matrix-register load for the LMR/MSRB path, selecting `mxu_unit`. |
| 61 | `pushmatrix_rounded` | `pushmat` | Rounded push of vector operands into the MXU matrix register; `target` selects MSRA/MSRB and `transpose` enables transposition. |
| 62 | `pushmatrix_rounded_masked` | `pushmat + vmsk` | Rounded push of vector operands into the MXU matrix register; `target` selects MSRA/MSRB and `transpose` enables transposition, masked by `vmsk`. |
| 63 | `pushmatrix_packed_if8_conv` | `pushmat` | Packed IF8-conversion push of vector operands into the MXU matrix register; `target` selects MSRA/MSRB and `transpose` enables transposition. |
| 64 | `pushmatrix_packed_if8_conv_masked` | `pushmat + vmsk` | Packed IF8-conversion push of vector operands into the MXU matrix register; `target` selects MSRA/MSRB and `transpose` enables transposition, masked by `vmsk`. |
| 65 | `pushmatrix_bf16` | `pushmat` | BF16 push of vector operands into the MXU matrix register; `target` selects MSRA/MSRB and `transpose` enables transposition. |
| 66 | `pushmatrix_bf16_masked` | `pushmat + vmsk` | BF16 push of vector operands into the MXU matrix register; `target` selects MSRA/MSRB and `transpose` enables transposition, masked by `vmsk`. |
| 67 | `pushmatrix_bf8` | `pushmat` | BF8 push of vector operands into the MXU matrix register; `target` selects MSRA/MSRB and `transpose` enables transposition. |
| 68 | `pushmatrix_bf8_masked` | `pushmat + vmsk` | BF8 push of vector operands into the MXU matrix register; `target` selects MSRA/MSRB and `transpose` enables transposition, masked by `vmsk`. |
| 69 | `pushmatrix_u8` | `pushmat` | U8 push of vector operands into the MXU matrix register; `target` selects MSRA/MSRB and `transpose` enables transposition. |
| 70 | `pushmatrix_u8_masked` | `pushmat + vmsk` | U8 push of vector operands into the MXU matrix register; `target` selects MSRA/MSRB and `transpose` enables transposition, masked by `vmsk`. |
| 71 | `pushmatrix_s8` | `pushmat` | S8 push of vector operands into the MXU matrix register; `target` selects MSRA/MSRB and `transpose` enables transposition. |
| 72 | `pushmatrix_s8_masked` | `pushmat + vmsk` | S8 push of vector operands into the MXU matrix register; `target` selects MSRA/MSRB and `transpose` enables transposition, masked by `vmsk`. |
| 73 | `pushmatrix_u4` | `pushmat` | U4 push of vector operands into the MXU matrix register; `target` selects MSRA/MSRB and `transpose` enables transposition. |
| 74 | `pushmatrix_u4_masked` | `pushmat + vmsk` | U4 push of vector operands into the MXU matrix register; `target` selects MSRA/MSRB and `transpose` enables transposition, masked by `vmsk`. |
| 75 | `pushmatrix_s4` | `pushmat` | S4 push of vector operands into the MXU matrix register; `target` selects MSRA/MSRB and `transpose` enables transposition. |
| 76 | `pushmatrix_s4_masked` | `pushmat + vmsk` | S4 push of vector operands into the MXU matrix register; `target` selects MSRA/MSRB and `transpose` enables transposition, masked by `vmsk`. |
| 77 | `set_pattern_register_pcr` | `xlu` | Load pattern register PCR from vector operands via XLU (`xlu_unit`). |
| 78 | `set_pattern_register_pcr_sublanes` | `xlu` | Load PCR from sublane-granularity vector operands via XLU. |
| 79 | `set_pattern_register_pcr_bytes` | `xlu` | Load PCR from byte-granularity vector operands via XLU. |
| 80 | `transpose_start` | `xlu + matrix_width` | Start an XLU matrix transpose of width `matrix_width`. |
| 81 | `transpose_start_end` | `xlu + matrix_width` | Start and end an XLU matrix transpose in one instruction. |
| 82 | `segmented_transpose_start` | `xlu + matrix_width` | Start a segmented XLU matrix transpose. |
| 83 | `segmented_transpose_start_end` | `xlu + matrix_width` | Start and end a segmented XLU transpose in one instruction. |
| 84 | `packed_transpose_start` | `xlu + matrix_width` | Start a packed-layout XLU matrix transpose. |
| 85 | `packed_transpose_start_end` | `xlu + matrix_width` | Start and end a packed-layout XLU transpose in one instruction. |
| 86 | `packed_segmented_transpose_start` | `xlu + matrix_width` | Start a packed segmented XLU transpose. |
| 87 | `packed_segmented_transpose_start_end` | `xlu + matrix_width` | Start and end a packed segmented XLU transpose in one instruction. |
| 88 | `transpose_continue_any_type` | `xlu` | Continue an in-progress XLU transpose (any element type). |
| 89 | `transpose_end_any_type` | `xlu` | Finish an in-progress XLU transpose (any element type). |
| 90 | `permute` | `xlu` | XLU vector permute using the supplied vector source ports and `xlu_unit`. |
| 91 | `permute_packed` | `xlu` | Packed-layout XLU vector permute. |
| 92 | `lane_rotate` | `xlu + rotate_specifier` | XLU lane rotate by `rotate_specifier`. |
| 93 | `packed_lane_rotate` | `xlu + rotate_specifier` | Packed-layout XLU lane rotate by `rotate_specifier`. |
| 94 | `lane_broadcast` | `xlu + lane_number` | Broadcast the source lane selected by `lane_number` to all lanes. |
| 95 | `lane_broadcast_packed` | `xlu + lane_number` | Packed-layout lane broadcast selected by `lane_number`. |
| 96 | `xlane_add` | `xlu` | Cross-lane add reduction across lanes via XLU. |
| 97 | `xlane_max` | `xlu` | Cross-lane maximum reduction via XLU. |
| 98 | `xlane_min` | `xlu` | Cross-lane minimum reduction via XLU. |
| 99 | `xlane_max_index` | `xlu` | Cross-lane maximum with index result via XLU. |
| 100 | `xlane_min_index` | `xlu` | Cross-lane minimum with index result via XLU. |
| 101 | `supplemental_packed_xlu` | `xlu` | Supplemental packed XLU operation using supplied vector ports. |
| 102 | `core_to_core_move` | `ports` | Move vector/core data between cores through the `vex_source`/`vst_source` ports. |

### 4.4 Vector Load / sync / mask / system — `TensorCoreVectorLoad` (51 ops)

Bundle placement: vector_load_0..2 (bundle fields 11..13).

| Opcode | Proto oneof / instruction | Fields (proto schema) | What it does |
|---:|---|---|---|
| 5 | `vector_load_indexed_0` | `dest_vreg:u32, stride:VectorStride, base_address:VectorBase, sublane_mask:SublaneMask` | Indexed vector load (indexed format 0) into `dest_vreg` using `base_address`, `stride`, and `sublane_mask`. |
| 6 | `vector_load` | `dest_vreg:u32, stride:VectorStride, sublane_mask:SublaneMask, offset:VectorOffset` | Basic vector load into `dest_vreg` at `offset` with `stride` and `sublane_mask`. |
| 7 | `vector_load_indexed_1` | `dest_vreg:u32, stride:VectorStride, base_address:VectorBase, sublane_mask:SublaneMask` | Indexed vector load (indexed format 1) into `dest_vreg` using `base_address`, `stride`, and `sublane_mask`. |
| 8 | `vector_load_base` | `dest_vreg:u32, stride:VectorStride, base_address:VectorBase, sublane_mask:SublaneMask, offset:VectorOffset` | Base-plus-offset vector load into `dest_vreg` using `base_address`, `offset`, `stride`, and `sublane_mask`. |
| 9 | `read_iar_0` | `dest_vreg:u32` | Read address register IAR0 into vector register `dest_vreg`. |
| 10 | `vector_load_shuffled` | `dest_vreg:u32, shuffle:VectorShuffle, sublane_mask:SublaneMask, offset:VectorOffset` | Load vector at `offset` with `shuffle` permutation and `sublane_mask`. |
| 11 | `read_iar_1` | `dest_vreg:u32` | Read address register IAR1 into vector register `dest_vreg`. |
| 12 | `vector_load_shuffled_base` | `dest_vreg:u32, shuffle:VectorShuffle, base_address:VectorBase, sublane_mask:SublaneMask, offset:VectorOffset` | Shuffled base-plus-offset vector load using `base_address`, `shuffle`, and `offset`. |
| 13 | `read_prng` | `dest_vreg:u32` | Read PRNG state/value into `dest_vreg`. |
| 14 | `generate_random_numbers` | `dest_vreg:u32` | Generate random vector data into `dest_vreg`. |
| 15 | `set_sync` | `sync_flag_number:VectorSource, operand:Operand` | Set the sync flag selected by `sync_flag_number` using `operand`. |
| 16 | `set_sync_done` | `sync_flag_number:VectorSource, operand:Operand` | Set the sync flag and mark it done. |
| 17 | `set_sync_done_inverted` | `sync_flag_number:VectorSource, operand:Operand` | Set the sync flag and mark done with inverted condition. |
| 18 | `add_sync` | `sync_flag_number:VectorSource, operand:Operand` | Atomically add `operand` to the selected sync flag. |
| 19 | `add_sync_done` | `sync_flag_number:VectorSource, operand:Operand` | Atomically add to the sync flag and mark done. |
| 20 | `add_sync_done_inverted` | `operand:Operand, sync_flag_number:VectorSource` | Atomically add to the sync flag and mark done with inverted condition. |
| 21 | `atomic_remote_write` | `destination_address:VectorSource, operand:Operand` | Atomic remote write of `operand` to `destination_address`. |
| 22 | `atomic_remote_add` | `destination_address:VectorSource, operand:Operand` | Atomic remote add of `operand` at `destination_address`. |
| 23 | `atomic_remote_write_set_done` | `destination_address:VectorSource, operand:Operand` | Atomic remote write, then mark destination sync flag done. |
| 24 | `atomic_remote_add_set_done` | `destination_address:VectorSource, operand:Operand` | Atomic remote add, then mark destination sync flag done. |
| 25 | `atomic_remote_write_set_done_inverted` | `destination_address:VectorSource, operand:Operand` | Atomic remote write and mark done with inverted flag condition. |
| 26 | `atomic_remote_add_set_done_inverted` | `destination_address:VectorSource, operand:Operand` | Atomic remote add and mark done with inverted flag condition. |
| 27 | `sync_equal` | `sync_flag_number:VectorSource, operand:Operand` | Synchronize/wait until the selected sync flag equals `operand`. |
| 28 | `sync_equal_yieldable` | `sync_flag_number:VectorSource, operand:Operand` | Yieldable version of sync-equal (may yield while waiting). |
| 29 | `sync_not_equal` | `sync_flag_number:VectorSource, operand:Operand` | Synchronize/wait until the selected sync flag is not equal to `operand`. |
| 30 | `sync_not_equal_yieldable` | `sync_flag_number:VectorSource, operand:Operand` | Yieldable version of sync-not-equal. |
| 31 | `sync_greater_than` | `sync_flag_number:VectorSource, operand:Operand` | Synchronize/wait for sync flag greater than `operand`. |
| 32 | `sync_greater_than_yieldable` | `sync_flag_number:VectorSource, operand:Operand` | Yieldable version of sync-greater-than. |
| 33 | `sync_greater_equal` | `sync_flag_number:VectorSource, operand:Operand` | Synchronize/wait for sync flag greater than or equal to `operand`. |
| 34 | `sync_greater_equal_yieldable` | `sync_flag_number:VectorSource, operand:Operand` | Yieldable version of sync-greater-equal. |
| 35 | `sync_less_than` | `sync_flag_number:VectorSource, operand:Operand` | Synchronize/wait for sync flag less than `operand`. |
| 36 | `sync_less_than_yieldable` | `sync_flag_number:VectorSource, operand:Operand` | Yieldable version of sync-less-than. |
| 37 | `sync_done` | `sync_flag_number:VectorSource` | Wait for/check the selected sync flag done state. |
| 38 | `sync_done_yieldable` | `sync_flag_number:VectorSource` | Yieldable version of sync-done. |
| 39 | `sync_not_done` | `sync_flag_number:VectorSource` | Wait for/check that the selected sync flag is not done. |
| 40 | `sync_not_done_yieldable` | `sync_flag_number:VectorSource` | Yieldable version of sync-not-done. |
| 41 | `vmsk_move` | `destination:u32, first_operand:u32` | Copy mask register `first_operand` to `destination`. |
| 42 | `vmsk_negate` | `destination:u32, first_operand:u32` | Invert/negate mask `first_operand` into `destination`. |
| 43 | `vmsk_and` | `destination:u32, first_operand:u32, second_operand:u32` | `destination = first_operand & second_operand` (mask registers). |
| 44 | `vmsk_or` | `destination:u32, first_operand:u32, second_operand:u32` | `destination = first_operand | second_operand` (mask registers). |
| 45 | `vmsk_xor` | `destination:u32, first_operand:u32, second_operand:u32` | `destination = first_operand ^ second_operand` (mask registers). |
| 46 | `vmsk_pack` | `destination:u32, first_operand:u32, second_operand:u32` | Pack two mask operands `first_operand`, `second_operand` into `destination`. |
| 47 | `read_sync` | `sync_flag_number:VectorSource` | Read the current status/value of sync flag `sync_flag_number`. |
| 48 | `read_sync_done` | `sync_flag_number:VectorSource` | Read the done state of sync flag `sync_flag_number`. |
| 49 | `read_sync_public_access` | `sync_flag_number:VectorSource` | Read the public-access state of sync flag `sync_flag_number`. |
| 50 | `core_interrupt` | `operand:Operand` | Raise an interrupt on the core selected by `operand`. |
| 51 | `delay_short_immediate` | `delay_cycles:u32` | Short delay of `delay_cycles` cycles. |
| 52 | `vector_delay` | `operand:Operand` | Delay vector execution by `operand`. |
| 53 | `set_tracemark` | `operand:Operand` | Emit a trace mark with `operand`. |
| 54 | `trace` | `upper_operand_field:VectorSource, operand:Operand` | Emit a trace event using `upper_operand_field` and `operand`. |
| 55 | `set_public_access` | `sync_flag_number:VectorSource, operand:Operand` | Set public-access state for sync flag `sync_flag_number` using `operand`. |

### 4.5 Vector Store / address registers — `TensorCoreVectorStore` (20 ops)

Bundle placement: vector_store (bundle field 14).

| Opcode | Proto oneof / instruction | Fields (proto schema) | What it does |
|---:|---|---|---|
| 5 | `vector_store` | `source_vreg:u32, stride:VectorStride, sublane_mask:SublaneMask, offset:VectorOffset` | Store vector `source_vreg` at `offset` with `stride` and `sublane_mask`. |
| 6 | `vector_store_base` | `source_vreg:u32, stride:VectorStride, base_address:VectorBase, sublane_mask:SublaneMask, offset:VectorOffset` | Base-plus-offset store of `source_vreg` using `base_address` and `offset`. |
| 7 | `vector_store_masked` | `vmsk:u32, source_vreg:u32, stride:VectorStride, sublane_mask:SublaneMask, offset:VectorOffset` | Masked vector store gated by vector mask `vmsk`. |
| 8 | `vector_store_base_masked` | `vmsk:u32, source_vreg:u32, stride:VectorStride, base_address:VectorBase, sublane_mask:SublaneMask, offset:VectorOffset` | Base-plus-offset masked vector store gated by `vmsk`. |
| 9 | `vector_store_shuffled` | `source_vreg:u32, shuffle:VectorShuffle, sublane_mask:SublaneMask, offset:VectorOffset` | Store `source_vreg` with `shuffle` permutation and `offset`. |
| 10 | `vector_store_shuffled_base` | `source_vreg:u32, shuffle:VectorShuffle, base_address:VectorBase, sublane_mask:SublaneMask, offset:VectorOffset` | Shuffled base-plus-offset vector store. |
| 11 | `vector_store_shuffled_masked` | `vmsk:u32, source_vreg:u32, shuffle:VectorShuffle, sublane_mask:SublaneMask, offset:VectorOffset` | Shuffled vector store gated by `vmsk`. |
| 12 | `vector_store_shuffled_base_masked` | `vmsk:u32, source_vreg:u32, shuffle:VectorShuffle, base_address:VectorBase, sublane_mask:SublaneMask, offset:VectorOffset` | Shuffled base-plus-offset vector store gated by `vmsk`. |
| 13 | `vector_store_indexed_0` | `source_vreg:u32, stride:VectorStride, base_address:VectorBase, sublane_mask:SublaneMask, offset:VectorOffset` | Indexed vector store (format 0) of `source_vreg`. |
| 14 | `vector_store_indexed_1` | `source_vreg:u32, stride:VectorStride, base_address:VectorBase, sublane_mask:SublaneMask, offset:VectorOffset` | Indexed vector store (format 1) of `source_vreg`. |
| 15 | `vector_store_indexed_0_masked` | `vmsk:u32, source_vreg:u32, stride:VectorStride, base_address:VectorBase, sublane_mask:SublaneMask, offset:VectorOffset` | Masked indexed vector store (format 0). |
| 16 | `vector_store_indexed_1_masked` | `vmsk:u32, source_vreg:u32, stride:VectorStride, base_address:VectorBase, sublane_mask:SublaneMask, offset:VectorOffset` | Masked indexed vector store (format 1). |
| 17 | `set_lane_iar_0` | `source_vreg:u32` | Set lane address register IAR0 from `source_vreg`. |
| 18 | `set_lane_iar_1` | `source_vreg:u32` | Set lane address register IAR1 from `source_vreg`. |
| 19 | `set_sublane_iar_0` | `source_vreg:u32` | Set sublane address register IAR0 from `source_vreg`. |
| 20 | `set_sublane_iar_1` | `source_vreg:u32` | Set sublane address register IAR1 from `source_vreg`. |
| 21 | `set_raw_iar_0` | `source_vreg:u32` | Set raw address register IAR0 from `source_vreg`. |
| 22 | `set_raw_iar_1` | `source_vreg:u32` | Set raw address register IAR1 from `source_vreg`. |
| 23 | `push_v2s` | `source_vreg:u32` | Push `source_vreg` into the V2S (vector-to-scalar) FIFO. |
| 24 | `set_prng` | `source_vreg:u32` | Seed/set the PRNG from `source_vreg`. |

### 4.6 Vector Result — `TensorCoreVectorResult` (4 ops)

Bundle placement: vector_result_0..1 (bundle fields 7..8).

| Opcode | Proto oneof / instruction | Fields (proto schema) | What it does |
|---:|---|---|---|
| 5 | `pop_eup_result` | `dest:u32` | Pop an EUP/special-function result into scalar `dest`. |
| 6 | `pop_mxu_result` | `unit:MrfSource, dest:u32` | Pop an MXU result from unit `MrfSource` into scalar `dest`. |
| 7 | `transpose_result` | `unit:TrfSource, dest:u32` | Pop an XLU transpose result from unit `TrfSource` into scalar `dest`. |
| 8 | `pop_ccrf_result` | `dest:u32` | Pop a CCRF result into scalar `dest`. |

### 4.7 DMA — `TensorCoreDma` (3 ops)

Bundle placement: dma (bundle field 10, in `scalar_instruction` oneof).

DMA shares the `scalar_instruction` oneof with the Scalar sub-bundle, so a bundle chooses either the Scalar ALU pair or a DMA instruction for that field in the proto model.

| Opcode | Proto oneof / instruction | Fields (proto schema) | What it does |
|---:|---|---|---|
| 6 | `simple_dma` | `dma_vreg_dest_offset:u32, dma_vreg_source_operand:VectorY, dma_vreg_source_offset:u32, dest_sync_flags:ScalarY, dma_sreg_source_offset:u32, dma_length:ScalarY, thread_select:bool, trace_en:bool, dst_opcode:DmaDestOpcode, dst_mem_core_id:DmaCoreId, dst_mem_mem_id:DmaMemoryId, sync_mode:SyncMode, relaxed_ordering_or_thread_select_1:bool, src_mem_core_id:DmaCoreId, src_mem_mem_id:DmaMemoryId, dma_sreg_dest_offset:u32, source_in_vreg:bool, dest_in_vreg:bool, upper_host_addr:u32` | Simple contiguous DMA between the source and destination memory/core endpoints described by its fields; carries sync and relaxed-ordering controls. |
| 7 | `single_strided_dma` | `dma_sreg_source_offset:u32, dma_length:ScalarY, thread_select:bool, trace_en:bool, dst_opcode:DmaDestOpcode, dst_mem_core_id:DmaCoreId, dst_mem_mem_id:DmaMemoryId, sync_mode:SyncMode, relaxed_ordering_or_thread_select_1:bool, src_mem_core_id:DmaCoreId, src_mem_mem_id:DmaMemoryId, dma_sreg_dest_offset:u32, dest_sync_flags:ScalarY, inner_vector_length:u32, source_stride:u32, destination_stride:u32, elements_per_stride:u32, upper_host_addr:u32` | One-dimensional strided DMA using `inner_vector_length`, `source_stride`, `destination_stride`, and `elements_per_stride`. |
| 8 | `general_dma` | `stride_info_location:ScalarY, dma_vreg_dest_offset:u32, dma_vreg_source_operand:VectorY, dma_vreg_source_offset:u32, dma_sreg_source_offset:u32, dma_length:ScalarY, thread_select:bool, trace_en:bool, dst_opcode:DmaDestOpcode, dst_mem_core_id:DmaCoreId, dst_mem_mem_id:DmaMemoryId, sync_mode:SyncMode, relaxed_ordering_or_thread_select_1:bool, src_mem_core_id:DmaCoreId, src_mem_mem_id:DmaMemoryId, dma_sreg_dest_offset:u32, source_in_vreg:bool, dest_in_vreg:bool, nondefault_stride_dimensions:u32, source_sync_flag_number:u32, dest_sync_flags_vs1:u32, destination_id:u32, upper_host_addr:u32` | General multidimensional DMA, including stride-info scalar, vector/scalar source and destination offsets, optional VREG source/dest, sync controls, and destination ID. |

### 4.8 Immediates sideband — `TensorCoreImmediates` (1 ops)

Bundle placement: immediates (bundle field 15).

This slot is a sideband resource; it has one pseudo-instruction used when the slot is not issuing an instruction. The actual bundle fields are `imm_0..imm_5:uint32`.

| Opcode | Proto oneof / instruction | Fields (proto schema) | What it does |
|---:|---|---|---|
| 10 | `no_instructions` | `` | No instruction in this slot; the bundle may still carry `imm_0..imm_5` immediate words for other slots. |

### 4.9 Vector-Scalar sideband — `TensorCoreVectorScalar` (1 ops)

Bundle placement: vector_scalar (bundle field 16).

This slot is a sideband resource (`vs0..vs3:uint32`) used as scalar-to-vector operand values; it has one pseudo-instruction used when the slot is not issuing an instruction.

| Opcode | Proto oneof / instruction | Fields (proto schema) | What it does |
|---:|---|---|---|
| 8 | `no_instructions` | `` | No instruction in this slot; the bundle may still carry `vs0..vs3` vector-scalar operand values for other slots. |

### 4.10 Totals

| Slot | Ops | Opcode range |
|---|---:|---|
| `TensorCoreScalarAlu` | 77 | 6..82 |
| `TensorCoreVectorAlu` | 131 | 5..135 |
| `TensorCoreVectorExtended` | 98 | 5..102 |
| `TensorCoreVectorLoad` | 51 | 5..55 |
| `TensorCoreVectorStore` | 20 | 5..24 |
| `TensorCoreVectorResult` | 4 | 5..8 |
| `TensorCoreDma` | 3 | 6..8 |
| `TensorCoreImmediates` | 1 | 10..10 |
| `TensorCoreVectorScalar` | 1 | 8..8 |
| **Total** | **386** | |

---

## 5. Hardware bit layout — what is actually verified

### 5.1 Container facts

| Fact | Evidence |
|---|---|
| Bundle is **64 bytes**; HBM chunk is 64 bytes with one bundle per chunk | `pfdesc.py` descriptors + `hardware_isa_bitfield_specs.json` (`bundle_byte_width:64`, `hbm_bundle_byte_width:64`, `bundles_per_chunk:1`) |
| Structural/check byte is always **byte 63 = 0x55** | `check_byte:85`, `check_byte_positions:[63]` in the hardware spec; issue count over 4,624 records; silicon handoff |
| Byte 0 and byte 7 were always `0x00` in the observed 4,624-record corpus; byte **37** is the Vector ALU opcode byte | issue measurements / `ISA_HANDOFF_V5E.md` |
| Vector ALU low-opcode packing: byte 37 = `((op - 2) << 3) | f3` for the measured low ALU ops (`add=0x18`, `mul=0x28`, `xor=0x40`, `shl=0x48`, `sra=0x58`) | patch-and-run silicon probes in `ISA_HANDOFF_V5E.md`; consistent with `EncodeImpl` setting the masked word at bytes 37..38 (e.g. `OR 0x18`, `OR 0xf8`, etc.) |
| Bytes 53..54 hold an immediate shifted left by 6 (`imm << 6`) for the measured path | silicon probes / issue |
| Vector ALU0 `x` occupies byte 34 high nibble in the issue observation | issue/silicon probe; consistent with Vector ALU1 predication using byte 34 low nibble |

### 5.2 Predication bit positions (from Ghidra disassembly)

See the table in §1.3. Those positions were read directly from the encoder wrapper instructions in the target binary and are not guesses.

### 5.3 Partial lifted bitfield list

`libtpu-rs/docs/reverse_engineering/hardware_isa_bitfield_specs.json` contains 36 previously lifted `vfc` TensorCore field records. They are useful leads for physical offsets, but they cover only a fraction of the 386 opcodes and include multiple alternative layouts for the same slot. Treat them as a partial worklist, not as the authoritative ISA map:

| Slot in lift | Offset (bit) | Width (bits) | Lifted label |
|---|---:|---:|---|
| `TensorCoreDma` | 293 | 6 | `TensorCoreDma_b293_w6_0` |
| `TensorCoreDma` | 310 | 5 | `TensorCoreDma_b310_w5_1` |
| `TensorCoreDma` | 325 | 5 | `TensorCoreDma_b325_w5_2` |
| `TensorCoreDma` | 455 | 6 | `TensorCoreDma_b455_w6_3` |
| `TensorCoreDma` | 461 | 5 | `TensorCoreDma_b461_w5_4` |
| `TensorCoreDma` | 493 | 6 | `TensorCoreDma_b493_w6_5` |
| `TensorCoreImmediates` | 428 | 12 | `TensorCoreImmediates_b428_w12_6` |
| `TensorCoreScalarAlu0` | 477 | 4 | `TensorCoreScalarAlu0_b477_w4_7` |
| `TensorCoreScalarAlu0` | 477 | 5 | `TensorCoreScalarAlu0_b477_w5_8` |
| `TensorCoreScalarAlu0` | 477 | 6 | `TensorCoreScalarAlu0_b477_w6_9` |
| `TensorCoreScalarAlu0` | 480 | 11 | `TensorCoreScalarAlu0_b480_w11_10` |
| `TensorCoreScalarAlu0` | 485 | 6 | `TensorCoreScalarAlu0_b485_w6_11` |
| `TensorCoreScalarAlu0` | 488 | 11 | `TensorCoreScalarAlu0_b488_w11_12` |
| `TensorCoreScalarAlu0` | 493 | 6 | `TensorCoreScalarAlu0_b493_w6_13` |
| `TensorCoreScalarAlu1` | 450 | 11 | `TensorCoreScalarAlu1_b450_w11_14` |
| `TensorCoreScalarAlu1` | 455 | 5 | `TensorCoreScalarAlu1_b455_w5_15` |
| `TensorCoreScalarAlu1` | 455 | 6 | `TensorCoreScalarAlu1_b455_w6_16` |
| `TensorCoreScalarAlu1` | 461 | 5 | `TensorCoreScalarAlu1_b461_w5_17` |
| `TensorCoreVectorAlu2` | 238 | 4 | `TensorCoreVectorAlu2_b238_w4_18` |
| `TensorCoreVectorLoad0` | 119 | 4 | `TensorCoreVectorLoad0_b119_w4_19` |
| `TensorCoreVectorLoad0` | 132 | 6 | `TensorCoreVectorLoad0_b132_w6_20` |
| `TensorCoreVectorLoad1` | 94 | 4 | `TensorCoreVectorLoad1_b94_w4_21` |
| `TensorCoreVectorLoad1` | 103 | 4 | `TensorCoreVectorLoad1_b103_w4_22` |
| `TensorCoreVectorLoad1` | 107 | 6 | `TensorCoreVectorLoad1_b107_w6_23` |
| `TensorCoreVectorLoad2` | 77 | 4 | `TensorCoreVectorLoad2_b77_w4_24` |
| `TensorCoreVectorLoad2` | 79 | 3 | `TensorCoreVectorLoad2_b79_w3_25` |
| `TensorCoreVectorLoad2` | 87 | 3 | `TensorCoreVectorLoad2_b87_w3_26` |
| `TensorCoreVectorStore` | 147 | 7 | `TensorCoreVectorStore_b147_w7_27` |
| `TensorCoreVectorStore` | 151 | 2 | `TensorCoreVectorStore_b151_w2_28` |
| `TensorCoreVectorStore` | 157 | 6 | `TensorCoreVectorStore_b157_w6_29` |
| `TensorCoreVectorStore` | 163 | 7 | `TensorCoreVectorStore_b163_w7_30` |
| `TensorCoreVectorStore` | 167 | 3 | `TensorCoreVectorStore_b167_w3_31` |
| `TensorCoreVectorScalar` | 310 | 5 | `TensorCoreVectorScalar_b310_w5_32` |
| `TensorCoreVectorScalar` | 318 | 5 | `TensorCoreVectorScalar_b318_w5_33` |
| `TensorCoreVectorScalar` | 325 | 5 | `TensorCoreVectorScalar_b325_w5_34` |
| `TensorCoreVectorResult0` | 14 | 6 | `TensorCoreVectorResult0_b14_w6_35` |

---

## 6. Notes, limits, and cross-checks

- **Logical vs physical.** The tables in §4 are the complete *logical* ISA: every oneof case in the embedded `vxc` descriptors is listed. The exact packed bit offset of every operand is not fully lifted; the existing `hardware_isa_bitfield_specs.json` has only 36 partial VFC TensorCore entries, so do not treat it as a full encoder map.
- **Encoder coverage is slot-specific.** The shared proto message is the union. Verified examples: EUP fields 129..135 exist in `TensorCoreVectorAlu` but are only encoded by `VectorAlu3`; scalar fields 77..82 are rejected by `Scalar0` and accepted by `Scalar1`; `VectorLoad0` only accepts 5..12, while the other Vector Load slot instances provide other subsets. Consult the per-slot encoder before assuming a particular snapshot permits an opcode in a particular slot.
- **`libtpu-rs` mismatch.** Existing `libtpu-rs` Viperfish constants in the issue (`52`-byte/`416`-bit bundles, magic at byte 0) do not describe this shipped `libtpu` 0.0.54 `vxc` TensorCore format. This document is derived from the binary itself.
- **Operand order for non-commutative ops.** Descriptions follow the proto field naming: scalar arithmetic lists `y` before `x` (and is explicit for `y - x`), while Vector ALU arithmetic lists `x` before `y`. The native `FormatterVf` conventions are the final authority for printed assembly operand order; use a formatter round-trip or silicon test before assuming operand order in a new emitter for comparisons and subtract/divide operations.
- **No hardware attached.** Semantic descriptions are based on the canonical proto instruction names and field definitions, the native formatter symbol/string evidence, and previously recorded silicon probes. Any op whose exact numerical semantics matters for a new emitter should be validated by a silicon differential test, especially the arithmetic edge cases (`*_with_overflow_check`, stochastic conversions, matrix-unit variants, and the partial bitfield rows in §5.3).
- **Assembly mnemonics.** The native formatter derives concrete mnemonics from the oneof operation plus type/hint bits (for example `vadd.8x128.f32`, `vand.8x128.u32`, `vcvt.8x128.f32.bf16`, `vrsqrt.bf16`, `vpow2.f32`). This table uses the proto oneof names as stable canonical identifiers; those names are what dispatch the encoder/formatter cases.

---

## Appendix A — proto source files in the `vxc` closure

- `platforms/asic_sw/lib/deepsea/vxc/common/isa/tensorcore_program.proto`
- `platforms/asic_sw/lib/deepsea/vxc/common/isa/tensorcore_bundle.proto`
- `platforms/asic_sw/lib/deepsea/vxc/common/isa/tensorcore_dma.proto`
- `platforms/asic_sw/lib/deepsea/vxc/common/isa/tensorcore_immediates.proto`
- `platforms/asic_sw/lib/deepsea/vxc/common/isa/tensorcore_scalar_alu.proto`
- `platforms/asic_sw/lib/deepsea/vxc/common/isa/tensorcore_vector_alu.proto`
- `platforms/asic_sw/lib/deepsea/vxc/common/isa/tensorcore_vector_extended.proto`
- `platforms/asic_sw/lib/deepsea/vxc/common/isa/tensorcore_vector_load.proto`
- `platforms/asic_sw/lib/deepsea/vxc/common/isa/tensorcore_vector_result.proto`
- `platforms/asic_sw/lib/deepsea/vxc/common/isa/tensorcore_vector_scalar.proto`
- `platforms/asic_sw/lib/deepsea/vxc/common/isa/tensorcore_vector_store.proto`
- `platforms/asic_sw/lib/deepsea/vxc/common/isa/common_encodings.proto`
- `platforms/asic_sw/lib/deepsea/vxc/common/isa/tensorcore_common_encodings.proto`
- `platforms/asic_sw/lib/deepsea/common/isa/common_encodings.proto`
- `platforms/asic_sw/lib/deepsea/vxc/common/dma_encodings.proto`


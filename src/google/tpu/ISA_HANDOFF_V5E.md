# v5e raw-ISA handoff — what is proven, what is not, and where to start

**2026-12-07. Live Colab v5e1 (libtpu 0.0.50 and 0.0.54).** Read this before
`ISA_PXC.md`, `HANDOFF.md` or `COMPACT_BODY.md`: those describe the *pxc
51-byte bundle* path, which turned out **not** to be what the executable
contains. This file is the current state.

---

## 0. TL;DR

* The v5e executable body is **4,624 × 64-byte instruction words**, executed by
  the `TensorCoreSequencer`. It is not a pxc `TensorCoreProgram`, and pxc has
  no compact-bundle type at all.
* We can **patch that body** (`pf_patch.py`, Riegeli + HighwayHash-64) and the
  **TPU executes it**. A zeroed body reaches the hardware and halts; a patched
  opcode changes the computation exactly as expected (verified: `<<`, `^`, `*`).
* We can **compile arbitrary StableHLO** on the TPU and serialize it
  (`hashx_pjrt --mlir FILE --serialize`), which gives a differential oracle:
  two tiny programs differing by one op differ in exactly one 64-byte record.
* Recovered instruction fields: **opcode = byte 37**, **immediate = bytes
  53..54 as `value << 6`**, operand/selector bits in **bytes 34..36**, byte 63
  is the constant `0x55`.
* The ISA is **`platforms_deepsea::jellyfish::isa.Program`** — a fully
  described proto with symbolic opcodes/registers. That is the map for the rest
  of the work. `tpu::EncodeProgram<EncoderDf|EncoderJf, Program>` exists in
  libtpu, so the proto can be encoded to 64-byte words by libtpu itself.
* **Not yet done:** operand (vreg) bit encoding, the full op set, control flow,
  and a working HashX kernel. The vector HashX kernel in `gen_hashx_pf.py`
  targets the wrong encoding and will not load.

---

## 1. The container (measured)

`hashx_pjrt --serialize` writes **Riegeli/records**, 7 chunks, HighwayHash-64
keyed with `0x2F696C6567656952…`.

```
record 0  48 B     type info (xla.TpuExecutableProto)
record 1  296148   DeepseaExecutableProto
record 2  5004330  CompilerMetadata (unrolled HLO text)
...
```

Record 1 nests:

```
1 -> 1 -> { 2:1, 3:32-byte hash, 5:80-byte sequencer, 8:core, 12:28-byte }
core (8):
  1: 1
  2: 10-byte segment descriptor {1:1, 2:1, 3:{2: size}}
  3: initialized_data      <-- the 64-byte instruction words
  4: 32-byte hash
```

`initialized_data` sizes: **295,936 B = 64 × 4,624** (0.0.50) and 310,784 B =
607 × 512 (0.0.54). Byte 63 is `0x55` in every record.

## 2. Patching and executing (silicon-verified)

`pf_patch.py` edits the chunk in place and recomputes both hashes; libtpu
otherwise fails with `chunk data hash mismatch`. It also finds the body by
walking the proto.

| body | result on v5e1 |
|---|---|
| as compiled | `load-run`, correct |
| one byte changed | runs |
| all zeros | loads, then `Node 0 halted unexpectedly at tag:pc TensorCoreSequencer:1:0x188` |
| record 0 ×4624 | hangs (restart the kernel: `colab restart-kernel -s <s>`) |

## 3. The instruction word (first fields, verified)

Compile `(iota + n) << 13 -> i8`, patch byte 37, run:

| byte 37 | output (n=0, lanes 0..7) | meaning |
|---|---|---|
| `0x48` | `00 00 00 00 00 00 00 00` | `(i+n) << 13` |
| `0x40` | `0d 0c 0f 0e 09 08 0b 0a` | `(i+n) ^ 13` |
| `0x28` | `00 0d 1a 27 34 41 4e 5b` | `(i+n) * 13` |

| bytes | field | evidence |
|---|---|---|
| 34..36 | operand/selector bits | changing `shl %s,%k` to `shl %k,%s` changes them |
| **37** | **opcode** (packed, not the enum value) | 0x48 shl, 0x40 xor, 0x28 mul, 0x58 sra |
| 53..54 | immediate `u16 = value << 6` | 13→0x0340, 7→0x01c0 |
| 63 | constant `0x55` | all records |

The opcode byte is not the enum number (XOR=4 → 0x40, MUL=7 → 0x28,
SHL=10 → 0x48, SRA=12 → 0x58), so it packs the opcode with other bits; the
operand bits are not decoded yet.

## 4. The ISA is a proto — use it, do not guess bits

From libtpu's embedded descriptors (`pfdesc.py`):

```
platforms/deepsea/jellyfish/isa/tensorcore_isa.proto

Program  { repeated Bundle bundles = 1; Annotations annotations = 2; }
Bundle   { scalar_0=1, scalar_1=2, ttu=3, vector_alu_0=13, vector_alu_1=14,
           vector_store=15, vector_load=16, vector_extended=17,
           vector_result=18, misc=19, imm_5..imm_0=20..25, vs2..vs0=26..28 }

VectorAluInstruction {
  opcode=1 VectorAluOpcode, x_reg=13 VectorRegister,
  y_encoding=7 VectorAluYEncoding, y_reg=14 VectorRegister,
  destination=15 VectorRegister, produces_register=12, predication=5 }

ScalarInstruction { opcode=1 ScalarOpcode, branch=106 BranchOperands, ... }
MiscInstruction   { opcode=1 MiscOpcode, vector_mask=103, vector_delay=105, ... }
VectorLoadInstruction / VectorStoreInstruction / VectorExtendedInstruction /
VectorResultInstruction  — all symbolic, all in the descriptor set.
```

Key enums (full lists are in `work/tpu/core.pb`, regenerate with `pfdesc.py`):

* `VectorAluOpcode`: 0 ADD, 1 SUB, 2 AND, 3 OR, 4 XOR, 7 FLOAT_MUL,
  10 SHL, 11 SHR, 12 SRA, 16..23 SELECT_VMSK0..7, 31 MOVE, 32..37 int compares,
  38 ADD_CARRY_OUT.
* `VectorRegister` VREG_0..31; `ScalarRegister` SREG_0..31; `PredicateRegister`
  PREG_0..14.
* `VectorAluYEncoding`: 0 VREG, 1/2 ±1, 3 ZERO, 8..19 imm/ones zero-ext,
  20..25 sign-ext variants, 26 IMM1_IMM0, 27 IMM3_IMM2, 28 IMM5_IMM4,
  29..31 VS0..VS2.

Encoder entry points in libtpu 0.0.54:

```
tpu::EncodeProgram<EncoderDf, Program>  @ 0x12673d70
tpu::EncodeProgram<EncoderJf, Program>  @ 0x1267ea40
EncoderDf::EncodeBundle / EncoderJf::DecodeBundle, BundleValidation
```

(`tpu::EncodeProgram` returns `StatusOr<TpuTypedHostDmaBuffer<u8,32>>`, i.e.
exactly the 64-byte-word DMA image.)

## 4b. The assembler path is verified on silicon (2026-12-11)

`isa/asmtest.py` passed end to end on a Colab v5e1, libtpu 0.0.54, `libtpu.so`
from /usr/local/lib/python3.13/dist-packages:

```
== T1 assembler fidelity on silicon ==
  24 records re-assembled by pfasm and re-run, all identical; 310 records are not ALU slots
== T2 the assembler reproduces a program the compiler would make ==
  K=13 and K=14 differ in 3 record(s): [414, 416, 417]
  K=13 output 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c
  K=14 output 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d
  record 414: pfasm's word equals the K=14 compiler word
  asm: op=5 imm=14
  patching K=13 with pfasm's word returned the K=14 answer
asm path: PASS
```

What this proves, and what it does not:

- **proven**: text -> `pfasm` -> 64-byte word -> splice -> device -> the exact
  arithmetic the compiler would have produced. `op=5 imm=N` is `add` by a
  constant, `f3` and the immediate field are right, and the Riegeli rewrite is
  accepted (`pf_highway.py` reproduces libtpu's own chunk hashes).
- **proven**: the disassembler names 4,020 of 4,584 records of a real HashX body
  from the recovered opcode table; 564 are another slot.
- **not proven**: multi-instruction programs. `dest` and the y source are still
  unmeasured, so a word can only be *replaced in place*, not composed.

Two things that cost a lot and should not be re-learned:

1. **HighwayHash is required.** libtpu verifies Riegeli chunk hashes; a patched
   file with stale hashes is rejected with `Failed to read proto merge record
   for xla.TpuExecutableProto split proto`. The PyPI package is
   `highwayhash-cffi` (plain `highwayhash` does not exist). `isa/pf_highway.py`
   is a validated pure-Python fallback.
2. **The HashX donor returns a per-lane boolean** (all zeroes), so it cannot
   show an instruction change. Any semantic test needs a kernel whose output is
   the arithmetic — `isa/alu.mlir.tmpl` is that kernel.

Next: `isa/probe.py --quick` measures the four remaining operand fields.

## 5. Tooling

| file | purpose |
|---|---|
| `pf_riegeli.py` | Riegeli/records reader (chunks, records, hashes) |
| `pf_patch.py` | body patcher: `--list`, `--zero-body`, `--set-body-byte` |
| `pfasm.c/.h` | **C assembler**: instruction word + Program-proto emitter |
| `hashx_pjrt.c` | `--mlir FILE` compiles arbitrary StableHLO; `--serialize`, `--load` |
| `pfdesc.py`, `pf_proto.py` | embedded descriptor extraction / dump |
| `pf_disasm.py` | pxc bundle disassembler (for the *inner* encoding, not the body) |

## 6. Exact reproduction

On a Colab TPU runtime (libtpu 0.0.50; addresses above are 0.0.54 but the C
client resolves by `dlsym`):

```bash
cd anubis-solver/src/google/tpu
gcc -O2 -I. -I../../hashx -o /tmp/hx2 hashx_pjrt.c ../../hashx/hashx.c -ldl

# compile a tiny program and keep the executable
/tmp/hx2 --lib .../libtpu.so --mlir /tmp/mini_add.mlir --serialize /tmp/mini_add.bin

# patch opcode -> xor, then run with no compile
python3 isa/pf_patch.py /tmp/mini_add.bin --set-body-byte $((413*64+37)) 0x40 --out /tmp/x.bin
/tmp/hx2 --lib .../libtpu.so --load /tmp/x.bin --window 8
```

`pf_patch.py` needs `highwayhash` (in `pyani/.venv`; not installable on the
Colab image — patch locally and upload the file).

## 7. Next steps, in order

1. **Operand encoding.** Compile variants that force different vregs at the
   same op position; diff bytes 34..37. Then `pfasm` can name dest/x/y.
2. **Full op set.** One compile per op (AND/OR/ADD/SUB/SHL/SHR/SRA/MUL,
   compares, select) — the diff gives the opcode byte.
3. **Control flow.** No branch has been seen yet. The scalar slot has
   `branch_absolute/relative/reg` (ScalarOpcode 8/9/10) and
   `Predication`; the HashX branch lowering is the main unknown.
4. **Validate against libtpu's own encoder.** Build a `Program` proto with
   `pfasm` and call `tpu::EncodeProgram<EncoderDf, Program>`; the output must
   equal the compiled body of the equivalent module. That closes the loop and
   lets the assembler emit bodies without any XLA compile.
5. Only then revisit HashX. The pxc lowering in `gen_hashx_pf.py` is for the
   *inner* encoding and is not loadable as-is.

## 8. Warnings

* Build the template and load it with the **same** libtpu version (0.0.50
  template under 0.0.54 → `base ABI version 163 vs runtime 167`).
* A hung kernel (`record 0 ×4624`) needs `colab restart-kernel`.
* Do not trust the mnemonic tables in `pfisa_ops.json` for this ISA; they
  describe the 51-byte pxc bundles.

---

## 9. `CartmanMadeCarolKillHerSelfMaybeBecuaseHerHusbandWasTalkingToAn14YearOld` — the C assembler (works today)

The assembler is named **CartmanMadeCarolKillHerSelfMaybeBecuaseHerHusbandWasTalkingToAn14YearOld**
(South Park S15E07 "T.M.I."). Sources stay `pfasm.c` / `pfasm.h`; `make` in
`isa/` builds the binary under the full name.

`isa/pfasm.c` + `pfasm.h`, no dependencies.

```bash
cd isa && make && ./CartmanMadeCarolKillHerSelfMaybeBecuaseHerHusbandWasTalkingToAn14YearOld --selftest
printf 'xor 13\n' | ./CartmanMadeCarolKillHerSelfMaybeBecuaseHerHusbandWasTalkingToAn14YearOld --emit
```

API:

```c
pfasm_insn in = { .op = PFASM_XOR, .has_imm = 1, .imm = 13,
                  .y_enc = PFASM_Y_IMM1_IMM0, .dest = 1, .x = 2, .y_reg = 3 };
uint8_t word[64];
pfasm_encode_word(&in, word);          /* 64-byte instruction word */
pfasm_disasm_word(word, line, sizeof line);
size_t n = pfasm_program_proto(ins, count, &buf);  /* Program proto bytes */
```

Validated against real compiler output: the words it emits for the eight
measured ALU ops are **byte-identical** to record 413 of the compiled
executables, and `--disasm` names all eight correctly on those same records.

Disassembly coverage is only the ALU slice: on a 528-record body the
disassembler names ~55 records; byte 37 is `0x00` on 473 of them (other slots
and the prologue/epilogue), so most of a real program is still "?".
`--disasm words.bin` prints one line per 64-byte word.

Known limits, by construction:

* opcode bytes are only known for `shl 0x48`, `xor 0x40`, `fmul 0x28`,
  `sra 0x58`; anything else keeps the template opcode and `pfasm_opcode_byte()`
  returns -1.
* operand bits (bytes 34..36) are not decoded; the template's bits are used
  unless `.has_operand_bits` / `.operand_bits` is set.
* the word encoder is for the ALU form only (the captured template). Other
  slots (load/store/misc/scalar) need their own captured template.
* `pfasm_program_proto` emits the symbolic `Program` proto for libtpu's
  `tpu::EncodeProgram<EncoderDf|EncoderJf, Program>`; feeding that output back
  as the executable body is the next milestone.

---

## 10. The proto encoder works — and the body is still a different encoding

This session got `tpu::EncodeProgram<EncoderDf|EncoderJf, Program>` working
from ctypes (libtpu 0.0.54):

```python
ctor  = base + 0x12904640   # Program::Program(this, arena)
parse = base + 0x1402e7f0   # proto2::MessageLite::ParseFromArray(this, buf, len)
encDf = base + 0x12673d70   # tpu::EncodeProgram<EncoderDf, Program>
encJf = base + 0x1267ea40   # tpu::EncodeProgram<EncoderJf, Program>
# sret = { u64 ok; u64 data; u64 size; }  ok == 1 on success
```

The `Program` wire proto for one ALU op is:

```
Program { bundles = 1 (field 1, message) }
Bundle  { vector_alu_0 = 13 / vector_alu_1 = 14 (message),
          imm_5..imm_0 = 20..25 }          # note: 25 is imm_0, 20 is imm_5
VectorAluInstruction { opcode=1, predication=5, y_encoding=7,
                       consumes_vector_register=10, consumes_scalar_register=11,
                       produces_register=12, x_reg=13, y_reg=14, destination=15 }
```

Two encoder rules learned from its own errors (both were fatal to the first
attempts):

* **`immediate presence`**: for `VECTOR_ALU_Y_IMM1_IMM0` the bundle must
  contain *both* `imm_0` and `imm_1`, even when `imm_1 == 0`. proto3 zero
  omission is not enough; emit `tag+0` explicitly.
* **slot rules**: `VECTOR_LOGICAL_SHIFT_LEFT` is only legal in
  `vector_alu_1` (field 14). The encoder rejects it in `vector_alu_0`
  ("Instruction only allowed in slot 1").

The encoded output is a **51-byte DMA image** (`TpuTypedHostDmaBuffer<u8,32>`,
1,024 B minimum for one bundle), not the executable's 64-byte body:

```
encoded SHL x=3,dest=4,imm=13 : 00e0c307f800007c0000e013a087f200…
body record 413               : 003c000f00f000000f00003c0000780000…
```

and `ToCompactProgramProto` on this Program refuses:

```
Unsupported GenericProgram type for compact serialization
```

So there are three distinct encodings and the body is the third one:

1. **51-byte pxc bundle** — `EncoderPfTensorCore`; what `pfisa_ops.json`
   and `gen_hashx_pf.py` target. Not in the executable.
2. **51-byte DMA image** — `tpu::EncodeProgram<EncoderDf|Jf, Program>`; we can
   now generate it from a symbolic proto.
3. **64-byte body words** — what the executable stores and the hardware runs.
   Not (1), not (2), not `CompactProgramProto` (that type does not exist for
   generic Program / pxc).

Next experiment: encode a **`BarnaCoreSequencerProgram`**
(`tpu::EncodeProgram<EncoderPfBarnaCoreSequencer, …>` @ 0x12680320,
`EncodeProgramForDma`) and compare with the body; the halt tag names
`TensorCoreSequencer`, and that is the remaining candidate for format (3).
If it matches, the assembler path is: build the sequencer proto → encode →
patch the segment.

### 10b. The sequencer encoder also works (32-byte bundles) — still not the body

`tpu::EncodeProgram<EncoderPfBarnaCoreSequencer, BarnaCoreSequencerProgram>`
(`0x12680320`) is reachable the same way, with `BarnaCoreSequencerProgram`'s
ctor at `0x129ab520` and the same `MessageLite::ParseFromArray`.

It requires a multiple of **16 bundles** (`kBundlesPerDmaChunk`). A program of
16 `scalar_halt` bundles encodes to **512 bytes = 32 bytes/bundle**:

```
000000000000000000000000e00300000f000000000000000000000000000000
```

So there are now four known encodings, and the executable's 64-byte words are
none of the three we can produce:

| # | encoding | size | produced by | in the executable? |
|---|---|---|---|---|
| 1 | pxc TensorCoreBundle | 51 B | `EncoderPfTensorCore` | no |
| 2 | Program DMA image (`EncoderDf/Jf`) | 51.2 B | `tpu::EncodeProgram<Df/Jf>` | no (bytes differ) |
| 3 | CompactProgramProto | 51+13? | `ToCompactProgramProto` | refused for generic Program |
| 4 | BarnaCoreSequencer DMA image | **32 B** | `tpu::EncodeProgram<PfBarnaCoreSequencer>` | no (pattern not found) |
| ? | **the body** | **64 B** | unknown | yes |

The 64-byte body is exactly 2 × 32, which points at a combined sequencer +
something image (channel program also encodes to 32-byte bundles:
`tpu::EncodeProgram<EncoderPfBarnaCoreChannel, BarnaCoreChannelProgram>` @
0x12680440). Next test: encode a 16-bundle channel program, then check whether
the body is the sequencer and channel images interleaved (32+32 per 64-byte
record), and whether a `TpuCoreProgramProto` built that way loads.

### 10c. The body is two 32-byte streams: sequencer + channel

Splitting every 64-byte body record into `[0:32]` and `[32:64]` and
concatenating each half:

```
first  halves (17,408 B) -> tpu::DecodeProgram<BarnaCoreSequencerProgram,...>  OK
second halves (17,408 B) -> rejected ("DmaSourceOpcode value 0x1", loop+branch)
random 17,408 B          -> rejected (enum error)
zeros  17,408 B          -> OK (an all-noop sequencer program is valid)
```

So `record = sequencer[32] ‖ channel[32]`, and the vector opcode fields we
recovered (byte 37, imm 53..54) live in the **channel** half, not in a pxc
bundle. The `BarnaCoreChannelBundle` proto confirms it: it carries
`vector_alu_0/1` (7..45: add/xor/shift/compare/select/…), `vector_load`,
`vector_store`, `vector_extended_result` and `scalar` (loop/branch bits).

Both streams encode at **32 bytes/bundle** with libtpu:

```python
seq  = EncodeProgram<EncoderPfBarnaCoreSequencer, BarnaCoreSequencerProgram>(0x12680320)
     # ctor BarnaCoreSequencerProgram 0x129ab520, needs bundles % 16 == 0
chan = EncodeProgram<EncoderPfBarnaCoreChannel,   BarnaCoreChannelProgram>(0x12680440)
     # ctor BarnaCoreChannelProgram   0x12962970
```

and `interleave(seq[i], chan[i])` is the 64-byte body.

**Caveat that explains the remaining byte mismatch:** everything above was
measured against a **0.0.50** template but encoded with the **0.0.54** wheel.
The two wheels differ in the ABI (163 vs 167), so the next check must run on
the Colab VM with the 0.0.50 library: encode 16 noop/halt bundles of each
stream, interleave, and compare with the template body's padding records
(the last four 64-byte records are identical and look like noop pairs).

If that matches, the pipeline is:

```
pfasm/Proto -> seq image (32 B/b) + chan image (32 B/b)
            -> interleave 32+32 -> 64-byte body -> pf_patch -> --load
```

### 10d. 0.0.50 encoders found and validated (32 B/bundle each)

On the Colab 0.0.50 wheel (symbols differ from 0.0.54):

```
tpu::EncodeProgram<EncoderPfBarnaCoreSequencer, BarnaCoreSequencerProgram> @ 0x191a6ab0
tpu::EncodeProgram<EncoderPfBarnaCoreChannel,   BarnaCoreChannelProgram>   @ 0x191a6bd0
BarnaCoreSequencerProgram ctor @ 0x19d8c920
BarnaCoreChannelProgram   ctor @ 0x19d4b490
MessageLite::ParseFromArray    @ 0x1b195120
```

Both encode at **32 bytes/bundle** and need `bundles % 16 == 0`:
`scalar_0.noop` → `000000000000000000000000e00300001f…`,
empty channel bundle → `00000000000000c0070000800f00000 01f00e003800f…`.

They do **not** yet reproduce the compiler's constant record prefix
`003c000f00f00000 0f00003c 000078` (present at the start of every body record,
including the padding at the end). That prefix must come from fields the
compiler sets per instruction — `predication`, `pipeline_stage`, `latency`,
`bit_width`, `resource_usage` — which a bare noop leaves at zero. Next: sweep
those five fields on one bundle until the 32-byte half equals a body half, then
the encoder is a drop-in producer of body words.

Watch out: the copy of `pf_patch.py` on the VM is older than the local one and
finds the body 2 bytes early (records appear shifted `78 55 00 3c…`). Re-upload
`isa/pf_patch.py` before any body analysis on the VM.

### 10e. The sequencer[32]+channel[32] split is FALSIFIED

Round-trip test on the tiny program's body (544 records):

1. first halves (17,408 B) decoded as `BarnaCoreSequencerProgram`: returned OK —
   **but the decoded program is degenerate**: 544 bundles of `scalar_halt` with
   every field zero.
2. `ByteSizeLong` = 11,968; `MessageLite::SerializeToArray` (0x1402f480)
   round-trips it.
3. Re-encoding that proto with the sequencer encoder gives **17,408 zero bytes**,
   not the body.

So the earlier "first halves decode OK" was a false positive: the decoder
accepts the data and produces halts, it does not *understand* it. The 32/32
split is not established and must not be assumed.

What is still solid: the 64-byte record, byte 63 = 0x55, opcode byte 37 and
immediate bytes 53..54 (verified by executing patched words), and the fact that
the body loads and runs.

Next approach — stop guessing at splits and read the loader:

* `tpu::TpuCoreProgram::FromProto` (0.0.54 @ 0x12663260) is the function that
  turns the serialized core program into the runtime program. Disassemble it
  and follow which decoder consumes `memory_segments.initialized_data`
  (`DecodeProgram`, `DecodeProgramForDma`, `DecodeBarnaCore…`), and with which
  `TpuVersion`.
* Equivalently, breakpoint/trace `Deserialize` on the VM with `ltrace`-style
  logging or by interposing the decoder symbols.
* A cheaper probe: flip a byte in the body at a known field (we know bytes 37
  and 53..54 are live) and read the runtime's own error/halt PC — it already
  told us `TensorCoreSequencer`.

### 10f. libtpu does not decode the body at load — it copies it

`tpu::TpuCoreProgram::FromProto` (0.0.54 @ 0x12663260) was disassembled end to
end. Every call it makes:

```
TpuCoreProgramAbi::FromProto
TpuPlatformTypeFromProto
TpuMemorySegmentSet::FromProto        <- copies initialized_data
TpuSequencerProgram::FromProto
memcpy / operator new / free
EnumMap<...>, __variant dtor, Status helpers
```

**No decoder is called.** The 64-byte body is copied from the proto into the
runtime program and handed to the driver as-is. That is consistent with every
`DecodeProgram*` rejecting it: there is nothing in the load path that knows the
format, so it must be the format the hardware fetches.

Consequence: we cannot ask libtpu to encode a body; the producer lives in the
compile path, and the way to learn it is the differential oracle (compile
StableHLO variants, diff the 64-byte records). That oracle already works:
`hashx_pjrt --mlir FILE --serialize` + `pf_patch` + execute.

Operand data points collected so far (`.ops` = record bytes 34..36, imm in
53..54):

| program | op | bytes 34..36 |
|---|---|---|
| `shl(add(iota,n), 13)` | shl | `3f 00 47` |
| `shl(iota, 13)` | shl | `1f 00 07` |
| `shl(shl(...), 13)` (2nd) | shl | `4f 00 67` |
| `shl(const, vreg)` | shl | `4f 08 60` |
| vector-register forms (`x_bcast`) | — | `9e 49 c0`, `5e 00 19`, … |

So bytes 34..36 are the operand/selector field, and the high nibble of byte 34
tracks the x register in the simple imm-form (1, 3, 4 for iota / add-result /
shl-result), but the encoding is not a plain nibble once vector operands are
involved. Next: compile a **register ladder** (same op, x taken from each SSA
value in turn) and tabulate the field against a known allocation.

### 10g. Operand bytes found functionally (patch + run, no compiler)

Oracle: `mini_xor.bin` computes `(iota + n) ^ 13` for n=0, so the correct output
is `0d 0c 0f 0e 09 08 0b 0a`. Patch one byte of record 413 and run `--load:
only the right operand value reproduces the output.

**byte 34 (high nibble) = x register.** Sweep `0x0f..0x7f`:

| byte 34 | output |
|---|---|
| `0f` | `fc 61 56 f9 …` |
| `1f` | `7f a0 b9 02 …` |
| `2f` | `aa f3 1a fa …` |
| **`3f`** | **`0d 0c 0f 0e 09 08 0b 0a`** ← x = add result |
| `4f` | `e6 55 80 ae …` |
| `5f` | `5c 08 a7 8a …` |
| `6f` | `38 6d 4f 83 …` |
| `7f` | `e7 28 b3 80 …` |

**byte 36 also selects what the program reads** (high nibble sweep, low nibble
kept at `7`):

| byte 36 | output | reads |
|---|---|---|
| `0f` | `0d 0d 0d …` | the constant 13 |
| `1f` | `00 00 00 …` | zero |
| `2f` | `0d 0c 0f 0e …` | correct |
| `3f` | `00 01 02 03 …` | iota |
| `4f` | `0d 0c 0f 0e …` | correct (= original) |
| `5f` | `00 01 02 03 …` | iota |
| `6f` | `06 8b ef 65 …` | other data |
| `7f` | `be 4a 11 68 …` | other data |

Two values (`2f`, `4f`) give the correct result and two (`3f`, `5f`) give iota,
so byte 36 is a register selector but not a plain 5-bit dest in the high
nibble — likely dest with a bank/alias bit, or the y operand. Needs one more
sweep (low nibble + byte 35) on a program with two distinct live values.

This functional oracle (patch → `--load` → read output) is the fastest way to
finish the operand encoding; it needs no compiler and no proto round-trip.

### 10h. byte 36 low nibble — it is not a simple register field

Sweep on the running xor program (byte 36 = `0x40 | v`, byte 34 fixed `3f`):

| byte 36 | output |
|---|---|
| `40` | iota `00 01 02 …` |
| `41` | adjacent pairs swapped `01 00 03 02 …` |
| `42` | `ff fe fd …` (bitwise NOT of iota) |
| `43..46`, `48..4c`, `4e`, `4f` | iota |
| **`47`** (original), `4d` | **correct `0d 0c 0f 0e …`** |

`41` swapping adjacent lanes and `42` inverting them means the low nibble is a
**lane/sublane control**, not part of a register number. So the register field
is elsewhere and byte 36 mixes destination with sub-lane selection; byte 34
remains the only clean selector (x). Next: sweep byte 35 and treat byte 36 as
`dest | lane-mode`, then wire the result into the assembler.

### 10i. Opcode table completed (8 ops) and byte 35

Compiled one StableHLO op at a time, same skeleton, and read record 413's
byte 37. Every value is `opcode << 3`:

| op | byte 37 |
|---|---|
| add | `0x18` |
| mul (float mul lowered) | `0x28` |
| and | `0x30` |
| or | `0x38` |
| xor | `0x40` |
| shl | `0x48` |
| shr (logical) | `0x50` |
| sra | `0x58` |

`sub` has **no distinct byte**: XLA lowers `sub(a, 13)` to `add(a, -13)`; the
record came out with opcode `0x18` and immediate `0xfcc0` (= -13 << 6).

`pfasm` now carries all eight and its selftest checks each emitted byte.

**byte 35** (the y side; `shl(const, vreg)` has `4f 08 60`, imm 0). Sweep on
the running program, correct output `0d 1a 34 68 d0 a0 40 80`:

| byte35 | output |
|---|---|
| `00` | constant 13 |
| `04` | **correct** |
| `08` | **correct** (original) |
| `0c` | all zero |
| `01,02,03,05,06,07,09..0b,0d..0f` | other data |

Two values (`04`, `08`) select the right y, so byte 35 is another selector with
aliasing (or a bank bit). Still not a clean field: with byte 34 only `3f` was
correct, here `04` and `08` both are — so byte 35 likely packs the y register
with a bank/half selector. One more sweep over 0x00..0xff with a program whose
y value is unique would settle it.

### 10j. Extended operand sweeps and a loop program

**byte 35** (y side; correct output `0d 1a 34 68 d0 a0 40 80`):

| byte35 | result |
|---|---|
| `04`, `08` | correct |
| `03` | garbage |
| `14 18 24 28 44 48 84 88 0c 10 20 40 80` | **all zero** |

So bits 4..7 act as an enable/valid bit and must stay 0; only `04` and `08`
select the right y among 0..15. Two aliases means the y field is not the whole
byte; the low bits select the register and something else selects the bank.

**byte 36** high nibble 8..15 → every value gives garbage, so the register
field never exceeds 7 in the high nibble (5-bit register split across fields).
Combined with the low-nibble lane control (`41` swaps pairs, `42` inverts), the
register encoding is split, not a nibble.

**A loop program compiles.** StableHLO `while` (v1.21 syntax: the `cond`
keyword, no block label, region args named by the operand names) compiles to a
528-record body, 33 KB, 330 distinct records. First inspection shows no obvious
branch record yet: byte 37 is `0x00` in 460 records (likely sequencer/noop and
the straight-line prologue), and the known ALU bytes appear only a handful of
times. So the branch encoding is still unknown; the loop body needs the same
byte-level differential treatment as the ALU op.

### Status of the "next 5"

1. byte 35 — **mostly done**: high bits are an enable, low bits select y with
   two aliases; exact bank encoding not settled.
2. byte 36 — **mostly done**: high nibble 0..7 is the register, low nibble is
   lane control (swap/invert); split-field layout confirmed.
3. operand model in the assembler — **blocked** on the bank/alias bit.
4. branch encoding — **not found**: loop program compiled, no branch record
   identified.
5. docs + commit — done.

### 10k. A chunk defined: 543 of 544 records are a reusable frame

Across seven compiled variants that differ only in one ALU op
(add, and, or, xor, shr, sra, mul; same shape: 8 lanes, one i8 output), the
bodies are identical except **record 413**:

```
records 0..412     constant prologue   (setup, lane/iota, constants, I/O)
record  413        the varied ALU op
records 414..543   constant epilogue
```

So a program of this shape is a **fixed 543-record frame plus one op record**.
That is the practical way to author bodies without decoding every record: copy
the frame verbatim, replace/add op records, keep the length. The frame is
shape-dependent (lane count, output dtype), so it must be re-captured per shape
by compiling one program of that shape.

This also says the unknown records are the *frame*, not arbitrary: to define
them, compile shape variants (8 vs 16 lanes, i8 vs i32 output, different
constants) and diff — each variant moves a specific subset of the frame.

### TPU session lost

The adopted v5e1 assignment was reclaimed after ~2 h. `new --tpu V5E1` now
returns `503 Service Unavailable` and the account balance is 0.00 units, so
silicon work resumes when Colab grants a runtime. All host-side work (diff,
patch, assemble, docs) continues without it.

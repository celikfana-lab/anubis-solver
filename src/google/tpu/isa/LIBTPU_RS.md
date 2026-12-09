# libtpu-rs: the ISA schema we were missing

Checkout: `/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/libtpu-rs` (22 MB),
SamuelMarks/libtpu-rs — a clean-room Rust reimplementation of libtpu 0.0.53.1
with 744 recovered `.proto` schemas, a VLIW compiler and a TPU emulator.

This one is different from the XLA checkout: **it has ground truth**, and the
ground truth is verifiable against silicon we already measured.

## Verification 1 — the protos are real

Message and field names from a protobuf descriptor table live in the binary as
plain strings. Checked against our own `libtpu.so` (0.0.54, 469 MB):

```
$ for s in vector_integer_add vector_bitwise_xor CreateSublaneMask \
           TensorCoreVectorAlu sublane_permute vector_select_vmsk0 eup_push; do
      printf "%-24s %s\n" "$s" "$(strings -a libtpu.so | grep -c -x "$s")"; done
vector_integer_add      2
vector_bitwise_xor      6
CreateSublaneMask       7
TensorCoreVectorAlu     3
sublane_permute         3
vector_select_vmsk0     6
eup_push                4
```

All present. The schemas are carved from `protodesc_cold`, not invented.

## Verification 2 — the opcode numbering is the one we measured

The recovered `asic_sw.deepsea.vxc.isa` protos put every slot's instructions in
a `oneof inst { ... }` whose **field numbers are the opcode enum**. Running our
eight silicon-verified opcode bytes through it:

```
stored = byte37 >> 3          enum = stored + 2
```

| op | byte37 | stored | enum | vxc vector_alu |
|---|---|---|---|---|
| add | 0x18 | 3 | 5 | `vector_integer_add` |
| mul | 0x28 | 5 | 7 | `vector_integer_multiply` |
| and | 0x30 | 6 | 8 | `vector_bitwise_and` |
| or  | 0x38 | 7 | 9 | `vector_bitwise_or` |
| xor | 0x40 | 8 | 10 | `vector_bitwise_xor` |
| shl | 0x48 | 9 | 11 | `vector_logical_shift_left` |
| shr | 0x50 | 10 | 12 | `vector_logical_shift_right` |
| sra | 0x58 | 11 | 13 | `vector_arithmetic_shift_right` |

**8/8.** Two independent derivations (their descriptor carving, our patch-run
oracle) agree, so both are trustworthy from here on.

## What that buys us

`pf_opcodes.json` (in this directory) now holds the **complete opcode table**:

| slot | ops | enum range |
|---|---|---|
| `vector_alu` | 131 | 5..135 |
| `vector_extended` | 98 | 5..102 |
| `scalar_alu` | 77 | 5..82 |
| `vector_load` | 51 | 5..55 |
| `vector_store` | 20 | 5..24 |
| `vector_result` | 4 | 5..8 |
| `dma` | 3 | 6..8 |
| `vector_scalar` | 1 | 8 |
| `immediates` | 1 | 10 |

386 instructions total, where before we had 8. The `pxc` generation (Pufferfish,
also carved, 594 ops) uses a *different* numbering, so the `vxc` set is the one
that matches our silicon. `pf_opcodes.json` therefore stores `vxc`.

Tooling: `./pf_ops.py --table [slot]` dumps a table, `./pf_ops.py --name BODY.bin`
histograms a raw 64-byte-record body, `--name A --diff B` lists changed records.

First real result — the 544-record `op_add` mini body:

```
473  (no ALU slot)          <- the frame, as established
 21  vector_bitwise_xor
 15  vector_logical_shift_right
 13  vector_integer_multiply
  6  vector_integer_subtract
  4  vector_integer_add
  3  vector_bitwise_or
  2  vector_bitwise_and
  2  vector_floor
  1  vector_convert_f32_to_if8_stochastic
  1  vector_convert_f32_to_bf16_stochastic
```

So 71/544 records are ALU, 473 are another slot — which is exactly the 473/543
`byte37 == 0x00` figure from the handoff. Those 473 are not "unknown ALU"; they
are load/store/scalar/extended/result records whose opcode lives elsewhere in
the word.


## Verification 3 — "vfc": the name is real, the layout is not

The repo's `ViperfishIsaCodec` claims a 52-byte bundle with magic `0x55` at byte
0 and a HighwayHash tag at byte 7. Checked against the shipped binary and against
the bodies it produced.

**The name exists, but it is not the TensorCore encoder.** Counting `::vfc::`
symbols in `libtpu.so` 0.0.54:

```
vxc 17476   gxc 36641   gfc 17437   pxc 12895   vfc 6758   jxc 1349   jfc/iwc 0
```

and `asic_sw::driver::deepsea::vxc::vfc::` is a **SparseCore + driver/profiler**
namespace: 4,414 `SparseCore*` symbols against 9 "TensorCore" ones, and those 9
are `xprof::tpu::TensorCore*Subscriber` plus
`vfc::HardwareAttributes::GetNumberOfTensorCores()`. The namespaces that actually
own a `TensorCoreProgram` are `platforms_deepsea::vxc`, `platforms_deepsea::pxc`,
`asic_sw::deepsea::gxc::glc` and `asic_sw::deepsea::gxc::gfc`.

**The layout is refuted three ways** by a real 295,936-byte body:

| check | claimed | measured |
|---|---|---|
| bundle width | 52 bytes | 64 — `295,936 = 64 x 4,624` exactly; `/52 = 5,691.077` |
| magic position | byte 0 | byte **63**; `0x55` appears 4,624x, every one at offset ≡63 (mod 64) |
| hash tag | byte 7 | byte 7 is constant `0x00` across all 4,624 records; so is byte 0 |

The 64-byte stride is also confirmed on silicon: patching `413*64 + 37` changes
exactly record 413's operation, so the byte offset really is `record * 64`.

Their magic *value* `0x55` is correct — it is a real constant of the format. The
width, the position and the tag scheme are reconstructions that do not hold.

Reported upstream with the full evidence and a test-vector offer:
https://github.com/SamuelMarks/libtpu-rs/issues/1


## Verification 4 — byte 37 is `((op - 2) << 3) | f3`, not just the opcode

The parity test in `pfasm` (assemble the opcode and immediate back out of a real
record, require the same 64 bytes) failed on 25 of 33 records until the low three
bits of byte 37 were treated as a field of their own. Real values:

```
rec 299 0x00   (not an alu slot)
rec 303 0x18   add,  f3=0        rec 412 0x18  add,  f3=0
rec 319 0x41   xor,  f3=1        rec 327 0x42  xor,  f3=2
rec 318 0x51   shr,  f3=1        rec 338 0x54  shr,  f3=4
rec 325 0x22   sub,  f3=2        rec 333 0x23  sub,  f3=3
rec 368 0x39   or,   f3=1        rec 370 0x3a  or,   f3=2
rec 409 0xb0   floor, f3=0       rec 414 0xf0  convert_f32_to_if8, f3=0
```

So `op = (byte37 >> 3) + 2` and `f3 = byte37 & 7`. Everything measured on the
silicon so far happened to have `f3 = 0`, which is why the simpler form looked
complete. With `f3` supported, all 33 template-shaped records re-encode
byte-exactly (33/33).

`pfasm` emits it (`shr f3=1`, `--opcodes`, `--selftest --donor BODY`), and the
finding is in `pfasm.h` and the commit that added it.

## What *not* to trust

The repo also ships hand-written **binary encoders** (`compiler/isa/codecs.rs`)
with per-generation slot layouts. Those do not match our measured bodies:

| claim | their value | our silicon |
|---|---|---|
| v5 bundle width | 52 bytes (`vfc`, magic `0x55` at byte 0) | 64-byte records, magic `0x55` at byte **63** |
| opcode position | `raw[28..30]` (v1 slot, 16-bit LE) | byte 37 (5 bits, `<<3`) |
| register fields | byte-aligned `raw[32..36]` | nibble-packed, byte 34 high nibble = x |

Their layout is a plausible reconstruction, not a measurement. Use the schemas,
ignore the encoder. Record 413 in hex, for the record:

```
  0: 003c000f 00f00000 0f00003c 00007800     <- recurring filler / no-op slots
 16: 00f00000 003c0000 00f00000 00c00300
 32: 00003f00 47183800 00000000 00000000     <- 37 = 0x18 opcode, 36 = 0x47 lane ctl
 48: 00000000 00400300 0000000f 00007855     <- 53..54 imm, 63 = 0x55 magic
```

## Remaining gap, now much smaller

1. **Slot boundaries inside the 64-byte word.** The ALU slot is bytes 32..39.
   The other slots' offsets are still unknown; the vxc schema says *what* they
   are (load/store/scalar/extended/result/dma/cmem/misc) but not where they sit.
   Cheapest experiment once a TPU is back: compile kernels whose only operation
   is a shuffle (`vector_sublane_permute`), a load, and a store, diff against the
   all-halt baseline, and read off the offset carrying `(enum-2)<<3`.
2. **The 473 non-ALU records of the frame** become interpretable as soon as (1)
   lands, because the schema already names every candidate.
3. Branch/loop encoding is still unidentified — it is a bundle-level `misc` or
   `vector_result` matter, not an ALU opcode.

None of this needs the missing session for the *schema* work; it needs silicon
for the last offset map.

See also: `ISA_HANDOFF_V5E.md` (fields, encoders, gaps), `MOSAIC_MAP.md`
(semantic inventory from XLA), `PATCHING.md` (patch path).

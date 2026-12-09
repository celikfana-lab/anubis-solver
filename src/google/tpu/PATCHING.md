# Patching the v5e executable body — it runs, and that is the problem

**2026-12-07, live Colab v5e1.** Two silicon results and a new wall.

## 1. The body is patchable, and the TPU executes it

`pf_patch.py` edits the Riegeli container in place and recomputes both
HighwayHash-64 values (header `[8:40]` and the chunk data). Without that the
loader refuses with `chunk data hash mismatch`.

| file | body | load result |
|---|---|---|
| original | as compiled | `rc 0`, `load-run: 8192 lanes` |
| `--set-body-byte 100 0xaa` | one byte changed | **`rc 0`, runs** |
| `--zero-body` | 295,936 zeros | loads, then `INTERNAL: Node 0 halted unexpectedly at tag:pc TensorCoreSequencer:1:0x188` |

So the body is **not validated for content at load**. libtpu deserializes and
executes whatever 64-byte records are there. A zeroed body reaches the
hardware and halts inside `TensorCoreSequencer`.

That gives a clean oracle for the encoding: patch bytes, load, read the halt
PC. `pf_patch.py` is the tool.

## 2. The body is sequencer words, not the 51-byte pxc bundles

* `initialized_data` = 4,624 × 64 B, byte 63 constant `0x55` (4,624/4,624).
* Every 51-byte extraction of a record fails `tpu::DecodeProgram`
  (`First check byte is invalid`), with the 2-byte chunk slack tried at four
  positions.
* `DecoderPfTensorCore::DecodeProgramForDma` also rejects it at every offset.
* The **generic jellyfish decoder parses the record as a bundle** — it reports
  every slot (`v0_op=7`, `v0_x=48`, `imm_5=120`, …) and rejects only
  `msc_op=28`. So the 64-byte record has the same *slot* structure as a
  tensor-core bundle, but is not the 51-byte encoding.
* The halt names `TensorCoreSequencer`, and there is a separate
  `asic_sw::deepsea::pxc::pfc::isa::BarnaCoreSequencerProgram`.

Read: the executable carries the **sequencer program that issues tensor-core
bundles**, and `TensorCoreBundle`/`BundleSizeBytes()==51` is the *inner*
encoding used by the unit, not the one stored in the executable. The pxc
encoder addresses in `ISA_PXC.md` build that inner encoding; nothing in
`initialized_data` is in that form.

## 3. What this means for the HashX kernel

The gate is no longer "get the loader to accept a program" — it does. The gate
is "emit valid 64-byte sequencer instructions". That is a second, larger ISA
than the one documented in `ISA_PXC.md`.

Concrete next steps, in order of cost:

1. **Find the sequencer's ISA surface.** `BarnaCoreSequencerProgram` has
   encoder/decoder symbol pairs in libtpu:
   `DecoderPfBarnaCoreSequencer::DecodeProgramForDma` parses the body far
   enough to reject an enum (`DmaSourceOpcode value 0x1`), so the 64-byte
   layout is close to what it wants; the framing (header/size) is the missing
   piece.
2. **Patch-to-halt mapping.** With `pf_patch.py` + the halt PC, mutate one
   field at a time and watch the PC; that recovers instruction boundaries
   without a schema.
3. Only then ask whether the sequencer can issue the vector ops HashX needs,
   or whether a tiny sequencer loop plus an HBM tensor-core bundle image is
   the actual design.

## Reproduce

```bash
# local, needs the venv (has highwayhash)
python3 pf_patch.py tmpl050.bin --list
python3 pf_patch.py tmpl050.bin --zero-body /tmp/t_zero.bin
# on the VM, load with the *same* libtpu that produced the template
/tmp/hashx_pjrt --lib .../libtpu.so --load /tmp/t_zero.bin
```

Note: a template built with 0.0.50 refuses to load under 0.0.54
(`base ABI version required by the program (163) ... runtime 167`). Build and
load with the same wheel.

---

# 4. The 64-byte instruction word — first fields, verified on silicon

Method: compile tiny StableHLO modules with `hashx_pjrt --mlir FILE
--serialize`, diff their bodies. A minimal module's body is 544 records and
exactly one record differs per op, so the diff *is* the encoding.

Compiled `(iota + n) << 13 -> i8`, then patched the one opcode byte and ran it:

| opcode @ byte 37 | output for n=0, lanes 0..7 | meaning |
|---|---|---|
| `0x48` (as compiled) | `00 00 00 00 00 00 00 00` | `(i+n) << 13` truncated to i8 |
| `0x40` (patched) | `0d 0c 0f 0e 09 08 0b 0a` | `(i+n) ^ 13` — exactly |
| `0x28` (patched) | `00 0d 1a 27 34 41 4e 5b` | `(i+n) * 13` — exactly |

So a hand-patched instruction executes with the expected semantics. We can
author instructions.

Recovered fields of the op record (byte offsets in the 64-byte word):

| bytes | meaning | evidence |
|---|---|---|
| 34..36 | operand/selector bits | changing `shift_left %s,%k` to `shift_left %k,%s` changes 34,35,36 |
| **37** | **opcode** | `0x48` shl, `0x40` xor, `0x28` mul, `0x58` sra |
| 53..54 | immediate, `u16 = value << 6` | constant 13 → `0x0340`, 7 → `0x01c0` |
| 63 | constant `0x55` | all records |

Everything else in the record is a fixed template for this instruction form.

Reproduce:

```bash
gcc -O2 -I. -I../../hashx -o /tmp/hx2 hashx_pjrt.c ../../hashx/hashx.c -ldl
/tmp/hx2 --lib .../libtpu.so --mlir mini_add.mlir --serialize /tmp/mini_add.bin
python3 pf_patch.py /tmp/mini_add.bin --set-body-byte $((413*64+37)) 0x40 --out /tmp/x.bin
/tmp/hx2 --lib .../libtpu.so --load /tmp/x.bin --window 8
```

Remaining for a HashX kernel: the operand encoding (dest/x/y vregs), the full
op set (and/or/add/shifts/mul/compare/select), and control flow. The diff
oracle above answers each one in one compile.

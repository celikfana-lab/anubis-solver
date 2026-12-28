# `vxcasm` — full assembler for the Viperfish / `vxc` TensorCore ISA

`vxcasm.py` assembles all **386** `vxc` instruction oneofs (the logical ISA in
`libtpu-rs/docs/reverse_engineering/VXC_ISA_COMPLETE.md`) into real 64-byte
Viperfish bundles. It does not hand-encode bit positions: it builds a normal
`asic_sw.deepsea.vxc.isa.TensorCoreProgram` protobuf and calls the shipped
`libtpu.so`'s own native program parser and

```
tpu::EncodeProgram<viperfish::isa::EncoderVfTensorCore,
                   asic_sw::deepsea::vxc::isa::TensorCoreProgram>
```

The encoder is the same one used by libtpu 0.0.54 on TPU v5e. Output records are
64 bytes with the `0x55` check byte at byte 63 (not the stale 52-byte,
magic-at-byte-0 layout).

Files:

| file | purpose |
|---|---|
| `vxcasm.py` | assembler library + CLI |
| `vxc_descriptors.pb` | the 15-file vxc `FileDescriptorSet` extracted from libtpu 0.0.54 |
| `test_vxcasm.py` | 13 tests, including all 386 opcodes with every operand field populated |

## Quick start

```bash
# binary image
python3 anubis-solver/src/google/tpu/isa/vxcasm.py program.s -o program.bin

# one 128-hex-digit line per 64-byte bundle (stdout default)
python3 anubis-solver/src/google/tpu/isa/vxcasm.py program.s

# show all 386 instructions and their operand fields
python3 anubis-solver/src/google/tpu/isa/vxcasm.py --list-ops
python3 anubis-solver/src/google/tpu/isa/vxcasm.py --list-ops vectorload

# self-test (prints schema/encoder info, encodes all 386 opcodes)
python3 anubis-solver/src/google/tpu/isa/vxcasm.py --selftest
```

From Python:

```python
from vxcasm import VxcRuntime

rt = VxcRuntime()
image = rt.assemble("""
    va0.vector_integer_add dest=1 x=2 y=3
    {                       # one bundle with parallel slots
        scalar_alu_0.halt
        vector_load dest_vreg=9 stride=VECTOR_STRIDE_ONE
    }
""")
assert len(image) % 64 == 0 and image[63] == 0x55
```

## Syntax

- One source line is one 64-byte bundle. Multiple slots in a bundle are
  separated by `;`.
- `{ ... }` groups multiple lines into one bundle; `#` and `//` start comments.
- An instruction is `[slot.]opcode [field=value ...]`. Commas between operands
  are optional.
- If the slot prefix is omitted, the assembler picks the first free slot that
  can encode the opcode. EUP ops 129..135 only fit `va3`; scalar ops 77..82
  only fit `s1`; load ops 13..55 only fit `vl2`.
- `.raw <128 hex digits>` inserts one complete 64-byte bundle verbatim.

### Slots

| prefix | bundle field |
|---|---|
| `va0 va1 va2 va3` | `vector_alu_0 .. vector_alu_3` |
| `ve0 ve1` | `vector_extended_0 .. 1` |
| `vr0 vr1` | `vector_result_0 .. 1` |
| `s0 s1` | `scalar_alu.scalar_alu_0 .. 1` |
| `dma` | `dma` (mutually exclusive with scalar slots) |
| `vl0 vl1 vl2` | `vector_load_0 .. 2` |
| `vstore` | `vector_store` |
| `imm` | `immediates` sideband (`imm_0..imm_5`) |
| `vscalar` | `vector_scalar` sideband (`vs0..vs3`) |

### Operands and values

- Names are the proto field names shown by `--list-ops` (for example
  `dest`, `x`, `y_src`, `y_vreg`, `vex_source`, `vmsk`, `stride`, ...).
- Integers accept decimal, `0x` hex, and `0b` binary.
- Enum fields accept the full constant (`VECTOR_Y_ZERO`,
  `PREDICATION_ALWAYS`) or the suffix after the enum prefix (`ZERO`,
  `ALWAYS`), case-insensitively, or a numeric enum value. Predicates also
  accept `p0..p13`, `always`, `never`.
- Envelope metadata allowed alongside operands: `predication` (alias `pred`),
  `predication_inversion` (`pred_inv`), `latency`, `bit_width`.
- Vector ALU shorthand: `y=3` means `y_src=VECTOR_Y_VREG,y_vreg=3`; a symbolic
  `y=ZERO` sets the `VectorY` selector instead.
- Sidebands can be populated directly, e.g. `imm imm_0=0x12345678` or
  `vscalar vs0=1 vs3=32`. `imm.no_instructions` and
  `vscalar.no_instructions` are also accepted.

Example:

```
# bundle 0: vector add + scalar halt + immediate/vector-scalar sidebands
va0.vector_integer_add dest=1 x=2 y_src=VECTOR_Y_VREG y_vreg=3;
s0.halt;
imm imm_0=0x12345678;
vscalar vs0=1 vs3=32

# bundle 1: multi-line brace form, auto-allocated slots
{
    vector_integer_add dest=4 x=5 y_src=VECTOR_Y_ZERO
    vector_float_multiply dest=6 x=7 y=8
    vl2.vector_load dest_vreg=9 stride=VECTOR_STRIDE_ONE
    vstore.vector_store source_vreg=11 stride=VECTOR_STRIDE_ONE
    ve0.matrix_multiply_f32_rounded vex_source=VEX_SOURCE_PORT_ENCODING_V0_X mxu=1
}
```

## Worked example

`../asm/sha256_vxc.s` is a complete 64-round SHA-256 kernel for the Anubis
single-block workload (3360 vector-ALU operations in 1125 bundles), generated
by `../asm/gen_sha256_vxc.py` and assembled with this tool. The generator's
`--emulate` mode checks the emitted text against `hashlib.sha256`; the test
suite lives in `../asm/test_sha256_vxc.py`.

## Scope and limits

- Covers every oneof case in the `vxc` TensorCore descriptors (386 ops):
  Scalar 77, Vector ALU 131, Vector Extended 98, Vector Load 51, Vector Store
  20, Vector Result 4, DMA 3, Immediates 1, Vector-Scalar 1.
- Instruction syntax uses the canonical proto opcode and operand names. The
  formatter's typed mnemonic aliases (`vadd.8x128.f32`, etc.) are not separate
  proto fields and are not yet parsed as input aliases.
- This is `vxc` / Viperfish only. It does not encode legacy 51-byte `pxc`
  Pufferfish or `vxc.vfc` SparseCore programmes; `pf_bundle.py`/`pfasm.c`
  remain the separate pxc tooling.
- Addresses are for libtpu 0.0.54. For another unstripped wheel the runtime
  tries an `nm` symbol lookup; `--lib` and `--descriptors` select a different
  runtime/extract.

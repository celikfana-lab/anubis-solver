# HashX → Pufferfish (pxc) raw-ISA JIT (`gen_hashx_pf.py`)

**Status: the kernel fits.** 412,591 bundles, live-set peak **30/32** vector
registers, digests bit-exact vs `hashx.c` in `pf_sim` after the 32-register
rewrite, and every op cross-checked against libtpu's own encoders **and** its
`TensorCoreProgram` proto parser. No TPU silicon was attached; what still needs
hardware is in `gen_hashx_pf.PENDING_ON_SILICON`.

See `ISA_PXC.md` for the recovered ISA reference and `HANDOFF.md` for the
container/loader half.

## What changed (2026-12-03)

Two discoveries from libtpu's embedded descriptors removed the blocker:

1. **Immediate operands.** `VectorY = VECTOR_Y_IMM1_IMM0` makes the y operand a
   32-bit value from the `imm0`/`imm1` bundle fields. Every HashX constant —
   SipHash keys, `0xee`/`0xdd`, sign-extended add/xor immediates, **shift
   amounts** — is now an immediate operand. No constant register is ever live,
   and `vector_move` (the `vimm` mnemonic, case 17) is a one-instruction
   register/immediate move.
2. **In-place predicated branch replay.** The old lowering kept a 16-register
   snapshot of the state and re-ran the branch body on a second copy (32
   registers just for state). The body is now replayed **in place** with every
   write predicated per lane: `dst = take ? new : dst`. Lanes that did not take
   the branch keep their pass-1 value; lanes that did evolve through pass 2.
   No snapshot, no second register set.

Also fixed:

* `pf_emit` operand order is **proto field order** `[vx, y_src, dest,
  y_src_vreg, ...]`, not the old `[dest, vx, vy]`. The old order was wrong: the
  encoder's first operand slot is fed from `vx`, not `dest`.
* The slot message must carry `predication = PREDICATION_ALWAYS (15)` at
  struct `+0x1c`; a zeroed message emits `PREG0_IS_1` and the instruction would
  never run unconditionally.
* `init_state` copied the SipHash state to `r4..r7` before the last four rounds
  instead of after; finalization now writes `w0..w3` over `r0..r3` instead of
  allocating eight more registers.

## Use

```python
import sys; sys.path.insert(0, "src/google/tpu/isa")
import gen_hashx_pf as G, pf_alloc

# keys[4] u64 + prog (4*count u32: opcode,dst,src,imm32) + count from
# hashx_export() in src/hashx/hashx.c (test_hashx_pf.py has a ctypes shim)
jr = G.jit(keys, prog, count)
rw, nregs, mapping = pf_alloc.rewrite(
    jr.program, nregs=32, inputs=[jr.nonce["nonce_lo"]])
# rw is the encodable program; mapping[nonce_lo] is the physical nonce vreg
```

**Runtime input:** per-lane nonce in vreg `mapping[jr.nonce["nonce_lo"]]`
(lane-per-nonce). `nonce_hi` is the immediate 0.
**Outputs:** physical `mapping[v]` for `v in jr.outs`
(`w0.lo,w0.hi,w1.lo,w1.hi,w2.lo,w2.hi,w3.lo,w3.hi`); digest = LE `w0..w3`;
then `halt`. **Re-verify any hit with `hashx_hash()`.** Difficulty check and
result store are not included.

## Build a loadable program (no XLA compile)

```bash
cd src/google/tpu/isa
python3 pf_build.py --check-only                     # wire ⇄ direct self-check
python3 pf_build.py --data-hex 616e75626973 --out /tmp/hashx
#  -> /tmp/hashx.program  TensorCoreProgram wire bytes (~6.7 MB, 413631 bundles)
#  -> /tmp/hashx.ir.txt   the rewritten 32-vreg IR

# on Colab, after one `hashx_pjrt --serialize` template:
python3 pf_template.py --program /tmp/hashx.program --out /tmp/patched.bin
./hashx_pjrt --load /tmp/patched.bin
```

`pf_build` pads to a multiple of 10 bundles and refuses to write the program
unless the wire path and the direct slot-encoding path produce the same HBM
image (halt check bytes excepted).

## Inspect

```bash
python3 pf_disasm.py /tmp/hashx.program --head 20
python3 pf_disasm.py /tmp/hashx.program --stats          # mnemonic histogram
python3 pf_template.py TMPL --dump-program /tmp/tmpl.bin # field 12 of a template
python3 pf_disasm.py /tmp/tmpl.bin --head 40             # read a Colab template
```

`pf_disasm.py` calls libtpu's own `FormatBundleWithLocation<FormatterPf,...>`,
so the text is the compiler's, not a reimplementation.

## Verify

```bash
python3 test_hashx_pf.py     # 10 checks, needs gcc + libtpu for encoding
python3 test_pf_loader.py    # 21 checks: bundle -> program -> template
```

Checks: 8-lane `pf_sim` digest == `hashx.c::hashx_hash` for several challenges
and boundary nonces; wire/direct HBM images byte-identical; every op encodes to
51 bytes; live peak ≤ 32; `pf_alloc.rewrite` uses 32 and the rewritten program
still matches `hashx.c`.

## What the JIT emits

| slot-IR | pxc |
|---|---|
| `vadd`/`vsub`/`vand`/`vor`/`vxor` | `VectorAlu0` cases 6/7/8/9/10 |
| `vshll`/`vshrl` | `VectorAlu1` cases 30/31 |
| `veq32`/`vne32` | `VectorAlu0` cases 38/39, **writes `vmN`** |
| `vmask_and`/`vmask_not` | `Misc` cases 18/17 (`vmand`, `vmneg`) |
| `vselm` | `VectorAlu0` cases 21..28 `vsel.8x128 vmN, t, f` |
| `vmov` | `VectorAlu0` case 17 `vector_move` (register **or** immediate) |
| `Imm(v)` as an operand | `y_src = VECTOR_Y_IMM1_IMM0`, `imm0/imm1` |
| `halt` | `Scalar0` case 6 |

No integer vector multiply: `_mul32` is a shift-add sequence (32 steps; 16 for
the 16×16 products inside `mulhi32`). 64-bit arithmetic is u32 pairs.

## Remaining (silicon)

1. **`vsel` truth table.** The formatter prints `vsel.8x128 vmN, y, vx`; the
   IR assumes `dest = mask ? y : vx`. If the first silicon run inverts it, flip
   the two operands in `pf_emit.parts_for` (`VSELM`).
2. Immediate broadcast semantics (`VectorY`), shift amount from an immediate y,
   the meaning of `vsub`'s operands (the formatter prints `y, vx`, but the proto
   and StableHLO lowering imply `vx - y`), and intra-bundle hazards are encoded
   but not executed on silicon.
3. The template must be inspected on the first Colab run: whether field 12 is
   the full proto and whether the sequencer tolerates the replaced body.
4. Instruction count: 413k bundles (~21 MB HBM image) is an unrolled,
   correctness-first schedule. Multi-slot packing (`pf_emit.packed_bundles`)
   only gives 1.17x here because the program is a dependency chain. Real
   throughput needs the hardware multiply path and ideally the scalar-core
   variant with real branches (see `ISA_PXC.md` §4).

# The operand fields: what is known, and what a static body cannot tell you

The opcode is measured. The operands are not. That is the whole reason
`or`, `xor`, `and` and `add` "do not work" in `pfasm` — the opcode byte encodes
fine, but there is no way yet to say *`v1 = v2 ^ v3`*.

## What is measured

| field | evidence |
|---|---|
| byte 37 = `((op - 2) << 3) \| f3` | patched, re-loaded, read the output back: `<<`, `^`, `*` all produce the right answer |
| bytes 53..54 = immediate `<< 6` | same, with `sub` lowered to `add` of `-13` (`0xfcc0`) |
| byte 34 high nibble influenced the result | patched, saw the output change |
| byte 63 = `0x55` on all 4,624 records | counting |

## What is *not* measured

- the destination register
- the y source (a vreg, or one of the constant selectors)
- whether x is 4, 5 or 6 bits wide
- the per-instruction element type and the 8-bit sublane mask

## Attempt 1 — recover them by dataflow. It failed.

If `dest` and the sources are somewhere in bytes 33..39, a real program is a
dataflow graph, so each record's sources should have been written by an earlier
record. Score every candidate `(x, y, dest)` triple as the fraction of sources
already defined, and compare against the same triple over shuffled record order
(the control), because several bytes hold small constants that trivially
"pass".

```
116 field offsets x {hi,lo,5-bit,6-bit} -> 1,152 distinct (x,y,dest) triples
                                            (each field must vary, >= 4 values)
triples separating from their shuffled control by > 0.25:   0
```

Zero. The single-body dataflow signal is not there: the compiler emits VLIW
bundles with independent slots, most sources here are broadcasts and constants,
and record order is not a dependency order. **This cannot be solved from static
bodies.** It needs the patch-run oracle.

## What the Rust port says the shape should be

`libtpu-rs/crates/libtpu-core/src/compiler/vliw.rs` models the slot as

```rust
pub struct VectorAluSlot {
    pub opcode: u16,
    pub element_type: u8,   // int32 / f32 / bf16 ...
    pub lane_mask: u8,      // 8-bit sublane execution mask, 0xFF = all
    pub dst_vreg: u32,      // "$v0..$v63"
    pub src0_vreg: u32,
    pub src1_vreg: u32,
    pub src2_vreg: u32,     // ternary select / clamp / FMA
}
```

That is *not* a two-operand CPU: 64 vregs, three sources, a per-instruction
element type and a per-sublane mask. Their byte positions are wrong (see
`LIBTPU_RS.md`), but the field list is the right shape to look for.

It also reframes the kernel: if x really is 6 bits then a 24-register SHA-256
(8 state + 16-word schedule) fits; if it is 4 bits, as measured so far, then it
does not, and the schedule has to live in memory. **The width of x decides
whether the kernel is feasible at all** — it is now the single highest-value
measurement.

## The experiment that settles it

On silicon, per bundle, patch one field at a time and read the result:

1. `x` width: hold a body fixed, sweep byte 34's high nibble 0..15 and confirm
   each value selects a different register; then set the low two bits of byte 35
   and see whether that reaches v16..v63. If it does, x is 6 bits.
2. `dest`: write a two-record program (`v3 = k1`, `v4 = v3 ^ k2`) and flip the
   candidate dest bits until the second record reads what the first wrote.
3. `y`: same two-record trick with the y selector: a constant (`one`, `zero`,
   `~one`, an immediate pair) versus a vreg.
4. `lane_mask`: set the 8-bit mask to `0x0f` and check only four sublanes change.

Every one of those is a one-byte patch and a `--load`, i.e. the machinery in
`PATCHING.md`. They cost minutes each; they just need the TPU back.

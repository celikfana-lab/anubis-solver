# Writing HASS: a short developer guide

HASS is the human-readable SASS text that `nvdisasm` prints, with a few small
additions: directives, labels, and optional control-code prefixes. If you can
read SM75 SASS, you can write HASS.

This guide is the 10-minute version. For every operand form and directive, see
[README.md](README.md). For runnable code, see [examples/](examples/).

## 1. The smallest useful kernel

```hass
.kernel add_one
.regs 8
.param 8
.param 4

start:
    [B------:R-:W-:Y:S15] MOV R2, c[0x0][0x160] ;
    [B------:R-:W-:Y:S15] MOV R3, c[0x0][0x164] ;
    [B------:R-:W-:Y:S15] MOV R4, c[0x0][0x168] ;
    [B------:R-:W-:Y:S15] IADD3 R4, R4, 0x1, RZ ;
    [B------:R-:W-:Y:S15] STG.E.SYS [R2], R4 ;
    [B------:R-:W-:Y:S15] EXIT ;
```

What matters:

- A file contains **one kernel**. `.kernel NAME` is required.
- `.regs N` sets the declared register count. The highest `R` register used
  here is `R4`, so SM75 needs at least `4 + 3 = 7`; `8` is fine. If you omit
  `.regs`, the assembler computes this for you.
- `.param SIZE` describes each kernel argument. The first 8-byte pointer
  argument starts at `c[0x0][0x160]` (low word) and `c[0x0][0x164]` (high word).
  A second 32-bit argument is at `c[0x0][0x168]`.
- Instructions are the usual SASS text. A trailing `;` is optional.

Build it:

```sh
./hassasm --check example.s    # validate only
./hassasm example.s -o example.cubin
nvdisasm -c example.cubin       # inspect
```

## 2. Anatomy of an instruction

```
[B------:R-:W0:Y:S15] @P0 LDG.E.SYS R4, [R2+0x10] ;
 ^ control code          ^ guard  ^ mnemonic/modifiers  ^ operands
```

The control code is optional. If omitted, the assembler uses
`[B------:R-:W-:-:S11]`.

### Registers and operands

| Form | Examples |
|---|---|
| General registers | `R0`..`R255`, `RZ` (zero) |
| Uniform registers | `UR0`..`UR63`, `URZ` |
| Predicates | `P0`..`P7`, `PT`, `UP0`..`UP7`, `UPT` |
| Barriers / scoreboards | `B0`..`B15`, `SB0`..`SB5`, `SBSET...` |
| Special registers | `SR_TID.X`, `SR_CTAID.X`, `SR_CLOCKLO`, `SR_LANEID` |
| Constant memory | `c[0x0][0x160]` |
| Uniform constant | `cx[UR4][0x10]` |
| Memory | `[R2]`, `[R2+0x10]`, `[R2.64+UR4]` |
| Integers | `0x1`, `-0x28`, also plain decimals like `1` |
| Floats | `1.0`, `0f3f800000` |

Operands are comma-separated. Some forms take an implicit predicate operand,
such as `LOP3.LUT R0, R1, R2, RZ, 0x3c, !PT` or
`ISETP.EQ.U32.AND P0, PT, R1, R2, PT`; copy the shape from `nvdisasm` output
when in doubt.

## 3. Control codes without the headache

The control code is:

```
[B<wait6>:R<read>:W<write>:<Y|->:S<stall>]
```

- `B<wait6>`: wait mask. Position `i` set means “wait on scoreboard `i`”.
  For example, `B0-----` waits on scoreboard 0; `B-1----` waits on scoreboard 1.
- `R<read>` / `W<write>`: read/write scoreboard, `-` for none or `0`..`5`.
- `Y` = yield enabled, `-` = no yield.
- `S<stall>`: stall `00`..`15`.

While you are learning, a safe default is:

```hass
[B------:R-:W-:Y:S15]
```

For a dependent load, use the write scoreboard on the load and the wait mask on
the first consumer:

```hass
[B------:R-:W0:Y:S01] LDG.E.SYS R4, [R2] ;   // write scoreboard 0
[B0-----:R-:W-:Y:S15] IADD3 R4, R4, 0x1, RZ ; // wait for scoreboard 0
```

HASS does **not** schedule hazards for you. For hot code, either write the
scoreboards/stalls deliberately or take the control words from `nvdisasm` of a
known-good cubin. Remember:

- Stall `12`..`15` needs `Y`; with `-`, stall is limited to `0`..`11`.
- `.reuse` operands need no-yield and stall `1`..`11` (for example `-`/`S11`).

## 4. Labels and branches

Define a label with a colon and refer to it with a backtick:

```hass
    ISETP.EQ.U32.AND P0, PT, R4, R5, PT ;
    @P0 BRA `win ;
    MOV R6, 0x0 ;
    BRA `done ;
win:
    MOV R6, 0x1 ;
done:
    EXIT ;
```

Labels are byte offsets in `.text`. The assembler converts branch/call/`BSSY`
targets to the PC-relative form SASS uses, including the negative-offset
modifier when needed. Numeric branch targets use the same absolute-offset
convention.

## 5. A typical load, modify, store kernel

```hass
.kernel load_add_store
.regs 12
.param 8      // src pointer
.param 8      // dst pointer

start:
    [B------:R-:W-:Y:S15] MOV R2, c[0x0][0x160] ;
    [B------:R-:W-:Y:S15] MOV R3, c[0x0][0x164] ;
    [B------:R-:W0:Y:S01] LDG.E.SYS R4, [R2] ;
    [B0-----:R-:W-:Y:S15] IADD3 R4, R4, 0x1, RZ ;
    [B------:R-:W-:Y:S15] MOV R6, c[0x0][0x168] ;
    [B------:R-:W-:Y:S15] MOV R7, c[0x0][0x16c] ;
    [B------:R-:W-:Y:S15] STG.E.SYS [R6], R4 ;
    [B------:R-:W-:Y:S15] EXIT ;
```

Note the `.SYS` on `LDG`/`STG`. On SM75, global memory operations need a
memory-scope modifier such as `.SYS` or `.STRONG`; bare `LDG.E.64` is not a
complete encoding and is rejected. Use the forms that `ptxas` prints.

## 6. Cookbook

| I want to... | HASS |
|---|---|
| Load a 32-bit value | `LDG.E.SYS R0, [R2]` |
| Store a 32-bit value | `STG.E.SYS [R2], R0` |
| Add an immediate | `IADD3 R0, R0, 0x1, RZ` |
| XOR two registers | `LOP3.LUT R0, R1, R2, RZ, 0x3c, !PT` |
| Shift right by 31 | `SHF.R.U32.HI R0, R1, 0x1f, RZ` |
| Compare and set predicate | `ISETP.EQ.U32.AND P0, PT, R1, R2, PT` |
| Predicated move | `@P0 MOV R3, 0x1` |
| Branch if predicate | ``@P0 BRA `target`` |
| Return/terminate | `EXIT` |

For labels inside a table cell, the backtick is part of HASS syntax:
``BRA `target``.

## 7. Getting stuck? Check these first

- **`declared .regs N is too small`**: SM75 requires the highest GPR used + 3.
  Raise `.regs`, or remove it and let the assembler calculate.
- **`unknown instruction form`**: the mnemonic/operand shape is not in the
  encoder table. The error lists known forms for that mnemonic.
- **`unsupported modifier/value combination`**: the combination was not
  observed as a determined SM75 encoding. Compare against `nvdisasm` output and
  add or change the required modifiers (usually a scope modifier or a needed
  `.U32`/`.64`).
- **Labels do nothing**: branch targets need a backtick, e.g. ``BRA `loop``,
  not `BRA loop`.
- **Symbols/relocations**: `32@lo(symbol)` and ELF relocation operands are not
  supported. Use numeric offsets and labels.
- **One kernel per file**, SM75 only, no stack/frame directives yet.

## 8. Recommended workflow

1. Write or adapt an instruction sequence in the VS Code extension. It runs
   `hassasm --check` live and flags unsupported forms.
2. Validate from the command line:
   ```sh
   ./hassasm --check foo.s
   ```
3. Assemble and inspect:
   ```sh
   ./hassasm foo.s -o foo.cubin
   nvdisasm -c -hex foo.cubin
   cuobjdump --dump-sass foo.cubin
   ```
4. Compare the disassembly with the intended SASS. If a control word is wrong,
   copy the exact control code from a known-good `nvdisasm` listing.
5. For working examples, start from [examples/coin_flip.s](examples/coin_flip.s),
   [examples/hello.s](examples/hello.s), or
   [examples/one_plus_one.s](examples/one_plus_one.s).

The full syntax and instruction-coverage notes live in [README.md](README.md);
the editor extension is documented in [vscode-hass/README.md](vscode-hass/README.md).

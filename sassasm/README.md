# HASS: Human-readable Turing SM75 SASS assembler

`hassasm` assembles `.s` files written in **HASS** (human-readable SASS) into
CUDA ELF **cubin** files for Turing **SM75**.  It is a self-contained C++17
assembler: it parses the instructions, encodes the 128-bit Turing instruction
words, resolves labels, packs control codes, and writes the cubin ELF itself.
No Python interpreter, `ptxas`, or `nvdisasm` is used at assembly time.

New to HASS? Start with the short developer guide:
[WRITING_HASS.md](WRITING_HASS.md).  This README is the full reference for
directives, operands, control codes and instruction coverage.

## Quick start

```sh
make
./hassasm examples/hello.s -o examples/hello.cubin
./hassasm examples/one_plus_one.s -o examples/one_plus_one.cubin
./hassasm examples/coin_flip.s -o examples/coin_flip.cubin
./hassasm --selftest
./hassasm --check examples/hello.s
```

The generated cubin can be inspected with the standard CUDA tools:

```sh
nvdisasm -c -hex examples/hello.cubin
cuobjdump --dump-sass examples/hello.cubin
cuobjdump --dump-elf examples/hello.cubin
```

If an NVIDIA driver and `libcuda.so.1` are available, the minimal host example
can load and run a cubin without requiring CUDA headers at build time:

```sh
make host
./examples/run_example examples/hello.cubin hello_kernel
./examples/run_example examples/one_plus_one.cubin one_plus_one
./examples/coin_flip_game examples/coin_flip.cubin
```

`examples/hello.s` writes `HELLO\0\0\0` to a pointer argument, and
`examples/one_plus_one.s` computes `1 + 1` and stores the 32-bit result `2`.
`examples/coin_flip.s` is the classic heads/tails guessing game: it mixes the
SM75 clock counter with the thread id, stores the coin result (0 = tails,
1 = heads) and a win flag, and `examples/coin_flip_game.c` prompts for `h` or
`t` and reports whether you guessed right.  These examples are intended to be
launched as one block of one thread.

## VS Code extension

`vscode-hass/` is a VS Code extension for HASS with syntax highlighting,
`hassasm --check` diagnostics, completions, snippets, hover help and outline
symbols.  Build `hassasm` first (`make`), then either open
`vscode-hass/` in VS Code and press F5, or package it as a VSIX.  See
[vscode-hass/README.md](vscode-hass/README.md) for installation, settings and
features.

## HASS source format

A HASS file contains one kernel.  It is mostly the SASS text that `nvdisasm`
prints, plus a small set of directives and optional control-code prefixes.

```hass
// Comments start with // or #.
.kernel hello_kernel
.regs 8
.param 8

start:
    [B------:R-:W-:Y:S15] MOV R2, c[0x0][0x160] ;
    [B------:R-:W-:Y:S15] MOV R3, c[0x0][0x164] ;
    [B------:R-:W-:Y:S15] MOV R4, 0x4c4c4548 ;
    [B------:R-:W-:Y:S15] MOV R5, 0x0000004f ;
    [B------:R-:W-:Y:S15] STG.E.64.SYS [R2], R4 ;
    [B------:R-:W-:Y:S15] EXIT ;
```

### Directives

| Directive | Meaning |
|---|---|
| `.kernel NAME` | Kernel entry-point name. Required. |
| `.regs N` | Declared register count (1..255). Optional. If omitted, it is set to the highest GPR used + 3 (minimum 4). If present, it must be at least highest GPR + 3, because SM75 kernels need register headroom. |
| `.param SIZE` | One kernel parameter of `SIZE` bytes (multiple of 4). Repeat for each parameter, or use `.param 8, 4`. Parameters are packed at `c[0x0][0x160]`, with 8-byte alignment for sizes >= 8 and 4-byte alignment otherwise. |

Only one `.kernel` is emitted per file.  Kernel arguments are read through the
constant bank like normal SASS, e.g. the first 8-byte pointer argument starts
at `c[0x0][0x160]` and `c[0x0][0x164]`.

### Labels and branches

Labels are defined as `name:`.  They may appear before or after their uses.
Reference a label with a backtick, either `` `label `` or `` `(label) ``:

```hass
    @P0 BRA `done ;
    BSSY B0, `join ;
    ...
done:
join:
    BSYNC B0 ;
    EXIT ;
```

Branch, call, and `BSSY` targets are absolute byte offsets in the `.text`
section.  The assembler converts the final displacement to the PC-relative
form encoded in SASS (`target - (pc + 16)`), including the negative-offset
modifier when needed.  Numeric branch operands follow the same absolute-offset
convention.

### Instruction syntax

An instruction line is:

```
[control-code] [@[!]predicate] MNEMONIC[.MOD[.MOD...]] operand, operand, ...
```

* `@P0`, `@!P0`, `@UP0`, `@!UP0` etc. are optional guards.
* Registers: `R0`, `UR0`, `P0`, `UP0`, `B0`, `SB0`, and the aliases `RZ`,
  `URZ`, `PT`, `UPT`.
* Constant operands: `c[0x0][0x28]`, `cx[UR4][0x10]`, `desc[UR4][...]`.
* Memory addresses: `[R2]`, `[R2+0x10]`, `[R2.64+UR4]`, `[0x10]`.
* Special-register operands use the usual SASS names, e.g. `SR_TID.X`,
  `SR_CTAID.X`, `SR_LANEID`.  The supported set is the set present in the
  embedded SM75 encoder table.
* Integer immediates are written in hex by convention (`0x28`, `-0x28`).
  Plain decimal integers are also accepted; they are tried as integer
  immediates first and as float immediates if the integer form does not
  exist.
* Floating-point immediates may be decimal (`1.0`) or raw bit patterns
  (`0f3f800000`).  Half, single, and double precision follow the opcode.
* A trailing `;` is optional.  Comments (`//`, `#`) and whitespace are ignored
  in the usual SASS places.

### Control codes

Turing's 128-bit instruction word packs the stall/yield/scoreboard fields in
bits 105..125.  HASS writes the control word using the compact form printed by
SASS tools:

```
[B------:R-:W-:Y:S15]
 |        |  |  |  |
 |        |  |  |  +-- stall (00..15)
 |        |  |  +----- yield: Y = yield enabled, - = no yield
 |        |  +-------- write barrier: - (none) or 0..5
 |        +----------- read barrier:  - (none) or 0..5
 +-------------------- wait mask: six positions for barriers 0..5;
                       digit at position i waits on barrier i
```

Examples:

* `[B0-----:R-:W0:-:S06]` waits on barrier 0, writes barrier 0, no yield,
  stall 6.
* `[B-1----:R-:W-:S11]` waits on barrier 1, no read/write barrier, no yield,
  stall 11.
* `[B------:R-:W-:Y:S15]` has no waits/barriers, yield enabled, stall 15.

If a control code is omitted, the assembler uses
`[B------:R-:W-:-:S11]` (no barriers, no yield, stall 11).  The assembler does
**not** perform hazard scheduling: for memory loads/stores, `S2R`, and other
operations that use scoreboards, supply the write/read barriers and wait mask
exactly as you would in SASS.  These fields are part of the assembly language,
not synthesized from data-flow analysis.

The five bits formed by `stall` and the yield bit are Turing's `usched_info`
field.  Values 0..27 are valid.  With `-` (yield bit set), `stall` must be
0..11; values 12..15 require `Y`.  Instructions with a `.reuse` operand
modifier require `usched_info` 17..27, i.e. no-yield (`-`) with stall 1..11
(the default `S11` satisfies this).

## Instruction coverage

The embedded encoder table covers **392 SM75 instruction forms across 118
mnemonics**:

```
ATOM, ATOMG, ATOMS, B2R, BAR, BMMA, BMOV, BMSK, BPT, BRA, BREAK, BREV, BRX,
BRXU, BSSY, BSYNC, CALL, CCTL, CS2R, DADD, DEPBAR, DFMA, DMUL, DSETP, ERRBAR,
EXIT, F2F, F2I, FADD, FCHK, FFMA, FLO, FMNMX, FMUL, FRND, FSEL, FSET, FSETP,
FSWZADD, HADD2, HFMA2, HMMA, HMUL2, HSET2, HSETP2, I2F, I2I, I2IP, IABS,
IADD3, IDP, IMAD, IMMA, IMNMX, ISETP, LD, LDC, LDG, LDL, LDS, LDSM, LEA, LEPC,
LOP3, MATCH, MEMBAR, MOV, MOVM, MUFU, NANOSLEEP, NOP, P2R, PLOP3, POPC, PRMT,
QSPC, R2P, R2UR, RED, RET, S2R, S2UR, SEL, SGXT, SHF, SHFL, ST, STG, STL, STS,
SULD, SUST, TEX, TLD, TLD4, TXD, TXQ, UBREV, UFLO, UIADD3, UIMAD, UISETP, ULDC,
ULEA, ULOP3, UMOV, UP2UR, UPLOP3, UPOPC, UPRMT, USEL, USGXT, USHF, VABSDIFF4,
VOTE, VOTEU, WARPSYNC, YIELD
```

This is a conservative encoder.  The modifier/value combination is checked
against the linear encoding space determined from SM75 cubin observations.
If a combination is not determined (for example a mandatory modifier is
missing, or an operand pattern was never observed), the assembler reports an
error that lists the known forms for that mnemonic instead of guessing.

Not every one of the Rosetta SM75 instruction classes is present in this
table; unsupported forms are diagnosed.  Relocation syntax such as
`32@lo(symbol)` is not supported.  Stack/frame metadata is emitted as zero.
HASS can be extended by adding entries to the generated encoder table.

## Cubin output

`hassasm` emits a minimal CUDA ELF executable for SM75 with:

* ELF flags `0x4b054b` (SM75), ABI version 7, CUDA ELF version `0x7c`.
* `.shstrtab`, `.strtab`, `.symtab` with section symbols and the kernel
  `STO_CUDA_ENTRY` symbol.
* `.nv.info` (register count and stack/frame attributes).
* `.nv.info.<kernel>` with parameter bank base `0x160`, parameter sizes and
  offsets (`EIATTR_KPARAM_INFO`), `EIATTR_CBANK_PARAM_SIZE`,
  `EIATTR_EXIT_INSTR_OFFSETS`, and `EIATTR_MAXREG_COUNT`.
* `.nv.constant0.<kernel>` sized for `c[0x0][0x160]` plus the parameter area.
* `.text.<kernel>` with the 16-byte SM75 instructions and register count in
  `sh_info`.

The kernel symbol is named exactly as given by `.kernel`; entry point is
offset 0 in `.text.<kernel>`.

## Validation

`./hassasm --selftest` checks 38 embedded instruction encodings plus the
control-code encoder, without external files or tools.

`./hassasm --check FILE.s` runs the complete parser/encoder validation pass
without writing a cubin.  The VS Code extension uses it for live diagnostics.

During development the assembler was also checked with `nvdisasm -c -hex` and
`cuobjdump`.  As a strong round-trip test, the working SM75 SHA-256 kernel
(1624 instructions, 25984 bytes) and all three TorSolve equix kernels
(`equix_from_hashes_kernel`, `equix_tor_kernel`, `equix_solve_kernel`, 11760
instructions total) were disassembled to HASS, reassembled by `hassasm`, and
their `.text` sections compared byte-for-byte with the originals: all matched
exactly.  The test corpus also included ptxas-generated SM75 cubins.

## Provenance and license

The SM75 instruction encoder data in `hass_tables.inc` is derived from the
MIT-licensed CuAssembler SM75 instruction repository (see
`LICENSE.CuAssembler`).  It was extended with observations from real SM75
cubin files to determine additional operand/modifier bits and to validate
instruction combinations.  The assembler implementation and HASS format are
part of the Anubis-Solver project and are distributed under its MIT license
(see `../LICENSE`).  The CuAssembler-derived encoder data remains under its own
MIT license (see `LICENSE.CuAssembler`).

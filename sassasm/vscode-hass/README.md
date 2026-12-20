# HASS for VS Code

Language support for **HASS** (Human-readable Turing SM75 SASS) in VS Code,
VSCodium, Cursor and other VS Code-compatible editors. This extension is plain
JavaScript/JSON with no runtime dependencies and no build step.

For a short, example-driven guide to writing HASS, see
[../WRITING_HASS.md](../WRITING_HASS.md).

## Features

- **Syntax highlighting** for `.s` and `.hass` files:
  - directives (`.kernel`, `.regs`, `.param`), labels and backtick label references
  - control codes (`[B------:R-:W-:Y:S15]`) with the wait/read/write/yield/stall fields colored separately
  - predicates (`@P0`, `@!P0`, `@UP0`)
  - instruction mnemonics and dot modifiers
  - registers (`R`, `UR`, `P`, `UP`, `B`, `SB`, `SBSET`, `RZ`, `URZ`, `PT`, `UPT`)
  - special registers (`SR_TID.X`, `SR_CTAID.X`, ...)
  - constant memory (`c[0x0][0x160]`), memory addresses, hex/decimal/float immediates
- **Real syntax checking** via `hassasm --check`: diagnostics are produced by the
  same encoder table as the assembler, so they cover syntax, unknown mnemonics,
  unsupported operand/modifier combinations, label errors, directives, and the
  SM75 register-headroom rule. Diagnostics update while typing (debounced) and
  on save. Unsaved buffers are checked through a temporary file.
- **Completions** for:
  - the 118 supported SM75 mnemonics
  - `.kernel`, `.regs`, `.param`
  - instruction modifiers (`.WIDE`, `.U32`, `.SYS`, `.reuse`, ...)
  - registers, predicates, barriers and special registers
  - control-code templates
- **Snippets** for a kernel skeleton, Hello World, `1 + 1`, the heads/tails
  coin-flip game, common instructions (`MOV`, `IADD3`, `IMAD.WIDE`, `LOP3`,
  `SHF`, `ISETP`, `LDG`, `STG`, `BRA`, `BSSY`) and control codes.
- **Hover documentation** for directives, control codes and mnemonics.
- **Outline symbols** for the kernel name and labels.
- **Commands**:
  - `HASS: Check Current File`
  - `HASS: Assemble Current File to Cubin` (also a button in the editor title)
  - `HASS: Set Language Mode to HASS`
- **Automatic language detection**: `.s`/`.hass` files containing a `.kernel`
  directive are switched to the HASS language mode automatically.

## Requirements

Build the assembler in the parent `sassasm/` directory:

```sh
cd ..        # sassasm/
make
```

By default the extension searches, in order:

1. `sassasm/hassasm` next to this extension folder (`../hassasm`)
2. `sassasm/hassasm` or `hassasm` in any workspace folder
3. `hassasm` on `PATH`
4. the path in the `hass.assemblerPath` setting

On Windows, `.exe` is also tried.

## Install

### Run from this checkout

1. Open the `sassasm/vscode-hass` folder in VS Code.
2. Press **F5** to start an Extension Development Host.
3. Open an example such as `../examples/hello.s` in the new window.

### Package as a VSIX

If you have Node/npm and network access for `vsce`:

```sh
cd sassasm/vscode-hass
npx @vscode/vsce package
code --install-extension hass-language-1.0.0.vsix
```

### If `.s` opens in the wrong language mode

The extension contributes `.s` and `.hass` for HASS, and auto-detects HASS
files by their `.kernel` directive. If another extension has claimed `.s`, use
`HASS: Set Language Mode to HASS`, or add this to your user/workspace
settings when you do not use another `.s` assembly language:

```json
"files.associations": {
  "*.s": "hass",
  "*.hass": "hass"
}
```

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `hass.assemblerPath` | `""` | Explicit path to `hassasm`. Empty means auto-detect. |
| `hass.autoSetLanguage` | `true` | Switch `.s`/`.hass` files containing `.kernel` to HASS. |
| `hass.checkOnType` | `true` | Run `hassasm --check` while editing (250 ms debounce). |
| `hass.checkOnSave` | `true` | Run `hassasm --check` when saving. |

## Notes

- Diagnostics are line-accurate; file-level errors (for example missing
  `.kernel`) appear on line 1.
- The checker does not stop at a lightweight lexer: it runs the actual
  `hassasm --check` parse/encode pass, so an instruction that assembles is
  accepted and an unsupported form is reported just as it would be when
  assembling a cubin.
- The extension does not embed a platform-specific `hassasm` binary. Build it
  with `make`, or point `hass.assemblerPath` at one.
